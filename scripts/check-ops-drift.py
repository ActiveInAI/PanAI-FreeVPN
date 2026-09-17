#!/usr/bin/env python3
"""Read-only panel/standby provenance and location-route checks. No service calls."""
import concurrent.futures
import hashlib
import json
from pathlib import Path
import shlex
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
TARGETS = {
    '93.179.112.188': {
        '/root/a1-standby/failback.sh': 'server/standby/failback.sh',
        '/root/a1-standby/panel_guard.sh': 'server/standby/panel_guard.sh',
    },
    # 2026-09-17:值守机由已退订的 USA-LAX-A2 迁到 USA-IAD-A1。
    '45.11.230.84': {
        '/opt/panai-monitor.py': 'server/standby/panai-monitor.py',
        '/root/a1-standby/takeover.sh': 'server/standby/takeover.sh',
    },
    '185.239.69.219': {},
    '194.5.147.41': {},
}
MONITOR_HOST = '45.11.230.84'   # 双主值守所在节点

PROBE = r'''
import hashlib,json,pathlib,re,subprocess,sys
paths=json.load(sys.stdin)
result={'files':{}}
for name in paths:
 p=pathlib.Path(name)
 result['files'][name]=hashlib.sha256(p.read_bytes()).hexdigest() if p.is_file() and not p.is_symlink() else None
r=subprocess.run(['nginx','-T'],capture_output=True,text=True,timeout=20)
active='\n'.join(s for s in r.stdout.splitlines() if not s.lstrip().startswith('#'))
result['nginx_ok']=r.returncode==0
result['location_closed']=r.returncode==0 and not re.search(r'/loc/|\bpanai_loc\b',active)
if '/opt/panai-monitor.py' in paths:
 r=subprocess.run(['crontab','-l'],capture_output=True,text=True,timeout=10)
 result['monitor_scheduled']=r.returncode==0 and sum('panai-monitor.py' in s for s in r.stdout.splitlines() if s.strip() and not s.lstrip().startswith('#'))==1
 result['standby_inactive']=not pathlib.Path('/root/a1-standby/ACTIVE').exists()
print(json.dumps(result))
'''


def check(host, paths):
    r = subprocess.run(['ssh', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10',
                        'root@'+host, 'python3 -c '+shlex.quote(PROBE)],
                       input=json.dumps(list(paths)), capture_output=True, text=True, timeout=45)
    if r.returncode:
        return {'host': host, 'ok': False, 'error': 'SSH/probe failed'}
    result = json.loads(r.stdout)
    mismatch = [local for remote, local in paths.items()
                if result['files'].get(remote) != hashlib.sha256((ROOT/local).read_bytes()).hexdigest()]
    ok = (not mismatch and result.get('nginx_ok') is True
          and result.get('location_closed') is True)
    if host == MONITOR_HOST:
        ok = ok and result.get('monitor_scheduled') is True and result.get('standby_inactive') is True
    return {'host': host, 'ok': ok, 'mismatch': mismatch,
            **{k: v for k, v in result.items() if k != 'files'}}


def main():
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda item: check(*item), TARGETS.items()))
    for r in results:
        print(json.dumps(r, ensure_ascii=False, sort_keys=True))
    panel = subprocess.run([sys.executable, str(ROOT/'scripts/deploy-panel.py')],
                           capture_output=True, text=True, timeout=60)
    print('panel_provenance=' + ('PASS' if panel.returncode == 0 else 'FAIL'))
    return 0 if all(r['ok'] for r in results) and panel.returncode == 0 else 1


if __name__ == '__main__':
    sys.exit(main())
