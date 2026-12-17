#!/usr/bin/env python3
"""Read-only panel/standby provenance and location-route checks. No service calls."""
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from ops_inventory import NODES, PREFERRED, STANDBY

HOSTS = {code: host for code, host, _, _ in NODES}
MONITOR_HOST = HOSTS[STANDBY]
HA_FILES = {f"/usr/local/lib/panai-panel/{name}": f"scripts/{name}" for name in
            ("panel-ha-transition.py", "panel-ha-control.py", "panel-ha-receiver.py")}
TARGETS = {addr: (dict(HA_FILES) if code in (PREFERRED, STANDBY) else {}) for code, addr in HOSTS.items()}
for suffix in ("service", "timer"):
    filename = "panai-panel-watch." + suffix
    TARGETS[MONITOR_HOST]["/etc/systemd/system/" + filename] = "server/standby/" + filename

PROBE = r'''
import hashlib,json,pathlib,re,subprocess,sys
payload=json.load(sys.stdin)
paths=payload['paths']
result={'files':{}}
for name in paths:
 p=pathlib.Path(name)
 result['files'][name]=hashlib.sha256(p.read_bytes()).hexdigest() if p.is_file() and not p.is_symlink() else None
r=subprocess.run(['nginx','-T'],capture_output=True,text=True,timeout=20)
active='\n'.join(s for s in r.stdout.splitlines() if not s.lstrip().startswith('#'))
result['nginx_ok']=r.returncode==0
result['location_closed']=r.returncode==0 and not re.search(r'/loc/|\bpanai_loc\b',active)
controller = '/usr/local/lib/panai-panel/panel-ha-control.py'
if controller in paths and result['files'][controller] == paths[controller]:
 import os
 app = pathlib.Path('/opt/panai-panel')
 meta = app/'.panai-deployment.json'
 if 'files' in payload and meta.is_file() and not meta.is_symlink() and meta.stat().st_uid == 0 and not meta.stat().st_mode & 0o022:
  deployed = json.loads(meta.read_bytes())
  records = deployed['files']
  required = {k for k in payload['files'] if k.startswith(('dist/', 'deploy/'))}
  required.add('panai-panel-api.py')
  result['panel_ok'] = (deployed.get('revision') == payload['revision'] and required.issubset(records)
      and all(k in payload['files'] and payload['files'][k] == h and (app/k).resolve() == app/k
              and hashlib.sha256((app/k).read_bytes()).hexdigest() == h for k,h in records.items()))
 root = pathlib.Path('/root/a1-standby')
 state = subprocess.run(['python3','-IB',controller,'--inspect','0'*32], capture_output=True, timeout=12)
 if state.returncode == 0:
  inspection = json.loads(state.stdout)
  api = inspection['state']
  fenced = os.path.lexists(root/'PRIMARY_FENCED')
  stopped = (api.get('unit_stopped') and api.get('MainPID') == 0 and not api.get('API_listening')
             and api.get('writer_processes') == 0 and api.get('service_cgroup_processes') == 0)
  if stopped and fenced and not inspection['local_api_healthy']:
   marker = json.loads((root/'PRIMARY_FENCED').read_bytes())
   if marker.get('phase') == 'writers_stopped' and marker.get('policy_sha256') == inspection['policy_sha256']:
    result['role'] = 'fenced'
  elif not fenced and inspection['local_api_healthy'] and api.get('MainPID') and api.get('API_listening'):
   result['role'] = 'writer'
if '/etc/systemd/system/panai-panel-watch.timer' in paths:
 result['monitor_scheduled'] = all(subprocess.run(['systemctl',action,'--quiet','panai-panel-watch.timer'],
    capture_output=True,timeout=5).returncode==0 for action in ('is-active','is-enabled'))
print(json.dumps(result))
'''


def check(host, paths, release=None):
    expected = {remote: hashlib.sha256((ROOT/local).read_bytes()).hexdigest() for remote, local in paths.items()}
    code = next((code for code, addr in HOSTS.items() if addr == host), 'unknown')
    verify_panel = release is not None and code in (PREFERRED, STANDBY)
    payload = {'paths': expected}
    if verify_panel:
        version, artifacts = release
        payload.update(revision=version, files={
            rel: hashlib.sha256((ROOT/name).read_bytes()).hexdigest()
            for rel, name in artifacts.items()})
    r = subprocess.run(['ssh', '-o', 'StrictHostKeyChecking=yes', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10',
                        'root@'+host, 'python3 -c '+shlex.quote(PROBE)],
                       input=json.dumps(payload), capture_output=True, text=True, timeout=45)
    if r.returncode:
        return {'node': code, 'ok': False, 'error': 'SSH/probe failed'}
    result = json.loads(r.stdout)
    mismatch = [local for remote, local in paths.items()
                if result['files'].get(remote) != expected[remote]]
    ok = (not mismatch and result.get('nginx_ok') is True
          and result.get('location_closed') is True)
    if verify_panel:
        ok = ok and result.get('panel_ok') is True
    if host == MONITOR_HOST:
        ok = ok and result.get('monitor_scheduled') is True
    if code in (PREFERRED, STANDBY):
        ok = ok and result.get('role') in ('writer', 'fenced')
    return {'node': code, 'ok': ok, 'mismatch': mismatch,
            'panel_ok': result.get('panel_ok'), 'role': result.get('role'), 'monitor_scheduled': result.get('monitor_scheduled')}


def single_writer(results):
    roles = [r.get('role') for r in results if r.get('node') in (PREFERRED, STANDBY)]
    return roles.count('writer') == roles.count('fenced') == 1 and len(roles) == 2


def panel_artifacts():
    """Build the expectations locally. No production paths are chosen by the peer."""
    manifest = ROOT / '.private-release.json'
    dist = ROOT / 'panel/dist'
    if (not manifest.is_file() or manifest.is_symlink() or manifest.stat().st_mode & 0o077
            or manifest.stat().st_uid != os.getuid() or not (dist / 'index.html').is_file()):
        raise ValueError('build the rendered private release before checking panel files')
    profile = json.loads(manifest.read_bytes())
    paths = {}
    for name, expected in profile['files'].items():
        p = ROOT / name
        if p.is_symlink() or not p.resolve().is_relative_to(ROOT) or hashlib.sha256(p.read_bytes()).hexdigest() != expected:
            raise ValueError('private source changed')
        if ((p.parent == ROOT / 'panel-api' and p.suffix == '.py') or
                (p.parent == ROOT / 'panel-api/deploy' and p.suffix in ('.py', '.sh'))):
            paths[str(p.relative_to(ROOT / 'panel-api'))] = name
    for f in dist.rglob('*'):
        if f.is_symlink():
            raise ValueError('unsafe distribution path')
        if f.is_file():
            paths['dist/' + f.relative_to(dist).as_posix()] = f.relative_to(ROOT).as_posix()
    return profile['revision'], paths


def main():
    version, artifacts = panel_artifacts()
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(TARGETS)) as pool:
        results = list(pool.map(lambda item: check(*item, release=(version, artifacts)), TARGETS.items()))
    for r in results:
        print(json.dumps(r, ensure_ascii=False, sort_keys=True))
    return 0 if single_writer(results) and all(r['ok'] for r in results) else 1


if __name__ == '__main__':
    sys.exit(main())
