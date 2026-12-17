#!/usr/bin/env python3
"""Legacy single-host panel deployment and read-only artifact comparison.

Default: read-only comparison. --initialize records an identical live baseline.
--apply requires that baseline, stages/compiles all files, then restarts only
panai-panel-api. Xray, nginx, cron, configuration and customer data are untouched.
"""
import argparse
import base64
import hashlib
import json
import os
import re
from pathlib import Path
import shlex
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
HOST = "192.0.2.231"
# 2026-09-17:原值守机 USA-LAX-A2 退订,双主值守迁到 USA-IAD-A1。
MONITOR_HOST = "192.0.2.232"
# 从 HOST 这一侧复核 MONITOR_HOST 是否真的不在。地址来自 MONITOR_HOST,不写字面量。
STANDBY_PROBE = r'''
import json,socket,sys
host=json.load(sys.stdin)['host']
try:
    socket.create_connection((host,22),timeout=8).close()
    print(json.dumps({'reachable':True}))
except OSError as e:
    print(json.dumps({'reachable':False,'err':type(e).__name__}))
'''
MONITOR = r'''
import json,os,pathlib,subprocess,sys,tempfile
req=json.load(sys.stdin)
current=subprocess.run(['crontab','-l'],capture_output=True,check=True,timeout=10).stdout
if req['action']=='pause':
    assert not pathlib.Path('/root/a1-standby/ACTIVE').exists(), 'A2 has taken over'
    probe=subprocess.run(['pgrep','-f','^python3 /opt/panai-monitor.py'],capture_output=True,timeout=10)
    assert probe.returncode==1, 'monitor running or process check failed'
    lines=current.splitlines(keepends=True)
    hits=[i for i,s in enumerate(lines) if s.strip() and not s.lstrip().startswith(b'#') and b'panai-monitor.py' in s]
    assert len(hits)==1, 'expected one active monitor schedule'
    saved=pathlib.Path(tempfile.mkdtemp(prefix='panai-panel-maintenance-',dir='/root'))
    (saved/'original').write_bytes(current);os.chmod(saved/'original',0o600)
    lines[hits[0]]=b'#PAUSED-PANEL-DEPLOY '+lines[hits[0]]
    paused=b''.join(lines);(saved/'paused').write_bytes(paused);os.chmod(saved/'paused',0o600)
    subprocess.run(['crontab','-'],input=paused,check=True,timeout=10)
    assert subprocess.run(['crontab','-l'],capture_output=True,check=True,timeout=10).stdout==paused
    print(json.dumps({'saved':str(saved)}))
else:
    saved=pathlib.Path(req['saved'])
    assert saved.parent==pathlib.Path('/root') and saved.name.startswith('panai-panel-maintenance-')
    assert not saved.is_symlink()
    assert current==(saved/'paused').read_bytes(), 'cron changed during maintenance; refuse overwrite'
    original=(saved/'original').read_bytes()
    subprocess.run(['crontab','-'],input=original,check=True,timeout=10)
    assert subprocess.run(['crontab','-l'],capture_output=True,check=True,timeout=10).stdout==original
    print(json.dumps({'restored':True}))
'''

# Kept in this file so the exact reviewed worker is sent with every deployment.
WORKER = r'''
import base64, fcntl, hashlib, json, os, pathlib, re, subprocess, sys, tempfile, time, urllib.request

def digest(data):
    return hashlib.sha256(data).hexdigest()

def inventory(root, names):
    result = {}
    for name in names:
        parts = pathlib.PurePosixPath(name).parts
        if (not re.fullmatch(r'[A-Za-z0-9_./@-]+', name) or '..' in parts
                or name.startswith('/') or not parts
                or not (len(parts)==1 and name.endswith('.py') or parts[0]=='dist')):
            raise ValueError('invalid managed filename')
        p = root / name
        if any(parent.is_symlink() for parent in [p, *p.parents] if parent != root.parent):
            raise ValueError('managed file is a symlink: ' + name)
        result[name] = digest(p.read_bytes()) if p.is_file() else None
    return result

def healthy():
    try:
        with urllib.request.urlopen('http://127.0.0.1:9009/panel/info/', timeout=3) as r:
            return r.status == 200 and bool(json.load(r).get('version'))
    except Exception:
        return False

def wait_healthy():
    for _ in range(15):
        if healthy():
            return True
        time.sleep(2)
    return False

def execute(req, root=pathlib.Path('/opt/panai-panel'), run=subprocess.run):
    names = sorted(req['files'])
    if not names:
        raise ValueError('empty deployment')
    desired = {n: digest(base64.b64decode(req['files'][n], validate=True)) for n in names}
    live = inventory(root, names)
    meta = root / '.panai-deployment.json'
    if meta.is_symlink():
        raise ValueError('baseline is a symlink')
    baseline = json.loads(meta.read_text()) if meta.exists() else None
    if baseline and any(not n.startswith('dist/') for n in set(baseline['files']) - set(names)):
        raise ValueError('managed file removal requires a separately reviewed migration')
    drift = sorted(n for n in names if baseline and live[n] != baseline['files'].get(n))
    changed = sorted(n for n in names if live[n] != desired[n])
    result = {'changed': changed, 'drift': drift, 'baseline': bool(baseline), 'managed': len(names)}
    action = req['action']
    if root == pathlib.Path('/opt/panai-panel') and os.path.lexists('/etc/panai-panel/ha-writer-policy.json'):
        result['ha_managed'] = True
        if action != 'check':
            raise ValueError('HA deployment requires the two-host release procedure')
    if action == 'check':
        return result
    if action not in ('initialize', 'apply'):
        raise ValueError('unknown action')
    if drift:
        raise ValueError('unreviewed production drift: ' + ', '.join(drift))
    if action == 'initialize':
        if baseline or changed:
            raise ValueError('initialization requires no baseline and identical live files')
        record = {'revision': req['revision'], 'files': desired}
        with meta.open('x') as f:
            json.dump(record, f, sort_keys=True)
        return dict(result, status='initialized')
    if not baseline:
        raise ValueError('initialize an identical baseline before deployment')
    if not changed:
        return dict(result, status='unchanged; no restart')
    # Compilation is before any live write; imports and service code are not run.
    decoded = {n: base64.b64decode(req['files'][n], validate=True) for n in names}
    for n, data in decoded.items():
        if not n.startswith('dist/'):
            compile(data, n, 'exec')
    if not healthy():
        raise ValueError('panel unhealthy before deployment')
    original = {n: (root/n).read_bytes() if (root/n).exists() else None for n in names}
    oldmeta = meta.read_bytes()
    backup = pathlib.Path(tempfile.mkdtemp(prefix='.deploy-backup-', dir=root))
    for n, data in original.items():
        if data is not None:
            (backup/n).parent.mkdir(parents=True, exist_ok=True)
            (backup/n).write_bytes(data)
    (backup/'deployment.json').write_bytes(oldmeta)
    # Detect changes since the initial comparison, including edits during staging.
    if inventory(root, names) != live:
        raise ValueError('production changed while staging')
    try:
        for n in changed:
            p = root/n
            mode = p.stat().st_mode & 0o777 if p.exists() else 0o644
            staged = backup/(n+'.new')
            staged.parent.mkdir(parents=True, exist_ok=True)
            staged.write_bytes(decoded[n]); staged.chmod(mode)
            p.parent.mkdir(parents=True, exist_ok=True)
            os.replace(staged, p)
        if any(not n.startswith('dist/') for n in changed):
            run(['systemctl', 'restart', 'panai-panel-api'], check=True, capture_output=True, timeout=45)
        if not wait_healthy():
            raise RuntimeError('panel health check failed')
        if inventory(root, names) != desired:
            raise RuntimeError('installed bytes do not match deployment')
        tempmeta = backup/'deployment.new.json'
        tempmeta.write_text(json.dumps({'revision': req['revision'], 'files': desired}, sort_keys=True))
        os.replace(tempmeta, meta)
    except BaseException:
        for n in changed:
            p = root/n
            if original[n] is None:
                p.unlink(missing_ok=True)
            else:
                p.write_bytes(original[n])
        meta.write_bytes(oldmeta)
        if any(not n.startswith('dist/') for n in changed):
            run(['systemctl', 'restart', 'panai-panel-api'], check=True, capture_output=True, timeout=45)
        if not wait_healthy():
            raise RuntimeError('old files restored but panel recovery health check failed')
        raise RuntimeError('deployment failed; original files and healthy panel restored')
    return dict(result, status='deployed', backup=str(backup))

def main():
    req = json.load(sys.stdin)
    if req['action'] == 'check':
        print(json.dumps(execute(req))); return
    # Lock only writers. Read-only checks do not create files in production.
    with open('/opt/panai-panel/.panai-deployment.lock', 'a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        print(json.dumps(execute(req)))

if __name__ == '__main__':
    try:
        main()
    except Exception as e:
        # Never emit source, configuration, credentials or subprocess output.
        print('deployment error: ' + str(e), file=sys.stderr)
        sys.exit(1)
'''


def request(action):
    if HOST.startswith('192.0.2.'):
        raise ValueError('render the private deployment inventory before connecting')
    manifest = ROOT/'.private-release.json'
    if manifest.is_file():
        if manifest.is_symlink() or manifest.stat().st_uid != os.getuid() or manifest.stat().st_mode & 0o077:
            raise ValueError('unsafe deployment manifest')
        profile = json.loads(manifest.read_bytes())
        revision = profile['revision']
        if not re.fullmatch('[0-9a-f]{40}', revision):
            raise ValueError('invalid deployment revision')
        for name, expected in profile['files'].items():
            p = ROOT/name
            if not p.resolve().is_relative_to(ROOT) or p.is_symlink() or hashlib.sha256(p.read_bytes()).hexdigest() != expected:
                raise ValueError('rendered source differs from release manifest')
        names = [n for n in profile['files'] if n.endswith('.py')]
    else:
        names = subprocess.check_output(
            ['git', 'ls-files', 'panel-api/*.py'], cwd=ROOT, text=True).splitlines()
        revision = subprocess.check_output(['git','rev-parse','HEAD'], cwd=ROOT, text=True).strip()
    names = [n for n in names if Path(n).parent == Path('panel-api')]
    if not names:
        raise ValueError('no tracked panel files')
    if action != 'check' and not manifest.is_file():
        dirty = subprocess.check_output(
            ['git', 'status', '--porcelain', '--', *names, 'panel/src', 'panel/index.html',
             'panel/package.json', 'panel/bun.lock'], cwd=ROOT, text=True)
        if dirty:
            raise ValueError('commit panel source before deploying')
    files = {Path(n).name: base64.b64encode((ROOT/n).read_bytes()).decode() for n in names}
    dist = ROOT/'panel/dist'
    if not (dist/'index.html').is_file() or (dist/'index.html').stat().st_size < 100:
        raise ValueError('build the panel frontend before comparing or deploying')
    for p in sorted(dist.rglob('*')):
        if p.is_symlink():
            raise ValueError('frontend contains a symlink')
        if p.is_file():
            files['dist/'+p.relative_to(dist).as_posix()] = base64.b64encode(p.read_bytes()).decode()
    return {'action': action,
            'revision': revision,
            'files': files}


def standby_confirmed_down(paused):
    """把"A2 拒绝暂停"和"A2 根本不在"分开 —— 前者危险,后者无风险可言。

    只认 ssh 自身的连接失败(returncode 255)。远端 Python 的断言失败是 1:
    那说明 A2 活着、而且它的 cron 不是预期的样子,恰恰是最该停下来的情形,
    绝不能被这条路放行。

    再要 HOST 独立复核一次。本机到 A2 的网络问题与 A2 死了,在本机看来
    完全一样 —— 一个观测点证明不了对端不在。
    """
    if paused.returncode != 255:
        return False
    probe = remote(HOST, STANDBY_PROBE, {'host': MONITOR_HOST})
    if probe.returncode:
        return False
    return json.loads(probe.stdout)['reachable'] is False


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument('--initialize', action='store_true')
    group.add_argument('--apply', action='store_true')
    parser.add_argument('--standby-down', action='store_true',
                        help='standby 整台不可达时照常部署。仍需两侧独立证明它不在;'
                             '它只要答话就依旧拒绝部署')
    args = parser.parse_args()
    action = 'initialize' if args.initialize else ('apply' if args.apply else 'check')
    req = request(action)
    saved = None
    if action == 'apply':
        preflight = remote(HOST, WORKER, dict(req, action='check'))
        if preflight.returncode:
            raise RuntimeError('read-only deployment preflight failed')
        state = json.loads(preflight.stdout)
        if state.get('ha_managed') and state['changed']:
            raise RuntimeError('HA panel detected: follow docs/operations/PANEL-RELEASE-CHECKS.md')
        if state['drift'] or not state['baseline']:
            raise RuntimeError('deployment needs a clean, initialized baseline')
        if state['changed']:
            paused = remote(MONITOR_HOST, MONITOR, {'action': 'pause'})
            if paused.returncode:
                if not (args.standby_down and standby_confirmed_down(paused)):
                    raise RuntimeError('monitor pause failed; do not deploy, inspect A2 schedule')
                # 没暂停成任何东西,所以下面也没有什么可恢复的 —— saved 保持 None。
                print('standby unreachable from both sides; its schedule cannot run',
                      file=sys.stderr)
            else:
                saved = json.loads(paused.stdout)['saved']
    try:
        r = remote(HOST, WORKER, req)
    finally:
        if saved:
            restored = remote(MONITOR_HOST, MONITOR, {'action': 'restore', 'saved': saved})
            if restored.returncode:
                raise RuntimeError('monitor restore failed; original schedule is in ' + saved)
    if r.returncode:
        print('Panel deployment failed (no automatic retry). ' + r.stderr.strip(), file=sys.stderr)
        return 1
    result = json.loads(r.stdout)
    print(json.dumps(result, ensure_ascii=False, sort_keys=True))
    return 1 if result['drift'] or (action == 'check' and result['changed']) else 0


def remote(host, code, payload):
    return subprocess.run(['ssh', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10',
                           'root@'+host, 'python3 -c '+shlex.quote(code)],
                          input=json.dumps(payload), capture_output=True, text=True, timeout=180)


if __name__ == '__main__':
    sys.exit(main())
