"""Encrypted off-host backups of the active panel. No cleartext archive is written."""
import argparse
import base64
import datetime as dt
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile
import uuid


def require(ok):
    if not ok:
        raise RuntimeError("backup verification failed")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def snapshot(recipient):
    import importlib.util
    import sys
    import time
    root = Path('/root/a1-standby')
    config = Path('/etc/panai-panel')
    app = Path('/opt/panai-panel')
    require(os.geteuid() == 0)
    script = Path('/usr/local/lib/panai-panel/panel-ha-control.py')
    require(script.resolve() == script and script.stat().st_uid == 0 and not script.stat().st_mode & 0o022)
    spec = importlib.util.spec_from_file_location("control", script)
    control = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(control)
    guard = control.Controller()
    with (root/'transition.lock').open('r') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        require(not guard.marker() and control.api_healthy() and not (root/'MAINTENANCE').exists())
        require(not any((config/p).exists() for p in ('management-pending.json','ha-state-policy.json')))
        policy = guard.verified_policy()
        meta = app/'.panai-deployment.json'
        files = json.loads(meta.read_bytes())['files']
        entries = [config/'config.json', guard.policy, meta]
        entries += [config/k for k in control.STATE_FILES if (config/k).exists()]
        entries += [config/k for k in ('MANUAL_ONLY','ENFORCEMENT_OFF','vpn-domain.json') if (config/k).is_file()]
        for name, digest in files.items():
            path = app/name
            require(path.resolve().is_relative_to(app) and sha(path.read_bytes()) == digest)
            entries.append(path)
        for name in json.loads(guard.policy.read_bytes())['sources']:
            path = Path(name)
            if path.is_relative_to(app):
                entries.append(path)
        directory = Path('/var/www/sub')
        entries += [p for p in directory.iterdir() if re.fullmatch(r'u[0-9a-f]{8,32}(?:\.json)?', p.name)]
        entries = sorted(set(entries))
        # One in-memory generation. Reject concurrent changes, including rotations.
        for attempt in range(3):
            require(all(p.is_file() and p.resolve()==p for p in entries))
            blobs = {str(p.relative_to('/')):p.read_bytes() for p in entries}
            if all(sha(p.read_bytes()) == sha(blobs[str(p.relative_to('/'))]) for p in entries):
                break
            time.sleep(1)
        else:
            raise RuntimeError("snapshot changed")
        require(guard.verified_policy()==policy and not guard.marker() and control.api_healthy())
        manifest = {k:sha(v) for k,v in blobs.items()}
        blobs['manifest.json'] = json.dumps(manifest,sort_keys=True).encode()
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode='w:gz', compresslevel=3) as archive:
            for name, data in blobs.items():
                item = tarfile.TarInfo(name)
                item.mode = 0o600
                item.size = len(data)
                archive.addfile(item, io.BytesIO(data))
    with tempfile.TemporaryDirectory(dir='/dev/shm') as tmp:
        public = Path(tmp)/'recipient.gpg'
        public.write_bytes(recipient)
        subprocess.run(['gpg','--homedir',tmp,'--batch','--no-options','--compress-algo','none',
                        '--recipient-file',str(public),'--encrypt','--output','-'],
                       input=buffer.getvalue(),stdout=sys.stdout.buffer,stderr=subprocess.PIPE,timeout=90,check=True)


def verify(data):
    with tarfile.open(fileobj=io.BytesIO(data),mode='r:gz') as archive:
        blobs = {}
        for item in archive:
            require(item.isfile() and not Path(item.name).is_absolute() and '..' not in Path(item.name).parts)
            require(item.name not in blobs and item.size <= 128*1024**2)
            blobs[item.name] = archive.extractfile(item).read()
    manifest = json.loads(blobs.pop('manifest.json'))
    require(manifest == {k:sha(v) for k,v in blobs.items()})
    roster = json.loads(blobs['etc/panai-panel/roster.json'])
    require(isinstance(roster,dict) and bool(roster))
    config = json.loads(blobs['etc/panai-panel/config.json'])
    require(len(config['nodes']) >= 1)
    meta = json.loads(blobs['opt/panai-panel/.panai-deployment.json'])
    for name,h in meta['files'].items():
        require(manifest['opt/panai-panel/'+name] == h)
    for name,content in blobs.items():
        if name.endswith('.py'):
            compile(content, name, 'exec')
    pairs = 0
    for uid, member in roster.items():
        sid = member.get('subid')
        if not sid or not member.get('enable',True) or member.get('quota_disabled'):
            continue
        require(re.fullmatch(r'u[0-9a-f]{8,32}',sid))
        path = 'var/www/sub/'+sid
        links = base64.b64decode(blobs[path].strip(),validate=True).decode().splitlines()
        require(links and all(s.startswith('vless://'+uid+'@') for s in links))
        out = json.loads(blobs[path+'.json'])['outbounds']
        identities = [o['settings']['vnext'][0]['users'][0]['id'] for o in out if o['protocol']=='vless']
        require(identities and set(identities)=={uid})
        pairs += 1
    return dict(files=len(manifest),accounts=len(roster),pairs=pairs,revision=meta['revision'][:12])


def backup(root,keydir,ssh_config):
    for p in (root,keydir,ssh_config):
        require(p.resolve()==p and p.stat().st_uid==os.getuid() and not p.stat().st_mode & 0o077)
    recipient = (keydir/'recipient.gpg').read_bytes()
    session = uuid.uuid4().hex
    ssh = ['ssh','-T','-F',str(ssh_config),'-o','BatchMode=yes','-o','StrictHostKeyChecking=yes',
           '-o','UpdateHostKeys=no','-o','ConnectTimeout=10','-o','ConnectionAttempts=1']
    active = []
    for alias in ('iad','lax'):
        response = subprocess.run([*ssh,'vpnrepair-'+alias,
            'test ! -e /root/a1-standby/PRIMARY_FENCED && systemctl is-active --quiet panai-panel-api'],
            capture_output=True,timeout=35)
        require(response.returncode in (0,1))
        if response.returncode==0:
            active.append(alias)
    require(len(active)==1)
    program = Path(__file__).read_text().split('def verify(data):')[0]
    program += '\nos.umask(0o077)\nsnapshot(base64.b64decode('+repr(base64.b64encode(recipient))+'))\n'
    encrypted = subprocess.run([*ssh,'vpnrepair-'+active[0],'timeout 150 python3 -IB -'],
                               input=program.encode(), capture_output=True, timeout=200, check=True).stdout
    require(encrypted and len(encrypted)<256*1024**2)
    stamp = dt.datetime.now(dt.timezone.utc)
    target = root/(stamp.strftime('panel-%Y%m%d-%H%M%S-')+session+'.tar.gz.gpg')
    with target.open('xb') as out:
        out.write(encrypted)
        out.flush()
        os.fsync(out.fileno())
    require(sha(target.read_bytes()) == sha(encrypted))
    result = restore_check(keydir,target)
    result.update(source=active[0],sha256=sha(encrypted),at=stamp.isoformat(),operation=session)
    target.with_suffix('.verified').write_text(json.dumps(result))
    expire_verified(root, stamp.timestamp())
    return result


def expire_verified(root, now):
    # Only matching, intact generations count towards the two recovery points.
    verified = []
    for path in root.glob('panel-*.tar.gz.gpg'):
        if not re.fullmatch(r'panel-\d{8}-\d{6}-[a-f0-9]{32}\.tar\.gz\.gpg', path.name):
            continue
        marker = path.with_suffix('.verified')
        if any(p.is_symlink() or not p.is_file() for p in (path, marker)):
            continue
        try:
            record = json.loads(marker.read_bytes())
            if isinstance(record, dict) and record.get('sha256') == sha(path.read_bytes()):
                verified.append(path)
        except (OSError, ValueError):
            continue
    for path in sorted(verified)[:-2]:
        if path.stat().st_mtime < now - 7 * 86400:
            path.unlink()
            path.with_suffix('.verified').unlink()


def restore_check(keydir,path):
    value = subprocess.run(['gpg','--homedir',str(keydir),'--no-options','--batch','--no-auto-key-retrieve',
                            '--decrypt',str(path)],capture_output=True,timeout=90,check=True)
    return verify(value.stdout)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--ssh-config',type=Path,required=True)
    parser.add_argument('--verify',type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    keys = Path.home()/'.local/share/panai-fleet-recovery'
    store = Path.home()/'.local/state/panai-panel-backups'
    store.mkdir(parents=True,exist_ok=True,mode=0o700)
    with (store/'backup.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX|fcntl.LOCK_NB)
        try:
            result = restore_check(keys,args.verify) if args.verify else backup(store,keys,args.ssh_config)
            print(json.dumps(result))
        except Exception as exc:
            raise SystemExit('backup check failed: '+type(exc).__name__) from None
