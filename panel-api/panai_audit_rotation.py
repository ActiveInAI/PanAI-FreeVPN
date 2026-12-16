# SPDX-License-Identifier: AGPL-3.0-or-later
"""Stage masked subscriptions and their audit policy before revoking either old format."""
import base64
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import threading
import time
import uuid

import panai_safe
from panai_ha_effects import atomic_bytes, subscription_gid

LOCK = threading.Lock()
POLICY = Path('/etc/panai-panel/private-log-policy.json')
SELECTOR = Path('/etc/nginx/conf.d/00-panai-masked-sub-audit.conf')
SUBS = Path('/var/www/sub')


def check(ok):
    if not ok:
        raise ValueError('subscription audit precondition failed')


def selector(token, suffix):
    data = ('panai-audit-path-v1:/' + token + suffix).encode('ascii')
    return base64.urlsafe_b64encode(hashlib.md5(data, usedforsecurity=False).digest()).rstrip(b'=')


def protected(path):
    st = path.lstat()
    check(path.resolve() == path and stat.S_ISREG(st.st_mode) and st.st_uid == os.getuid()
          and not st.st_mode & 0o077 and st.st_nlink == 1)
    return path.read_bytes()


def reload_nginx():
    def run(*args):
        result = subprocess.run(args, capture_output=True, timeout=10)
        if result.returncode:
            raise RuntimeError('nginx audit configuration unavailable')
        return result.stdout

    def workers():
        master = int(run('systemctl', 'show', 'nginx', '-p', 'MainPID', '--value'))
        children = Path(f'/proc/{master}/task/{master}/children').read_text().split()
        return {p for p in children if b'nginx: worker process' in Path(f'/proc/{p}/cmdline').read_bytes()}

    run('nginx', '-t')
    before = workers()
    check(before)
    run('systemctl', 'reload', 'nginx')
    for _ in range(30):
        time.sleep(.2)
        if workers() - before:
            return
    raise RuntimeError('nginx reload unconfirmed')


class AuditNode:
    def __init__(self, policy=POLICY, nginx=SELECTOR, directory=SUBS, reload=reload_nginx):
        self.policy, self.nginx, self.directory, self.reload = policy, nginx, directory, reload

    def from_effect(self, payload):
        aliases = json.loads(protected(self.policy))['aliases']
        old = [s for s in aliases if hashlib.sha256(s.encode()).hexdigest() == payload['audit_previous_sha256']]
        ids = set(re.findall(r'(?i)[\da-f]{8}(?:-[\da-f]{4}){3}-[\da-f]{12}', payload['config']))
        check(len(old) == 1 and len(ids) == 1)
        return dict(uid=ids.pop(), old=old[0], new=payload['subid'],
                    links=payload['links'], config=payload['config'])

    def matches(self, payload):
        data = self.from_effect(payload)
        aliases = json.loads(protected(self.policy))['aliases']
        raw = protected(self.nginx)
        ref = b'pa1_' + hashlib.sha256(data['uid'].encode()).hexdigest().encode()
        return (data['new'] in aliases and data['uid'] in aliases and raw.count(ref) == 1
                and all(raw.count(selector(data['new'], suffix)) == 1 for suffix in ('', '.json')))

    def execute(self, action, data):
        if panai_safe.off():
            panai_safe.refuse('masked subscription rotation')
        check(self.directory.resolve() == self.directory and self.directory.is_dir())
        fd = os.open(self.directory, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self._apply(action, data)
            os.fsync(fd)
        finally:
            os.close(fd)

    def _apply(self, action, data):
        check(action in ('check', 'stage', 'finish'))
        uid, old, new = (data[k] for k in ('uid', 'old', 'new'))
        check(str(uuid.UUID(uid)) == uid and old != new)
        check(all(re.fullmatch('[A-Za-z0-9_-]{16,128}', t) for t in (old, new)))
        policy = json.loads(protected(self.policy))
        aliases = policy['aliases']
        check(uid in aliases and old in aliases)
        raw = protected(self.nginx)
        ref = b'pa1_' + hashlib.sha256(uid.encode()).hexdigest().encode()
        check(raw.count(ref) == 1 and b'panai_masked_sub' in raw)
        candidate = raw
        pairs = []
        for suffix, key in (('', 'links'), ('.json', 'config')):
            src, dst = (self.directory / (t + suffix) for t in (old, new))
            content = data[key].encode()
            check(src.is_file() and not src.is_symlink() and not dst.is_symlink())
            for value in (src.read_bytes(), content):
                if not suffix:
                    value = base64.b64decode(b''.join(value.split()), validate=True)
                else:
                    json.loads(value)
                check(set(re.findall(rb'(?i)[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}', value)) == {uid.encode()})
            previous, desired = selector(old, suffix), selector(new, suffix)
            if action == 'finish':
                check(dst.is_file() and dst.read_bytes() == content and new in aliases and raw.count(desired) == 1)
            else:
                check(not os.path.lexists(dst) and new not in aliases and raw.count(previous) == 1)
                candidate = candidate.replace(previous, desired)
            pairs.append((src, dst, content))
        if action == 'check':
            return
        if action == 'finish':
            for src, _, _ in pairs:
                src.unlink()
                check(not os.path.lexists(src))
            return
        # Cover both paths throughout the transition, including failed and late requests.
        aliases.append(new)
        atomic_bytes(self.policy, json.dumps(policy, ensure_ascii=False).encode(), 0o600, os.getuid(), os.getgid())
        check(json.loads(protected(self.policy)) == policy and protected(self.nginx) == raw)
        atomic_bytes(self.nginx, candidate, 0o600, os.getuid(), os.getgid())
        try:
            self.reload()
            check(protected(self.nginx) == candidate)
        except Exception:
            if protected(self.nginx) == candidate:
                atomic_bytes(self.nginx, raw, 0o600, os.getuid(), os.getgid())
            raise
        for _, dst, content in pairs:
            atomic_bytes(dst, content, 0o640, os.getuid(), subscription_gid())
            check(dst.read_bytes() == content)


def dispatch(host, action, data, cfg):
    if not host:
        AuditNode().execute(action, data)
        return
    address = str(ipaddress.ip_address(host))
    key = cfg.get('sub_ssh_key')
    check(key and Path(key).is_absolute())
    result = subprocess.run([
        'ssh', '-F', '/dev/null', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes',
        '-o', 'IdentitiesOnly=yes', '-o', 'ConnectTimeout=6', '-i', key, 'root@' + address,
        '/usr/bin/python3 -IB -c "import sys; sys.path.insert(0, \'/opt/panai-panel\'); '
        'import panai_audit_rotation as audit; audit.receive()"'],
        input=json.dumps([action, data]).encode(), capture_output=True, timeout=38)
    if result.returncode or result.stdout.strip() != b'OK':
        raise RuntimeError('peer audit rotation unconfirmed')


def receive():
    try:
        action, data = json.loads(sys.stdin.buffer.read(4 * 1024 * 1024))
        AuditNode().execute(action, data)
    except Exception:
        raise SystemExit('subscription rotation rejected') from None
    print('OK')


def publish(data, cfg, commit):
    peers = cfg.get('sub_peers') or []
    check(len(set(peers)) == len(peers) and all(peers))
    with LOCK:
        for phase in ('check', 'stage', 'finish'):
            for host in [None, *peers]:
                dispatch(host, phase, data, cfg)
            if phase == 'stage':
                commit()
    return len(peers) + 1
