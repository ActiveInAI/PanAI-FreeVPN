#!/usr/bin/env python3
"""Publish one fixed API route after local service lifecycle transitions."""
import argparse
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import time
import tempfile
import urllib.request


def render(config, peer):
    domain = config['domain']
    if not re.fullmatch(r'[a-z0-9]+(?:[.-][a-z0-9]+)+', domain):
        raise ValueError('invalid domain')
    address = str(ipaddress.ip_address(config['peer']))
    upstream = 'https://' + address + ':443' if peer else 'http://127.0.0.1:9009'
    prefix = '/api/v2' if peer else ''
    return ('# managed by panel-domain-role.py\n'
            'map "" $vpn_api_upstream { default "' + upstream + '"; }\n'
            'map "" $vpn_api_prefix { default "' + prefix + '"; }\n'
            'map "" $vpn_api_is_peer { default ' + str(int(peer)) + '; }\n')


def main():
    p = argparse.ArgumentParser()
    p.add_argument('role', choices=['local', 'peer'])
    args = p.parse_args()
    if os.getuid() != 0:
        raise SystemExit('root required')
    config = Path('/etc/panai-panel/vpn-domain.json')
    if not config.exists():
        return  # Hosts without the optional domain keep their existing lifecycle.
    cfg = json.loads(config.read_text())
    if args.role == 'local':
        deadline = time.monotonic() + 90
        ready = False
        while time.monotonic() < deadline:
            try:
                with urllib.request.urlopen('http://127.0.0.1:9009/panel/info/', timeout=8) as q:
                    ready = q.status == 200 and bool(json.loads(q.read(65536)).get('version'))
                if ready:
                    break
            except Exception:
                pass
            time.sleep(1)
        if not ready:
            raise SystemExit('local API did not become ready; no route change')
    target = Path('/etc/panai-panel/vpn-domain-role.conf')
    desired = render(cfg, args.role == 'peer').encode()
    lock = Path('/run/lock/archgpt-vpn-domain-role.lock')
    descriptor = os.open(lock, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, 'a') as handle:
        assert os.fstat(handle.fileno()).st_uid == 0
        deadline = time.monotonic() + 5
        while True:
            try:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise SystemExit('role update already running; no mutation')
                time.sleep(0.1)
        assert not target.is_symlink()
        previous = target.read_bytes() if target.exists() else None
        if previous == desired:
            print(json.dumps({'role': args.role, 'route_changed': False}))
            return
        fd, name = tempfile.mkstemp(prefix='vpn-role-', suffix='.new', dir=target.parent)
        stage = Path(name)
        with os.fdopen(fd, 'wb') as out:
            out.write(desired)
        stage.chmod(0o644)
        os.replace(stage, target)
        test = subprocess.run(['nginx', '-t'], capture_output=True, timeout=8)
        if test.returncode:
            if previous is None:
                target.unlink()
            else:
                target.write_bytes(previous)
            raise SystemExit('nginx validation failed; previous route restored')
        q = subprocess.run(['systemctl', 'reload', 'nginx'], capture_output=True, timeout=10)
        if q.returncode:
            raise SystemExit('reload outcome needs reconciliation; do not replay')
        print(json.dumps({'role': args.role, 'route_changed': True}))


if __name__ == '__main__':
    main()
