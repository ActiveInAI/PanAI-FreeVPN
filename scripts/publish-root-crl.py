#!/usr/bin/env python3
"""Publish verified public metadata from S2; reconcile unknown outcomes by reads."""
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

STATE = Path('/var/lib/archgpt-pki/publication-pending.json')
PUBLIC = Path('/etc/archgpt-pki')
AUTH_BLOCK = (STATE.with_name('publication-auth-blocked') if STATE.parent.is_dir()
              else Path('/root/archgpt-pki-migration-20261003/publication-auth-blocked'))
PINS = '/etc/archgpt-pki/s4-host-pins'
if not Path(PINS).is_file():
    PINS = '/root/archgpt-pki-migration-20261003/s4-host-pins'
SSH = ['ssh', '-F', '/dev/null', '-i', '/root/.ssh/id_rsa', '-T',
       '-o', 'IdentitiesOnly=yes', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=5',
       '-o', 'StrictHostKeyChecking=yes', '-o', 'UserKnownHostsFile=' + PINS,
       'truenas_admin@10.121.0.14']


def request(payload):
    if AUTH_BLOCK.exists():
        raise RuntimeError('Authentication blocked; operator reconciliation required')
    result = subprocess.run(SSH, input=json.dumps(payload).encode(), capture_output=True, timeout=20)
    if result.returncode:
        errors = result.stderr.lower()
        if any(text in errors for text in (b'permission denied', b'host key verification failed',
                                           b'remote host identification has changed')):
            AUTH_BLOCK.write_text('Authentication/host identity failure; no automated retry\n')
        raise RuntimeError('SSH publication failed; no automatic replay')
    return json.loads(result.stdout)


def main():
    os.umask(0o077)
    if sys.argv[1:] == ['--preflight']:
        status = request({'action': 'status'})
        if set(status) != {'ca.crt', 'ca.crl'}:
            raise ValueError('Publication peer identity')
        print('PASS restricted publication peer reachable')
        return
    if sys.argv[1:]:
        raise ValueError('Unexpected arguments')
    public = {name: (PUBLIC / name).read_bytes() for name in ('ca.crt', 'current.crl')}
    expected = {'ca.crt': hashlib.sha256(public['ca.crt']).hexdigest(),
                'ca.crl': hashlib.sha256(public['current.crl']).hexdigest()}
    if STATE.exists():
        pending = json.loads(STATE.read_text())
        if request({'action': 'status'}) != pending:
            raise RuntimeError('Pending write requires reconciliation; not replayed')
        STATE.unlink()
        if pending == expected:
            print('PASS prior public write reconciled by hashes')
            return
    # Receipt written BEFORE the single side-effecting request. No blind retries.
    with STATE.open('x') as stream:
        json.dump(expected, stream)
        stream.flush(); os.fsync(stream.fileno())
    response = request({'action': 'publish',
                        'ca': base64.b64encode(public['ca.crt']).decode(),
                        'crl': base64.b64encode(public['current.crl']).decode()})
    if response.get('ok') is not True or request({'action': 'status'}) != expected:
        raise RuntimeError('Publication outcome not confirmed; receipt retained')
    STATE.unlink()
    print('PASS public CRL published and hashes verified')


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        print('FAILED public CRL publisher: ' + type(error).__name__, file=sys.stderr)
        sys.exit(1)
