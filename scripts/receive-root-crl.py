#!/usr/bin/env python3
"""Forced-command receiver: only two verified public PKI files, never keys."""
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import fcntl
import signal
from datetime import datetime, timezone

EXPECTED = '3981a7943d7c5347fed0e874d1bd26fc83348dd35634a835f07ba06c64507545'
DEST = Path('/mnt/.ix-apps/app_mounts/uptime-kuma/data/upload/archgpt-pki')


def openssl(*args):
    result = subprocess.run(['openssl', *args], capture_output=True, timeout=8,
                            env=dict(os.environ, LC_ALL='C'))
    if result.returncode:
        raise ValueError('OpenSSL validation failed')
    return result


def metadata(path):
    lines = openssl('crl', '-inform', 'DER', '-in', str(path), '-noout',
                    '-crlnumber', '-lastupdate', '-nextupdate').stdout.decode().splitlines()
    data = dict(line.split('=', 1) for line in lines)
    parse = lambda text: datetime.strptime(text, '%b %d %H:%M:%S %Y %Z').replace(tzinfo=timezone.utc)
    return int(data['crlNumber'], 16), parse(data['lastUpdate']), parse(data['nextUpdate'])


def validate(payload, directory, minimum=0):
    if set(payload) != {'action', 'ca', 'crl'} or payload['action'] != 'publish':
        raise ValueError('Unexpected input fields')
    ca = base64.b64decode(payload['ca'], validate=True)
    crl = base64.b64decode(payload['crl'], validate=True)
    if not ca or not crl or max(len(ca), len(crl)) > 65536:
        raise ValueError('Invalid public input size')
    cert, item = directory / 'ca.crt', directory / 'ca.crl'
    cert.write_bytes(ca); item.write_bytes(crl)
    der = openssl('x509', '-in', str(cert), '-outform', 'DER').stdout
    if hashlib.sha256(der).hexdigest() != EXPECTED:
        raise ValueError('CA fingerprint mismatch')
    checked = openssl('crl', '-inform', 'DER', '-in', str(item), '-CAfile', str(cert), '-verify', '-noout')
    if 'verify OK' not in checked.stderr.decode():
        raise ValueError('CRL signature not confirmed')
    number, start, end = metadata(item)
    now = datetime.now(timezone.utc)
    if number < minimum or start > now or end <= now:
        raise ValueError('CRL time or sequence invalid')
    return ca, crl, number


def main():
    os.umask(0o077)
    def deadline(_signal, _frame):
        raise TimeoutError('Receiver deadline')
    signal.signal(signal.SIGALRM, deadline)
    signal.alarm(25)
    raw = sys.stdin.buffer.read(131073)
    if len(raw) > 131072:
        raise ValueError('Input too large')
    payload = json.loads(raw)
    validate_only = sys.argv[1:] == ['--validate-only']
    if sys.argv[1:] and not validate_only:
        raise ValueError('Unexpected arguments')
    if not validate_only and os.geteuid() != 0:
        raise ValueError('Root forced command required')
    if not validate_only and (not DEST.is_dir() or DEST.is_symlink()):
        raise ValueError('Publication destination invalid')
    if not validate_only and any((DEST / name).is_symlink() for name in ('ca.crt', 'ca.crl')):
        raise ValueError('Publication file symlink rejected')
    if not validate_only and payload == {'action': 'status'}:
        print(json.dumps({name: hashlib.sha256((DEST / name).read_bytes()).hexdigest()
                          for name in ('ca.crt', 'ca.crl')}))
        return
    minimum = 0
    lock = None
    if not validate_only:
        lock = open('/run/archgpt-public-crl-receiver.lock', 'a')
        fcntl.flock(lock, fcntl.LOCK_EX)
    if not validate_only and (DEST / 'ca.crl').exists():
        minimum = metadata(DEST / 'ca.crl')[0]
    with tempfile.TemporaryDirectory() as temporary:
        ca, crl, number = validate(payload, Path(temporary), minimum)
        if not validate_only and number == minimum and (DEST / 'ca.crl').read_bytes() != crl:
            raise ValueError('Same-number CRL conflict')
        if not validate_only:
            # CA identity cannot change; both complete files are atomically replaced.
            for name, data in [('ca.crt', ca), ('ca.crl', crl)]:
                fd, tmp = tempfile.mkstemp(prefix=name + '.', dir=DEST)
                try:
                    with os.fdopen(fd, 'wb') as stream:
                        stream.write(data)
                        stream.flush(); os.fsync(stream.fileno())
                    os.chmod(tmp, 0o644)
                    os.replace(tmp, DEST / name)
                finally:
                    if os.path.exists(tmp): os.unlink(tmp)
    print(json.dumps({'ok': True, 'number': number}))


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        print('FAILED public CRL receiver: ' + type(error).__name__, file=sys.stderr)
        sys.exit(1)
