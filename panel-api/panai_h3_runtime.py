#!/usr/bin/env python3
"""Refresh native H3 TLS credentials only after a validated certificate change."""
import argparse
import hashlib
import json
import os
import stat
from pathlib import Path
import subprocess
import time
from panai_transport import frontend_mode, H3_NATIVE, H3_HOST, H3_CREDENTIALS, managed_inbounds

CERT = Path('/etc/panai-cert/fullchain.pem')
KEY = Path('/etc/panai-cert/privkey.pem')
STAGE = 'initialization'
STATE = Path('/var/lib/panai-h3-runtime')

def run(args, data=None, timeout=10):
    result = subprocess.run(args, input=data, capture_output=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError('native H3 certificate operation failed')
    return result.stdout

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def valid_source():
    cert, key = CERT.read_bytes(), KEY.read_bytes()
    run(['openssl', 'x509', '-noout', '-checkend', '0', '-checkhost', H3_HOST], cert)
    public = run(['openssl', 'x509', '-noout', '-pubkey'], cert)
    if public != run(['openssl', 'pkey', '-pubout'], key):
        raise RuntimeError('native H3 certificate and key do not match')
    return (hashlib.sha256(cert).hexdigest(), hashlib.sha256(key).hexdigest())

def loaded():
    return (digest(H3_CREDENTIALS / 'panai-h3-cert'), digest(H3_CREDENTIALS / 'panai-h3-key'))

def audit(phase):
    STATE.mkdir(mode=0o700, exist_ok=True)
    if STATE.is_symlink() or STATE.stat().st_uid != 0 or STATE.stat().st_mode & 0o077:
        raise RuntimeError('native H3 audit directory is not protected')
    value = {'phase': phase, 'actor_uid': os.getuid(),
             'correlation_id': 'native-h3-cert-' + str(time.time_ns()), 'updated_at': time.time()}
    path = STATE / 'certificate-refresh.json'
    temporary = STATE / ('.certificate-' + str(os.getpid()))
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as output:
        json.dump(value, output); output.flush(); os.fsync(output.fileno())
    os.replace(temporary, path)
    return value


def record_loaded(wanted):
    audit('credentials_captured')
    path = STATE / 'loaded-certificate.json'
    temporary = STATE / ('.loaded-' + str(os.getpid()))
    value = {'schema': 1, 'certificate_sha256': wanted[0], 'key_sha256': wanted[1]}
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as output:
        json.dump(value, output); output.flush(); os.fsync(output.fileno())
    os.replace(temporary, path)


def recorded_loaded():
    fd = os.open(STATE / 'loaded-certificate.json', os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077 or info.st_size > 4096:
            raise RuntimeError('native H3 loaded certificate receipt is not protected')
        value = json.load(source)
    if set(value) != {'schema', 'certificate_sha256', 'key_sha256'} or value['schema'] != 1:
        raise RuntimeError('native H3 loaded certificate receipt is not recognized')
    return (value['certificate_sha256'], value['key_sha256'])


def main():
    global STAGE
    parser = argparse.ArgumentParser()
    parser.add_argument('action', choices=['verify', 'refresh-cert', 'capture'])
    args = parser.parse_args()
    if os.getuid() != 0:
        raise RuntimeError('root certificate lifecycle operation required')
    if frontend_mode() != H3_NATIVE:
        print(json.dumps({'phase': 'nginx_mode_no_action'}))
        return
    STAGE = 'canonical_certificate_validation'
    wanted = valid_source()
    STAGE = 'managed_configuration'
    config = json.loads(Path('/usr/local/etc/xray/config.json').read_text())
    if not any(i['tag']=='vless-h3' for i in managed_inbounds(config)):
        raise RuntimeError('native H3 managed account inventory missing')
    if args.action == 'capture':
        STAGE = 'capture_loaded_credentials'
        pid = run(['systemctl', 'show', 'xray', '-p', 'MainPID', '--value']).decode().strip()
        if pid == '0' or loaded() != wanted:
            raise RuntimeError('native H3 running credential capture not verified')
        record_loaded(wanted)
        print(json.dumps({'phase': 'credentials_captured', 'native_h3': True}))
        return
    active = subprocess.run(['systemctl', 'is-active', '--quiet', 'xray'], capture_output=True, timeout=5).returncode == 0
    if not active:
        if args.action == 'verify':
            raise RuntimeError('native H3 Xray service inactive')
        print(json.dumps({'phase': 'xray_inactive_no_restart'}))
        return
    STAGE = 'loaded_credentials'
    current = loaded() if args.action == 'verify' else recorded_loaded()
    if current == wanted:
        print(json.dumps({'phase': 'credentials_current', 'native_h3': True}))
        return
    if args.action == 'verify':
        raise RuntimeError('native H3 credentials do not match renewed certificate')
    audit('restart_pending')
    run(['systemctl', 'try-restart', 'xray.service'], timeout=105)
    if recorded_loaded() != wanted:
        audit('requires_readback')
        raise RuntimeError('native H3 credential renewal requires readback')
    print(json.dumps(audit('credentials_refreshed')))

if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        raise SystemExit('native H3 certificate lifecycle not verified: ' + STAGE + ':' + type(error).__name__)
