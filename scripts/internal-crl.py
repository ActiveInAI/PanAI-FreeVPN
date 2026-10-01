"""Validate/distribute internal CRLs; sign locally only in the legacy mode."""
import argparse
import base64
import fcntl
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

BASE = Path.home() / '.config/archgpt/ca'
STATE = Path.home() / '.local/state/archgpt-internal-crl'
EXPECTED = '3981a7943d7c5347fed0e874d1bd26fc83348dd35634a835f07ba06c64507545'
PWSH = '/mnt/c/Program Files/PowerShell/7/pwsh.exe'
CRL_URL = 'https://status.in.arch-gpt.com/upload/archgpt-pki/ca.crl'


def private_file(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError('CA input must be owner-only and a regular file')
    return path.read_bytes()


def build_crl(ca, key, revoked, number, now):
    if not ca.extensions.get_extension_for_class(x509.KeyUsage).value.crl_sign:
        raise ValueError('CA does not permit CRL signing')
    pub = lambda k: k.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    if pub(key.public_key()) != pub(ca.public_key()):
        raise ValueError('CA key mismatch')
    builder = (x509.CertificateRevocationListBuilder().issuer_name(ca.subject)
               .last_update(now - timedelta(minutes=5)).next_update(now + timedelta(days=7))
               .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()), False)
               .add_extension(x509.CRLNumber(number), False))
    seen = set()
    for entry in revoked:
        serial = int(entry['serial_hex'], 16)
        when = datetime.fromisoformat(entry['revoked_at'])
        if serial <= 0 or serial in seen or when.tzinfo is None or when > now:
            raise ValueError('Invalid revocation ledger entry')
        seen.add(serial)
        item = (x509.RevokedCertificateBuilder().serial_number(serial)
                .revocation_date(when).build())
        builder = builder.add_revoked_certificate(item)
    return builder.sign(key, hashes.SHA256())


def atomic_write(path, data):
    fd, tmp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def validate_crl(data, ca, now, minimum_number=0):
    crl = x509.load_der_x509_crl(data)
    if ca.fingerprint(hashes.SHA256()).hex() != EXPECTED:
        raise ValueError('Unexpected certificate authority')
    if crl.issuer != ca.subject or not crl.is_signature_valid(ca.public_key()):
        raise ValueError('CRL issuer/signature mismatch')
    if crl.last_update_utc > now or crl.next_update_utc is None or crl.next_update_utc <= now:
        raise ValueError('CRL is not currently valid')
    number = crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number
    if number < minimum_number:
        raise ValueError('CRL rollback rejected')
    return crl


def publish_nas(crl, ca):
    """Upload public metadata to an existing static directory, no restart."""
    ssh = ['ssh', '-F', str(Path.home() / '.ssh/config'), '-o', 'BatchMode=yes',
           '-o', 'ConnectTimeout=7', '-o', 'StrictHostKeyChecking=yes',
           'truenas_admin@10.121.0.14']
    for name, payload in [('ca.crl', crl.public_bytes(serialization.Encoding.DER)),
                          ('ca.crt', ca.public_bytes(serialization.Encoding.PEM))]:
        digest = hashlib.sha256(payload).hexdigest()
        # Fixed destinations; values sent on stdin are public certificate data.
        target = '/mnt/.ix-apps/app_mounts/uptime-kuma/data/upload/archgpt-pki/' + name
        command = ('set -eu; sudo -n install -d -m 755 ' + str(Path(target).parent) +
                   '; tmp=$(sudo -n mktemp ' + target + '.XXXXXX); ' +
                   'sudo -n tee "$tmp" >/dev/null; ' +
                   '[ "$(sudo -n sha256sum "$tmp" | cut -d" " -f1)" = ' + digest +
                   ' ]; sudo -n chmod 644 "$tmp"; sudo -n mv "$tmp" ' + target)
        p = subprocess.run(ssh + [command], input=payload, capture_output=True, timeout=30)
        if p.returncode:
            raise RuntimeError('NAS public metadata publication failed; reconciliation required')


def install_windows(crl):
    # Send only the public, signed CRL to Windows; keys never leave WSL.
    encoded = base64.b64encode(crl.public_bytes(serialization.Encoding.DER)).decode()
    script = r'''
$ErrorActionPreference='Stop'
$expected='3981A7943D7C5347FED0E874D1BD26FC83348DD35634A835F07BA06C64507545'
$found=$false
foreach($cert in Get-ChildItem Cert:\CurrentUser\Root) {
 $sha=[Security.Cryptography.SHA256]::Create()
 try {$fp=([BitConverter]::ToString($sha.ComputeHash($cert.RawData))).Replace('-','')} finally {$sha.Dispose()}
 if($fp -eq $expected) {$found=$true}
}
if(-not $found) {throw 'Expected issuer not trusted in current user store'}
$dir=Join-Path $env:LOCALAPPDATA 'Arch-GPT\InternalCRL'
[IO.Directory]::CreateDirectory($dir) | Out-Null
$path=Join-Path $dir 'archgpt-internal-root-2026.crl'
[IO.File]::WriteAllBytes($path,[Convert]::FromBase64String('CRL_DATA'))
$result=& "$env:WINDIR\System32\certutil.exe" -user -addstore CA $path 2>&1
if($LASTEXITCODE -ne 0) {throw 'Current-user CRL installation failed'}
Write-Output 'WINDOWS_CRL_INSTALLED_CURRENT_USER'
'''.replace('CRL_DATA', encoded)
    command = base64.b64encode(script.encode('utf-16le')).decode()
    p = subprocess.run([PWSH, '-NoProfile', '-NonInteractive', '-EncodedCommand', command],
                       capture_output=True, timeout=30)
    if p.returncode != 0 or b'WINDOWS_CRL_INSTALLED_CURRENT_USER' not in p.stdout:
        raise RuntimeError('Windows CRL installation failed; no automatic retry')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--crl-source', type=Path,
                        help='Use a signed DER CRL; never load the signing key')
    parser.add_argument('--publish-nas', action='store_true')
    args = parser.parse_args()
    os.umask(0o077)
    STATE.mkdir(parents=True, mode=0o700, exist_ok=True)
    with (STATE / 'refresh.lock').open('a') as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        refresh(args)


def refresh(args):
    pending = STATE / 'pending.json'
    if pending.exists():
        raise RuntimeError('Previous Windows write requires reconciliation; automatic retry denied')
    ca = x509.load_pem_x509_certificate(private_file(BASE / 'ca.crt'))
    if ca.fingerprint(hashes.SHA256()).hex() != EXPECTED:
        raise ValueError('Unexpected certificate authority')
    old = json.loads((STATE / 'status.json').read_text()) if (STATE / 'status.json').exists() else {}
    number = old.get('crl_number', 0) + 1
    now = datetime.now(timezone.utc)
    if args.crl_source:
        crl = validate_crl(args.crl_source.read_bytes(), ca, now, old.get('crl_number', 0))
        number = crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number
    else:
        ledger = json.loads(private_file(BASE / 'revocations.json'))
        if ledger['ca_sha256'] != EXPECTED:
            raise ValueError('Unexpected revocation ledger authority')
        key = serialization.load_pem_private_key(private_file(BASE / 'ca.key'), password=None)
        crl = build_crl(ca, key, ledger['revoked'], number, now)
    if not crl.is_signature_valid(ca.public_key()):
        raise ValueError('CRL signature verification failed')
    atomic_write(STATE / 'current.crl', crl.public_bytes(serialization.Encoding.DER))
    atomic_write(pending, json.dumps({'action': 'install signed CRL',
                                   'scope': 'Windows CurrentUser CA',
                                   'crl_sha256': hashlib.sha256(crl.public_bytes(serialization.Encoding.DER)).hexdigest()}).encode())
    if args.publish_nas:
        publish_nas(crl, ca)
    install_windows(crl)
    status = {'crl_number': number, 'published_utc': now.isoformat(),
              'expires_utc': crl.next_update_utc.isoformat(),
              'revoked_count': len(crl), 'scope': 'Windows CurrentUser CA',
              'public_crl_url': CRL_URL if args.publish_nas else old.get('public_crl_url'),
              'installed_hashes': old.get('installed_hashes', []) +
              [hashlib.sha1(crl.public_bytes(serialization.Encoding.DER)).hexdigest()]}
    atomic_write(STATE / 'status.json', (json.dumps(status, indent=2) + '\n').encode())
    pending.unlink()
    print('PASS Windows current-user signed CRL updated; validity=7 days')


if __name__ == '__main__':
    main()
