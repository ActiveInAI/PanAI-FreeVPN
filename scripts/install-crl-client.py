"""Switch the existing user CRL task to distributing the root-signed CRL."""
import importlib.util
from datetime import datetime, timezone
from pathlib import Path
import shutil
import subprocess


def main():
    source = Path(__file__).with_name('internal-crl.py')
    spec = importlib.util.spec_from_file_location('internal_crl_install', source)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    signed = Path('/etc/archgpt-pki/current.crl')
    module.validate_crl(signed.read_bytes(), module.x509.load_pem_x509_certificate(
        (module.BASE / 'ca.crt').read_bytes()), datetime.now(timezone.utc))
    unit = Path.home() / '.config/systemd/user/archgpt-internal-crl.service'
    timer = unit.with_suffix('.timer')
    library = Path.home() / '.local/lib/archgpt-internal-crl/refresh.py'
    backup = Path.home() / '.local/state/archgpt-internal-crl/client-backup'
    backup.mkdir(mode=0o700, exist_ok=True)
    for path in [unit, timer, library]:
        target = backup / path.name
        if not target.exists():
            shutil.copy2(path, target)
    shutil.copyfile(source, library)
    library.chmod(0o600)
    unit.write_text('[Unit]\nDescription=Distribute root-signed internal CRL\n[Service]\n'
                    'Type=oneshot\nUMask=0077\n'
                    'ExecStart=%h/.venvs/ai/bin/python %h/.local/lib/archgpt-internal-crl/refresh.py '
                    '--crl-source /etc/archgpt-pki/current.crl --publish-nas\nTimeoutStartSec=90s\n')
    timer.write_text('[Unit]\nDescription=Distribute root-signed CRL after daily signing\n[Timer]\n'
                     'OnCalendar=*-*-* 03:15:00\nPersistent=true\nRandomizedDelaySec=2min\n'
                     '[Install]\nWantedBy=timers.target\n')
    for cmd in [['systemctl','--user','daemon-reload'],
                ['systemctl','--user','start','archgpt-internal-crl.service']]:
        subprocess.run(cmd, check=True, timeout=95, capture_output=True)
    print('PASS publisher switched to root-signed CRL; no plaintext signing key read')


if __name__ == '__main__':
    main()
