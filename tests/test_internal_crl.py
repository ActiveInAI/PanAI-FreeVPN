import importlib.util
from datetime import datetime, timedelta, timezone
import os
import json
import re
import subprocess
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts/internal-crl.py'
spec = importlib.util.spec_from_file_location('internal_crl_test', SCRIPT)
crlmod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(crlmod)


class InternalCrlTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.now = datetime.now(timezone.utc)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'isolated-test-ca')])
        cls.ca = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                  .public_key(cls.key.public_key()).serial_number(1)
                  .not_valid_before(cls.now - timedelta(days=1))
                  .not_valid_after(cls.now + timedelta(days=20))
                  .add_extension(x509.KeyUsage(False, False, False, False, False,
                                              True, True, False, False), True)
                  .add_extension(x509.SubjectKeyIdentifier.from_public_key(cls.key.public_key()), False)
                  .sign(cls.key, hashes.SHA256()))

    def validate(self, crl, now=None, minimum=0):
        with patch.object(crlmod, 'EXPECTED', self.ca.fingerprint(hashes.SHA256()).hex()):
            return crlmod.validate_crl(crl.public_bytes(serialization.Encoding.DER),
                                       self.ca, now or self.now, minimum)

    def test_valid_signed_crl(self):
        crl = crlmod.build_crl(self.ca, self.key, [], 2, self.now)
        self.assertEqual(len(self.validate(crl, minimum=2)), 0)

    def test_revoked_serial_is_represented(self):
        revoked = [{'serial_hex': '1234', 'revoked_at': (self.now - timedelta(hours=1)).isoformat()}]
        crl = crlmod.build_crl(self.ca, self.key, revoked, 3, self.now)
        self.assertIsNotNone(self.validate(crl).get_revoked_certificate_by_serial_number(0x1234))

    def test_expired_crl_rejected(self):
        crl = crlmod.build_crl(self.ca, self.key, [], 2, self.now)
        with self.assertRaises(ValueError):
            self.validate(crl, self.now + timedelta(days=8))

    def test_future_crl_rejected(self):
        crl = crlmod.build_crl(self.ca, self.key, [], 2, self.now + timedelta(hours=1))
        with self.assertRaises(ValueError):
            self.validate(crl)

    def test_rollback_rejected(self):
        crl = crlmod.build_crl(self.ca, self.key, [], 2, self.now)
        with self.assertRaises(ValueError):
            self.validate(crl, minimum=3)

    def test_tampered_signature_rejected(self):
        crl = crlmod.build_crl(self.ca, self.key, [], 2, self.now)
        data = bytearray(crl.public_bytes(serialization.Encoding.DER))
        data[-1] ^= 1
        with patch.object(crlmod, 'EXPECTED', self.ca.fingerprint(hashes.SHA256()).hex()):
            with self.assertRaises(ValueError):
                crlmod.validate_crl(bytes(data), self.ca, self.now)

    def test_mismatched_key_rejected(self):
        wrong = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        with self.assertRaises(ValueError):
            crlmod.build_crl(self.ca, wrong, [], 2, self.now)

    def test_duplicate_and_future_revocations_rejected(self):
        entry = {'serial_hex': '1234', 'revoked_at': self.now.isoformat()}
        for records in [[entry, entry], [{'serial_hex': '1234',
                      'revoked_at': (self.now + timedelta(hours=1)).isoformat()}]]:
            with self.assertRaises(ValueError):
                crlmod.build_crl(self.ca, self.key, records, 2, self.now)

    def test_world_readable_or_symlink_secret_rejected(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / 'private'
            path.write_bytes(b'isolated dummy input')
            path.chmod(0o644)
            with self.assertRaises(ValueError):
                crlmod.private_file(path)
            path.chmod(0o600)
            link = Path(root) / 'link'
            link.symlink_to(path)
            with self.assertRaises(ValueError):
                crlmod.private_file(link)

    def test_distribution_mode_never_reads_a_private_key_or_legacy_ledger(self):
        with tempfile.TemporaryDirectory() as root:
            base = Path(root) / 'ca'; base.mkdir()
            state = Path(root) / 'state'
            (base / 'ca.crt').write_bytes(self.ca.public_bytes(serialization.Encoding.PEM))
            (base / 'ca.crt').chmod(0o600)
            source = Path(root) / 'signed.crl'
            source.write_bytes(crlmod.build_crl(self.ca, self.key, [], 4, self.now)
                               .public_bytes(serialization.Encoding.DER))
            with patch.object(crlmod, 'BASE', base), patch.object(crlmod, 'STATE', state), \
                 patch.object(crlmod, 'EXPECTED', self.ca.fingerprint(hashes.SHA256()).hex()), \
                 patch('sys.argv', ['internal-crl', '--crl-source', str(source)]), \
                 patch.object(crlmod, 'install_windows') as install, \
                 patch.object(crlmod.serialization, 'load_pem_private_key', side_effect=AssertionError('private key read')):
                crlmod.main()
                install.assert_called_once()
            self.assertEqual(json.loads((state / 'status.json').read_text())['crl_number'], 4)
            self.assertFalse((state / 'pending.json').exists())

    def test_uncertain_external_write_blocks_subsequent_attempts(self):
        with tempfile.TemporaryDirectory() as root:
            base = Path(root) / 'ca'; base.mkdir()
            state = Path(root) / 'state'
            (base / 'ca.crt').write_bytes(self.ca.public_bytes(serialization.Encoding.PEM))
            (base / 'ca.crt').chmod(0o600)
            source = Path(root) / 'signed.crl'
            source.write_bytes(crlmod.build_crl(self.ca, self.key, [], 4, self.now)
                               .public_bytes(serialization.Encoding.DER))
            with patch.object(crlmod, 'BASE', base), patch.object(crlmod, 'STATE', state), \
                 patch.object(crlmod, 'EXPECTED', self.ca.fingerprint(hashes.SHA256()).hex()), \
                 patch('sys.argv', ['internal-crl', '--crl-source', str(source)]), \
                 patch.object(crlmod, 'install_windows', side_effect=RuntimeError('unknown outcome')) as install:
                with self.assertRaises(RuntimeError):
                    crlmod.main()
                with self.assertRaises(RuntimeError):
                    crlmod.main()
                install.assert_called_once()
            self.assertTrue((state / 'pending.json').exists())

    def test_actual_installer_number_format_is_accepted_by_openssl(self):
        installer = SCRIPT.with_name('install-root-crl.sh').read_text()
        formatter = re.search(r"printf -v next_hex.*?> /var/lib/archgpt-pki/crlnumber", installer, re.S).group(0)
        config = re.search(r"cat > /etc/archgpt-pki/openssl.cnf <<'EOF'\n(.*?)\nEOF", installer, re.S).group(1)
        with tempfile.TemporaryDirectory() as root:
            base = Path(root)
            (base / 'ca-key').write_bytes(self.key.private_bytes(serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
            (base / 'ca-key').chmod(0o600)
            (base / 'ca.crt').write_bytes(self.ca.public_bytes(serialization.Encoding.PEM))
            (base / 'index.txt').write_text('')
            config = config.replace('/var/lib/archgpt-pki', root).replace('/etc/archgpt-pki', root)
            config = config.replace('$ENV::CREDENTIALS_DIRECTORY', root)
            (base / 'openssl.cnf').write_text(config)
            for previous in [0, 5, 255, 4095]:
                code = formatter.replace('/var/lib/archgpt-pki/crlnumber', str(base / 'crlnumber'))
                subprocess.run(['bash', '-c', code], env=dict(os.environ, number=str(previous)),
                               check=True, capture_output=True, timeout=5)
                hex_number = (base / 'crlnumber').read_text().strip()
                self.assertEqual(len(hex_number) % 2, 0)
                self.assertEqual(int(hex_number, 16), previous + 1)
                result = subprocess.run(['openssl', 'ca', '-batch', '-config', str(base / 'openssl.cnf'),
                                         '-gencrl', '-out', str(base / 'result.pem')],
                                        capture_output=True, timeout=10)
                self.assertEqual(result.returncode, 0, 'Actual installer seed rejected by OpenSSL')
                generated = x509.load_pem_x509_crl((base / 'result.pem').read_bytes())
                self.assertTrue(generated.is_signature_valid(self.key.public_key()))
                self.assertEqual(generated.extensions.get_extension_for_class(x509.CRLNumber)
                                 .value.crl_number, previous + 1)


if __name__ == '__main__':
    unittest.main()
