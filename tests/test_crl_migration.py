import base64
from datetime import datetime, timedelta, timezone
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

SCRIPTS = Path(__file__).resolve().parents[1] / 'scripts'


def load(name):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / (name + '.py'))
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    return module


class ReceiverTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Ephemeral test CA')])
        now = datetime.now(timezone.utc)
        cls.ca = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                  .public_key(cls.key.public_key()).serial_number(1)
                  .not_valid_before(now-timedelta(days=1)).not_valid_after(now+timedelta(days=30))
                  .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
                  .sign(cls.key, hashes.SHA256()))

    def payload(self, expired=False):
        now = datetime.now(timezone.utc)
        crl = (x509.CertificateRevocationListBuilder().issuer_name(self.ca.subject)
               .last_update(now-timedelta(days=2)).next_update(now+timedelta(days=-1 if expired else 1))
               .add_extension(x509.CRLNumber(8), False).sign(self.key, hashes.SHA256()))
        return {'action':'publish', 'ca':base64.b64encode(self.ca.public_bytes(serialization.Encoding.PEM)).decode(),
                'crl':base64.b64encode(crl.public_bytes(serialization.Encoding.DER)).decode()}

    def check(self, payload, minimum=0, fingerprint=None):
        module = load('receive-root-crl')
        module.EXPECTED = fingerprint or self.ca.fingerprint(hashes.SHA256()).hex()
        with tempfile.TemporaryDirectory() as path:
            return module.validate(payload, Path(path), minimum)

    def test_valid_signed_public_crl(self):
        self.assertEqual(self.check(self.payload(),8)[2],8)

    def test_expired_or_old_number_rejected(self):
        for payload, minimum in [(self.payload(True),0),(self.payload(),9)]:
            with self.assertRaises(ValueError): self.check(payload,minimum)

    def test_wrong_ca_or_modified_signature_rejected(self):
        with self.assertRaises(ValueError): self.check(self.payload(),fingerprint='00'*32)
        payload=self.payload();data=bytearray(base64.b64decode(payload['crl']));data[-1]^=1
        payload['crl']=base64.b64encode(data).decode()
        with self.assertRaises(ValueError): self.check(payload)

    def test_unexpected_file_or_field_rejected(self):
        with self.assertRaises(ValueError): self.check(dict(self.payload(),key='forbidden'))


class PublisherTests(unittest.TestCase):
    def test_unknown_write_is_reconciled_by_read_without_replay(self):
        module=load('publish-root-crl')
        with tempfile.TemporaryDirectory() as path:
            module.PUBLIC=Path(path);module.STATE=Path(path)/'pending.json'
            (module.PUBLIC/'ca.crt').write_bytes(b'public-ca')
            (module.PUBLIC/'current.crl').write_bytes(b'public-crl')
            with patch('sys.argv',['publisher']), patch.object(module,'request',side_effect=TimeoutError):
                with self.assertRaises(TimeoutError): module.main()
            self.assertTrue(module.STATE.exists())
            pending=json.loads(module.STATE.read_text())
            calls=[]
            def status_only(payload):
                calls.append(payload);return pending
            with patch('sys.argv',['publisher']), patch.object(module,'request',side_effect=status_only):module.main()
            self.assertEqual(calls,[{'action':'status'}]);self.assertFalse(module.STATE.exists())

    def test_authentication_failure_blocks_future_auth_attempt(self):
        module=load('publish-root-crl')
        with tempfile.TemporaryDirectory() as path:
            module.AUTH_BLOCK=Path(path)/'blocked'
            result=type('Result',(),{'returncode':255,'stderr':b'Permission denied (publickey)'})()
            with patch.object(module.subprocess,'run',return_value=result) as run:
                with self.assertRaises(RuntimeError):module.request({'action':'status'})
                with self.assertRaises(RuntimeError):module.request({'action':'status'})
            self.assertEqual(run.call_count,1)
