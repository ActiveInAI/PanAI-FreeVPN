"""Panel code must never accept an unverified SSH host."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


class HostVerificationTests(unittest.TestCase):
    def test_panel_connections_require_verified_hosts(self):
        for path in [*(ROOT/'panel-api').glob('*.py'), ROOT/'panel-api/deploy/deploy-remote.py',
                     ROOT/'src/deploy-remote.py']:
            with self.subTest(path=path.name):
                source = path.read_text()
                self.assertFalse(any(value in source for value in
                    ('StrictHostKeyChecking=no', 'StrictHostKeyChecking=accept-new',
                     'AutoAddPolicy(', 'WarningPolicy(')))
                if 'paramiko.SSHClient(' in source:
                    self.assertIn('load_system_host_keys()', source)
                    self.assertIn('RejectPolicy()', source)
