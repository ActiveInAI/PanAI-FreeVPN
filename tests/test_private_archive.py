import importlib.util
import io
import json
import tempfile
from pathlib import Path
import tarfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('private_archive', ROOT / 'scripts/sanitize-private-archive.py')
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class PrivateArchiveTests(unittest.TestCase):
    def test_activity_removed_credentials_and_other_users_preserved(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            policy = base / 'policy.json'
            policy.write_text(json.dumps({'groups': ['CTO专用'], 'aliases': ['private-user']}))
            roster = {'private-user': {'name': 'CTO专用-001', 'current_usage_GB': 10, 'subid': 'private-sub'},
                      'ordinary': {'name': 'ordinary', 'current_usage_GB': 20}}
            usage = {'private-user': 10, 'ordinary': 20}
            other = b'UNCHANGED NON-TARGET BINARY\x00\xff'
            source = base / 'backup.tar.gz'
            with tarfile.open(source, 'w:gz') as archive:
                for name, data in [('etc/panai-panel/monthly-usage.json', json.dumps(usage).encode()),
                                   ('etc/panai-panel/roster.json', json.dumps(roster).encode()),
                                   ('etc/panai-panel/config.json', b'{"admin_key":"example-key"}'),
                                   ('opt/panai-panel/unrelated.bin', other)]:
                    info = tarfile.TarInfo(name);info.size = len(data);info.mode = 0o600
                    archive.addfile(info, io.BytesIO(data))
            result = module.sanitize(source, policy)
            self.assertEqual(result['members_verified'], 4)
            with tarfile.open(source) as archive:
                actual = json.load(archive.extractfile('etc/panai-panel/monthly-usage.json'))
                self.assertEqual(actual, {'ordinary': 20})
                actual_roster = json.load(archive.extractfile('etc/panai-panel/roster.json'))
                self.assertEqual(actual_roster['ordinary'], roster['ordinary'])
                self.assertEqual(actual_roster['private-user']['subid'], 'private-sub')
                self.assertNotIn('current_usage_GB', actual_roster['private-user'])
                self.assertEqual(archive.extractfile('opt/panai-panel/unrelated.bin').read(), other)
                self.assertEqual(json.load(archive.extractfile('etc/panai-panel/config.json'))['admin_key'], 'example-key')

    def test_corrupt_archive_does_not_replace_original(self):
        with tempfile.TemporaryDirectory() as directory:
            base=Path(directory);source=base/'broken.tar.gz';data=b'not a gzip archive';source.write_bytes(data)
            policy=base/'policy.json';policy.write_text(json.dumps({'groups':['CTO专用'],'aliases':['private-user']}))
            with self.assertRaises(Exception):module.sanitize(source,policy)
            self.assertEqual(source.read_bytes(),data)
            self.assertFalse(list(base.glob('.privacy-clean-*.partial')))
