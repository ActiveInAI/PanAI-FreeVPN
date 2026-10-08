from pathlib import Path
import subprocess
import unittest
ROOT=Path(__file__).resolve().parents[1]
class EntryTests(unittest.TestCase):
    def test_legacy_entrypoints_reject_missing_or_invalid_operation(self):
        for name in ['takeover.sh','failback.sh']:
            for args in [[],['invalid'],['a'*32,'unexpected']]:
                with self.subTest(script=name,args=args):
                    r=subprocess.run(['bash',str(ROOT/'server/standby'/name),*args],capture_output=True,timeout=3)
                    self.assertEqual(r.returncode,64)
    def test_valid_id_cannot_activate_without_transaction_engine(self):
        if Path('/usr/local/lib/panai-panel/panel-ha-transition.py').exists():self.skipTest('native engine installed')
        for name in ['takeover.sh','failback.sh']:
            r=subprocess.run(['bash',str(ROOT/'server/standby'/name),'a'*32],capture_output=True,timeout=3)
            self.assertEqual(r.returncode,78)
