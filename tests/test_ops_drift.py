import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

path = Path(__file__).resolve().parents[1]/'scripts/check-ops-drift.py'
spec = importlib.util.spec_from_file_location('ops_drift', path)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class DriftTests(unittest.TestCase):
    def check(self, digest, **flags):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); (root/'source.py').write_bytes(b'known source')
            result = {'files': {'/remote.py': digest}, **flags}
            response = SimpleNamespace(returncode=0, stdout=json.dumps(result))
            with patch.object(module, 'ROOT', root), patch.object(module.subprocess, 'run', return_value=response):
                # 跟着代码里的 MONITOR_HOST 走,不写死 IP。
                # 原来写的是 '192.0.2.234' —— 2026-09-17 值守机迁走之后,
                # 这条测试测的是一台**不再是值守机**的主机,于是"值守没排程
                # 必须变红"那条判据根本不会被触发,测试自己变成了假绿灯。
                return module.check(module.MONITOR_HOST, {'/remote.py': 'source.py'})

    def test_matching_hash_cannot_hide_missing_health_checks(self):
        self.assertFalse(self.check(hashlib.sha256(b'known source').hexdigest())['ok'])

    def test_edited_production_script_is_red(self):
        self.assertFalse(self.check('changed', nginx_ok=True, location_closed=True,
                                    monitor_scheduled=True, role='fenced')['ok'])

    def test_paused_monitor_is_red(self):
        self.assertFalse(self.check(hashlib.sha256(b'known source').hexdigest(), nginx_ok=True,
                                    location_closed=True, monitor_scheduled=False, role='fenced')['ok'])

    def test_unverified_role_is_red(self):
        self.assertFalse(self.check(hashlib.sha256(b'known source').hexdigest(), nginx_ok=True,
                                    location_closed=True, monitor_scheduled=True)['ok'])

    def test_roles_are_checked_together_in_both_directions(self):
        for primary, standby, ok in [('writer', 'fenced', True), ('fenced', 'writer', True),
                                     ('writer', 'writer', False), ('fenced', 'fenced', False)]:
            self.assertEqual(module.single_writer([{'node': module.PREFERRED, 'role': primary},
                                                   {'node': module.STANDBY, 'role': standby}]), ok)

    def test_all_evidence_required_for_green(self):
        self.assertTrue(self.check(hashlib.sha256(b'known source').hexdigest(), nginx_ok=True,
                                   location_closed=True, monitor_scheduled=True, role='fenced')['ok'])


if __name__ == '__main__':
    unittest.main()
