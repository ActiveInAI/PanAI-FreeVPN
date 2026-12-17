import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'panel-api'))
spec = importlib.util.spec_from_file_location('meter_api', ROOT / 'panel-api/panai-panel-api.py')
api = importlib.util.module_from_spec(spec)
spec.loader.exec_module(api)


class MeterTests(unittest.TestCase):
    def test_same_billing_boundary_on_both_panel_hosts(self):
        boundary = 1767225600 - 8 * 3600
        self.assertEqual(api._meter_period(boundary), ('2026-01', boundary))
        self.assertEqual(api._meter_period(boundary - 1)[0], '2025-12')

    def test_alias_requires_unique_registered_identity(self):
        clients = [{'id': 'a', 'email': 'prior'}, {'id': 'a', 'email': 'prior'},
                   {'id': 'b', 'email': 'conflict'}, {'id': 'a', 'email': 'conflict'},
                   {'id': 'unknown', 'email': 'new'}, {'id': 'b', 'email': 'A'}]
        roster = {'a': {'name': 'A'}, 'b': {'name': 'B'}}
        with patch.object(api, 'xray_load', return_value={'inbounds': [
                {'protocol': 'vless', 'settings': {'clients': clients}}]}):
            index = api._meter_index(roster)
        self.assertEqual(index['prior'], 'a')
        self.assertEqual(index['B'], 'b')
        for key in ['A', 'new', 'conflict']:
            self.assertNotIn(key, index)

    def test_read_is_non_reset_and_rejects_a_restart(self):
        stamp = "Thu 2026-01-01 00:00:00 UTC"
        body = json.dumps({"stat": [
            {"name": "user>>>sample>>>traffic>>>uplink", "value": "12"},
            {"name": "user>>>sample>>>traffic>>>downlink", "value": 34},
        ]})
        with patch.object(api.subprocess, 'run') as run:
            run.return_value.stdout = f"{stamp}\n{body}\n{stamp}\n"
            self.assertEqual(api._meter_read({'local': True}), (1767225600, {'sample': 46}))
            cmd = run.call_args.args[0][-1]
            self.assertIn('statsquery', cmd)
            self.assertNotIn('reset', cmd)
            run.return_value.stdout = f"{stamp}\n{body}\nchanged\n"
            self.assertIsNone(api._meter_read({'local': True}))

    def test_never_runs_alongside_enforcement(self):
        with patch.object(api.panai_safe, 'manual_only', return_value=False), patch.object(api, '_meter_read') as read:
            api._meter_tick()
            read.assert_not_called()

    def test_baseline_and_rollover(self):
        start = 1767225600
        a = api._advance_meter({}, (start + 2, {'u': 80}), start + 5, start)
        self.assertEqual(a['accounts']['u']['used'], 80)
        b = api._advance_meter(a, (start + 2, {'u': 105}), start + 6, start)
        self.assertEqual(b['accounts']['u']['used'], 105)
        c = api._advance_meter(b, (start + 7, {'u': 140}), start + 9, start)
        self.assertEqual(c['accounts']['u']['used'], 245)
        d = api._advance_meter(c, (start + 7, {'u': 4}), start + 10, start)
        self.assertEqual(d['accounts']['u']['used'], 249)
        feb = start + 31 * 86400
        e = api._advance_meter(d, (start + 7, {'u': 90}), feb + 2, feb)
        self.assertEqual(e['accounts']['u']['used'], 0)
        self.assertEqual(e['since'], feb + 2)
        self.assertEqual(api._advance_meter(e, (start + 7, {'u': 94}), feb + 3, feb)['accounts']['u']['used'], 4)

    def test_failed_read_and_unknown_accounts(self):
        self.assertIsNone(api._advance_meter({}, None, 300, 100))
        a = api._advance_meter({}, (110, {'u': 9}), 200, 100)
        b = api._advance_meter(a, None, 300, 100)
        self.assertTrue(b['failed'])
        self.assertEqual(b['updated'], 200)
        self.assertEqual(b['accounts'], a['accounts'])

    def test_private_store_and_offline_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = {'roster': tmp + '/roster.json', 'nodes': [{'code': 'one'}, {'code': 'two'}],
                   'no_traffic_record_groups': ['skip'], 'no_record_names': ['private']}
            roster = {k: {'name': k} for k in ['ok', 'skip-1', 'private']}
            with patch.object(api, 'xray_load', return_value={'inbounds': []}), \
                 patch.object(api, 'CFG', cfg), patch.object(api,'load_roster',return_value=roster), \
                 patch.object(api.panai_safe,'manual_only',return_value=True), \
                 patch.object(api,'_meter_read',side_effect=lambda n: (int(api.time.time())-1, {
                     'ok': 12345, 'private': 2, 'skip-1': 3, 'other': 4}) if n['code']=='one' else None):
                api._meter_tick()
                p = Path(tmp)/'node-observed-traffic.json'
                self.assertEqual(p.stat().st_mode & 0o777, 0o600)
                book = json.loads(p.read_text())
                self.assertEqual(list(book['samples']), ['one'])
                self.assertEqual(list(book['samples']['one']['accounts']),[api.panai_identity.audit_ref('ok')])
                view = api.node_usage()
                self.assertTrue(view['current'])
                self.assertEqual(view['rows'][0]['used_gb'], {'one': 0.000012345})
                self.assertFalse((Path(tmp)/'node-user-traffic.json').exists())
