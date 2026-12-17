import importlib.util
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'panel-api'))
spec = importlib.util.spec_from_file_location('quota_view_api', ROOT / 'panel-api/panai-panel-api.py')
api = importlib.util.module_from_spec(spec)
spec.loader.exec_module(api)


class QuotaViewTests(unittest.TestCase):
    def setUp(self):
        self.cfg = {'quota_policy': {'patterns': ['A-'], 'node_throttle_gb': 12, 'total_gb': 90},
                    'nodes': [{'code': 'one'}, {'code': 'two'}],
                    'panel_statistics_excluded_names': ['A-private'], 'panel_hidden_groups': ['H-']}
        self.roster = {x: {'name': x} for x in ('A-1', 'B-2', 'A-private', 'H-3')}

    def view(self, period):
        store = {'period': period, 'nodes': {'one': {'A-1': {'used': 2_000_000_000}}}}
        with patch.object(api, 'CFG', self.cfg), patch.object(api, 'load_roster', return_value=self.roster), \
                patch.object(api, '_quota_store', return_value=store):
            return api.node_usage()

    def test_current_period(self):
        view = self.view(api._meter_period(api.time.time())[0])
        rows = {r['name']: r for r in view['rows']}
        self.assertEqual(set(rows), {'A-1', 'B-2'})
        self.assertEqual(rows['A-1']['used_gb'], {'one': 2})
        self.assertEqual(rows['A-1']['limit_gb'], 12)
        self.assertEqual(rows['A-1']['total_gb'], 90)
        self.assertEqual(rows['B-2']['quota_kind'], 'unlimited')

    def test_old_book_is_not_current_usage(self):
        view = self.view('2001-01')
        self.assertFalse(view['current'])
        self.assertEqual(view['period'], '2001-01')
        self.assertFalse(any(r['used_gb'] for r in view['rows']))

    def test_missing_or_conflicting_policy_is_unknown(self):
        for policy in ({}, {'patterns': ['']}, {'patterns': ['A-'], 'total_gb': -2}):
            self.cfg['quota_policy'] = policy
            self.assertTrue(all(r['quota_kind'] == 'unknown' for r in self.view(None)['rows']))

    def test_unrecorded_usage_is_not_exposed(self):
        self.cfg['no_traffic_record_groups'] = ['A-']
        self.assertFalse(any(r['used_gb'] for r in self.view(api._meter_period(api.time.time())[0])['rows']))
