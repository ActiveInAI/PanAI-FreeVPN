import importlib.util
import json
from pathlib import Path
import sys
from unittest import TestCase
from unittest.mock import patch

root = Path(__file__).resolve().parents[1] / 'panel-api'
sys.path.insert(0, str(root))
spec = importlib.util.spec_from_file_location('dashboard_api', root / 'panai-panel-api.py')
api = importlib.util.module_from_spec(spec)
spec.loader.exec_module(api)


class DashboardLiveTests(TestCase):
    def test_rates_use_elapsed_seconds_and_never_bridge_reset_or_missing_node(self):
        before = {'a': (10, 100, 200), 'b': (20, 500, 900)}
        after = {'a': (15, 150, 300), 'b': (30, 700, 1200)}
        result = api._traffic_metrics(before, after)
        self.assertEqual(result['bytes_sent'], 30)
        self.assertEqual(result['bytes_recv'], 50)
        self.assertEqual(result['bytes_recv_cumulative'], 1500)
        self.assertEqual(result['bytes_sent_cumulative'], 850)
        self.assertNotIn('bytes_recv', api._traffic_metrics({}, after))
        self.assertNotIn('bytes_recv', api._traffic_metrics(before, {'a': after['a']}))
        self.assertNotIn('bytes_recv', api._traffic_metrics(before, dict(after, b=(30, 1, 2))))
        self.assertNotIn('bytes_recv', api._traffic_metrics(before, dict(after, b=(150, 900, 1500))))

    def test_both_vless_inbounds_and_no_api_counters(self):
        rows = [{'name': f'inbound>>>{tag}>>>traffic>>>{key}', 'value': str(n)}
                for tag, n in [('vless-in', 2), ('vless-h3', 3), ('api', 100)]
                for key in ('uplink','downlink')]
        with patch.object(api.panai_conn, '_xray_api', return_value=json.dumps({'stat':rows})):
            self.assertEqual(api._node_traffic_sample({})[1:], (5,5))
        with patch.object(api.panai_conn, '_xray_api', return_value='{}'):
            with self.assertRaises(ValueError):
                api._node_traffic_sample({})

    def test_unique_ips_across_users_and_exclusions(self):
        online = {'a': {'ips': {'same':{}, 'other':{}}}, 'b': {'ips':{'same':{}}},
                  'hidden': {'ips':{'third':{}}}}
        with patch.object(api.panai_conn, 'excluded_from_panel_statistics',
                          side_effect=lambda m, cfg: m['hide']):
            counts = api._connection_metrics(online, {k: {'hide': k=='hidden'} for k in online})
        self.assertEqual(counts, {'total_connections': 3, 'total_unique_ips': 2})
