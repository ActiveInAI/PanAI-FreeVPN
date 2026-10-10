import importlib.util
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'panel-api'))
spec=importlib.util.spec_from_file_location('startup_api_fixture',ROOT/'panel-api/panai-panel-api.py')
api=importlib.util.module_from_spec(spec);spec.loader.exec_module(api)


class StartupOrderingTests(unittest.TestCase):
    def test_startup_state_mutations_and_listener_precede_background_collector(self):
        events=[]
        admin=Mock();alert=Mock();conn=Mock();locfix=Mock()
        locfix.purge_expired.side_effect=lambda:events.append('startup_mutation') or 0
        conn.start_collector.side_effect=lambda:events.append('collector')
        server=Mock();server.serve_forever.side_effect=lambda:events.append('serve')
        def listen(*args):events.append('listener');return server
        with patch.object(api,'admin_records',return_value=[{}]),\
             patch.object(api,'all_nodes',return_value=[{'encryption':'fixture'}]),\
             patch.object(api,'panai_admin',admin),patch.object(api,'panai_alert',alert),\
             patch.object(api,'panai_conn',conn),patch.object(api,'panai_locfix',locfix),\
             patch.object(api,'ThreadingHTTPServer',side_effect=listen),\
             patch('panai_ha_gate.acquire_writer_lease',return_value=None),patch('builtins.print'):
            api.main()
        self.assertEqual(events,['startup_mutation','listener','collector','serve'])

    def test_synchronous_startup_defers_cross_node_accounting_to_existing_collector(self):
        admin=Mock();server=Mock();locfix=Mock()
        with patch.object(api,'admin_records',return_value=[{}]),\
             patch.object(api,'all_nodes',return_value=[{'encryption':'fixture'}]),\
             patch.object(api,'panai_admin',admin),patch.object(api,'panai_alert',None),\
             patch.object(api,'panai_conn',None),patch.object(api,'panai_locfix',locfix),\
             patch.object(api,'ThreadingHTTPServer',return_value=server),\
             patch.object(api._state,'enabled',return_value=True),\
             patch('panai_ha_gate.acquire_writer_lease',return_value=None),patch('builtins.print'):
            api.main()
        admin.init.assert_called_once();admin.sync_all.assert_not_called()
        locfix.purge_expired.assert_not_called()
        server.serve_forever.assert_called_once()
