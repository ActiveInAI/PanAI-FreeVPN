import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('transition', ROOT/'scripts/panel-ha-transition.py')
t = importlib.util.module_from_spec(spec)
spec.loader.exec_module(t)


class AutomaticRecoveryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.backend = b = Mock(root=self.root)
        b.address = '192.0.2.231'
        b.peer = '192.0.2.232'
        b.control.data = self.root
        b.control.marker.return_value = dict(phase='writers_stopped', operation_id='a'*32)
        b.control.status.return_value = dict(safe_to_takeover=True)
        b.control.state.return_value = t.ha.STOPPED
        b.inspect_local.return_value = 'config'
        b.remote.return_value = dict(local_api_healthy=False, local_nodes=[b.peer],
            business_sha256='config', active_source=True, ready_for_recovery=True)
        self.path = self.root/'recovery-watch.json'
        self.execute = Mock(return_value=None)

    def poll(self, now, healthy=False):
        with patch.object(t,'primary_available',return_value=healthy):
            return t.watch_round(self.backend,now=now,execute=self.execute)

    def test_healthy_resets_window_and_gaps_restart_grace(self):
        self.assertEqual(self.poll(100),'observing')
        self.assertEqual(self.poll(300),'observing')
        self.assertEqual(self.poll(340,True),'healthy')
        self.assertEqual(self.poll(360),'observing')
        self.execute.assert_not_called()

    def test_external_outage_or_partition_never_authorizes_stop(self):
        self.backend.remote.return_value['local_api_healthy'] = True
        self.assertEqual(self.poll(100),'peer_healthy')
        self.backend.remote.side_effect = TimeoutError()
        self.assertEqual(self.poll(400),'unconfirmed')
        self.assertEqual(self.poll(800),'unconfirmed')
        self.execute.assert_not_called()

    def test_maintenance_standby_and_identity_gates(self):
        (self.root/'MAINTENANCE').touch()
        self.assertEqual(self.poll(100),'maintenance')
        (self.root/'MAINTENANCE').unlink()
        self.backend.remote.return_value['active_source'] = False
        self.assertEqual(self.poll(130),'unconfirmed')
        self.backend.control.marker.return_value = None
        self.assertEqual(self.poll(160),'inactive')
        self.execute.assert_not_called()

    def test_failed_transition_latches_until_reconciled(self):
        self.execute.side_effect = TimeoutError()
        for now in range(100,280,30):
            self.assertEqual(self.poll(now),'observing')
        self.assertEqual(self.poll(280),'requires_reconciliation')
        self.assertEqual(self.poll(330,True),'requires_reconciliation')
        self.execute.assert_called_once()

    def test_success_requires_active_receipt_and_verified_stop(self):
        for now in range(100,280,30):
            self.poll(now)
        self.assertEqual(self.poll(280),'requires_reconciliation')
        self.assertEqual(self.execute.call_args.args[1:],('recover','automatic'))

    def test_success_does_not_start_another_takeover(self):
        def commit(op, direction, mode):
            receipt = self.root/'operations'/op/'transition'/'journal.json'
            receipt.parent.mkdir(parents=True)
            t.ha.atomic(receipt,dict(operation_id=op,phase='active',direction=direction,
                                      mode=mode,snapshot_sha256='c'*64))
            self.backend.control.marker.return_value = None
            self.backend.source_proof.return_value = dict(operation_id=op,fence_operation_id=op,
                fence_phase='writers_stopped',writer_policy_verified=True,safe_to_takeover=True,
                snapshot_sha256='c'*64)
            return dict(operation_id=op,phase='active',source_remains_fenced=True)
        self.execute.side_effect = commit
        with patch.object(t.ha,'api_healthy',return_value=True):
            for now in range(100,280,30):
                self.poll(now)
            self.assertEqual(self.poll(280),'active')
            self.assertEqual(self.poll(340),'inactive')
        self.execute.assert_called_once()

    def test_no_automatic_failback_even_if_primary_recovers(self):
        for direction,mode in [('failback','automatic'),('recover','planned')]:
            with self.assertRaises(RuntimeError):
                t.Transition(self.root,self.backend).execute('b'*32,direction,mode)
        self.backend.stop_source.assert_not_called()
