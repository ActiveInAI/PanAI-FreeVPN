from contextlib import contextmanager
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('whole_fixture',ROOT/'scripts/panel-ha-whole-host.py')
w=importlib.util.module_from_spec(spec);spec.loader.exec_module(w)


class Backend:
    def __init__(self):self.calls=[];self.fail=None;self.power='stopped';self.primary_healthy=False
    def call(self,name):
        self.calls.append(name)
        if self.fail==name:raise TimeoutError('fixture unknown action')
    @contextmanager
    def operation_lock(self):yield
    def preflight(self,op):
        self.call('preflight')
        if self.primary_healthy:raise RuntimeError('fixture healthy primary')
        return {'holder':'LAX','epoch':1,'revision':9,'phase':'active','sha256':'a'*64}
    def freeze(self,*args):self.call('freeze')
    def frozen(self,op):self.call('frozen');return {'holder':'LAX','epoch':1,'revision':9,'commit_sha256':'a'*64}
    def proof(self,op):return {'operation_id':op,'proof_kind':'provider_vm_stopped','power_state':self.power,'revision':9,'commit_sha256':'a'*64,'binding_sha256':'b'*64}
    def isolate(self,op,frozen):self.call('isolate');return self.proof(op)
    def physical_proof(self,op):self.call('physical_proof');return self.proof(op)
    def reconcile_nodes(self,*args):self.call('reconcile_nodes')
    def advance_nodes(self,*args):self.call('advance_nodes')
    def promote(self,*args):self.call('promote');return {'holder':'IAD','epoch':2,'revision':9,'phase':'active','sha256':'a'*64}
    def restore_destination(self,*args):self.call('restore_destination')
    def activate_destination(self,*args):self.call('activate_destination')
    def destination_healthy(self,*args):self.call('destination_healthy');return True
    def current_state(self):self.call('current_state');return {'holder':'IAD','epoch':2,'revision':10,'phase':'active','sha256':'c'*64}
    def commit_role(self,*args):self.call('commit_role')


class WholeHostTransitionTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name);self.backend=Backend();self.transition=w.Transition(self.root,self.backend)
        self.operation='d'*32
    def journal(self):return json.loads((self.root/'operations'/self.operation/'whole-host/journal.json').read_text())
    def test_whole_host_takeover_never_requires_source_ssh_or_live_source_export(self):
        result=self.transition.execute(self.operation)
        self.assertEqual(result['phase'],'active');self.assertEqual(result['acknowledged_state_loss'],0)
        self.assertEqual(result['frozen_revision'],9);self.assertEqual(result['current_revision'],10)
        self.assertLess(self.backend.calls.index('freeze'),self.backend.calls.index('isolate'))
        self.assertLess(self.backend.calls.index('advance_nodes'),self.backend.calls.index('promote'))
        self.assertLess(self.backend.calls.index('promote'),self.backend.calls.index('activate_destination'))
    def test_unknown_physical_action_latches_and_cannot_be_reissued(self):
        self.backend.fail='isolate'
        with self.assertRaises(TimeoutError):self.transition.execute(self.operation)
        self.assertEqual(self.journal()['phase'],'physical_fence_pending')
        self.backend.fail=None
        with self.assertRaises(RuntimeError):self.transition.execute(self.operation)
        self.assertEqual(self.backend.calls.count('isolate'),1)
        self.assertNotIn('promote',self.backend.calls)
    def test_provider_running_cannot_promote_destination(self):
        self.backend.power='running'
        with self.assertRaises(RuntimeError):self.transition.execute(self.operation)
        self.assertNotIn('advance_nodes',self.backend.calls);self.assertNotIn('promote',self.backend.calls)
    def test_node_unknown_outcome_prevents_authority_promotion(self):
        self.backend.fail='advance_nodes'
        with self.assertRaises(TimeoutError):self.transition.execute(self.operation)
        self.assertEqual(self.journal()['phase'],'nodes_pending');self.assertNotIn('promote',self.backend.calls)
    def test_restore_failure_preserves_new_authority_but_never_starts_unverified_service(self):
        self.backend.fail='restore_destination'
        with self.assertRaises(TimeoutError):self.transition.execute(self.operation)
        self.assertEqual(self.journal()['phase'],'projection_pending');self.assertNotIn('activate_destination',self.backend.calls)
    def test_healthy_primary_is_rejected_before_a_transaction_or_power_action(self):
        self.backend.primary_healthy=True
        with self.assertRaises(RuntimeError):self.transition.execute(self.operation)
        self.assertEqual(self.backend.calls,['preflight'])
        self.assertFalse((self.root/'operations').exists())


class NativePreflightTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.readiness={'source':'LAX','destination':'IAD',**{key:True for key in (
            'all_registered_writers_transactional','source_epoch_startup_guard_verified',
            'node_epoch_gate_verified','committed_authority_verified','independent_control_verified')}}
        raw=json.dumps(self.readiness).encode()
        path=self.root/'whole-host-readiness.json';path.write_bytes(raw);path.chmod(0o600)
        self.backend=object.__new__(w.NativeBackend)
        self.backend.policy={'enabled':True,'source_readiness_sha256':w.ha.digest(raw)}
        self.backend.native=SimpleNamespace(peer='93.179.112.188')
        self.backend.root=self.root
        self.backend.control=SimpleNamespace(data=self.root,verified_policy=Mock(),
            marker=Mock(return_value={'phase':'writers_stopped'}),state=Mock(return_value=w.ha.STOPPED))
        self.status={'holder':'LAX','epoch':1,'revision':9,'phase':'active','sha256':'a'*64}
        self.backend.authority_command=Mock(return_value=dict(self.status,
            independent_primary_unhealthy=True,independent_source_ssh_unavailable=True))
        self.backend.client=SimpleNamespace(request=Mock(return_value=(self.status,b'')))
        self.health=patch.object(w,'primary_healthy',return_value=False).start()
        self.connection=patch.object(w.socket,'create_connection',side_effect=OSError('fixture unreachable')).start()
        self.addCleanup(patch.stopall)
    def check(self):return self.backend.preflight('d'*32)
    def test_success_uses_pure_observers_and_does_not_import_monitor_or_send_power(self):
        with patch.object(w,'sibling',side_effect=AssertionError('preflight must not import a monitor')):
            self.assertEqual(self.check(),self.status)
        self.backend.authority_command.assert_called_once_with('observe')
    def test_disabled_policy_and_wrong_source_do_not_probe_or_freeze(self):
        self.backend.policy['enabled']=False
        with self.assertRaises(RuntimeError):self.check()
        self.backend.policy['enabled']=True;self.backend.native.peer='fixture.invalid'
        with self.assertRaises(RuntimeError):self.check()
        self.health.assert_not_called();self.backend.authority_command.assert_not_called()
    def test_unresolved_active_role_or_incomplete_stop_marker_blocks_before_observation(self):
        (self.root/'ACTIVE').write_text('{}')
        with self.assertRaises(RuntimeError):self.check()
        (self.root/'ACTIVE').unlink();self.backend.control.marker.return_value={'phase':'stop_pending'}
        with self.assertRaises(RuntimeError):self.check()
        self.health.assert_not_called()
    def test_readiness_hash_change_or_missing_writer_attestation_blocks(self):
        path=self.root/'whole-host-readiness.json';path.write_bytes(b'{}')
        with self.assertRaises(RuntimeError):self.check()
        self.backend.policy['source_readiness_sha256']=w.ha.digest(b'{}')
        with self.assertRaises(RuntimeError):self.check()
        self.health.assert_not_called()
    def test_healthy_http_or_reachable_ssh_never_contacts_authority_for_freeze(self):
        self.health.return_value=True
        with self.assertRaises(RuntimeError):self.check()
        self.health.return_value=False;self.connection.side_effect=None
        with self.assertRaises(RuntimeError):self.check()
        self.backend.authority_command.assert_not_called()
    def test_independent_observer_or_different_revision_blocks(self):
        for change in ({'independent_primary_unhealthy':False},
                       {'independent_source_ssh_unavailable':False},{'revision':10}):
            remote=dict(self.status,independent_primary_unhealthy=True,independent_source_ssh_unavailable=True)
            remote.update(change);self.backend.authority_command.return_value=remote
            with self.assertRaises(RuntimeError):self.check()
