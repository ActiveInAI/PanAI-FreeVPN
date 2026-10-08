from contextlib import contextmanager
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('transition',ROOT/'scripts/panel-ha-transition.py')
t=importlib.util.module_from_spec(spec);spec.loader.exec_module(t)

class Backend:
    def __init__(self):self.events=[];self.proof_ok=True;self.health=True;self.stop_unknown=False;self.fail_preflight=False
    @contextmanager
    def operation_lock(self):yield
    def preflight(self,direction,mode):
        self.events.append('preflight')
        if self.fail_preflight:raise RuntimeError('source drift')
    def reserve_role(self,*args):self.events.append('reserve')
    def stop_source(self,op,allow_healthy=False):
        self.events.append(('stop_source',allow_healthy))
        if self.stop_unknown:raise TimeoutError('unknown stop outcome')
        return self.source_proof(op)
    def source_proof(self,op):
        return {'operation_id':op,'fence_operation_id':op,'fence_phase':'writers_stopped','writer_policy_verified':True,'safe_to_takeover':self.proof_ok}
    def stop_destination(self,op):self.events.append('stop_destination')
    def source_snapshot(self,op):
        records={name:{} for name in t.ha.STATE_FILES[:4]}
        value={'schema':1,'operation_id':op,'manifest':{name:t.ha.digest(b'{}') for name in records},'records':records,'absent_files':list(set(t.ha.STATE_FILES)-set(records))}
        self.raw=json.dumps(value).encode();return {'snapshot_sha256':t.ha.digest(self.raw)}
    def source_export(self,*args):return self.raw
    def receive(self,*args):self.events.append('receive')
    def verify_import(self,*args):self.events.append('verify_import')
    def authorize_destination(self,*args):self.events.append('authorize')
    def start_destination(self,*args):self.events.append('start')
    def destination_healthy(self,*args):return self.health
    def commit_role(self,*args):self.events.append('commit')

class TransitionTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name)
        self.backend=Backend();self.transition=t.Transition(self.root,self.backend);self.op='a'*32
    def test_planned_handover_orders_reservation_stop_import_and_activation(self):
        result=self.transition.execute(self.op,'takeover')
        self.assertEqual(result['phase'],'active')
        self.assertLess(self.backend.events.index('reserve'),self.backend.events.index(('stop_source',True)))
        self.assertLess(self.backend.events.index('receive'),self.backend.events.index('authorize'))
        self.assertLess(self.backend.events.index('start'),self.backend.events.index('commit'))
    def test_automatic_mode_cannot_force_healthy_stop(self):
        self.transition.execute(self.op,'takeover','automatic')
        self.assertIn(('stop_source',False),self.backend.events)
    def test_unknown_stop_retains_journal_and_cannot_replay(self):
        self.backend.stop_unknown=True
        with self.assertRaises(TimeoutError):self.transition.execute(self.op,'takeover')
        with self.assertRaises(RuntimeError):self.transition.execute(self.op,'takeover')
        self.assertNotIn('start',self.backend.events)
    def test_bad_source_proof_never_authorizes_destination(self):
        self.backend.proof_ok=False
        with self.assertRaises(RuntimeError):self.transition.execute(self.op,'failback')
        self.assertNotIn('authorize',self.backend.events)
    def test_failed_health_retains_activation_pending_without_commit(self):
        self.backend.health=False
        with self.assertRaises(RuntimeError):self.transition.execute(self.op,'takeover')
        journal=self.root/'operations'/self.op/'transition/journal.json'
        self.assertEqual(json.loads(journal.read_text())['phase'],'activation_pending')
        self.assertNotIn('commit',self.backend.events)
    def test_preflight_failure_never_stops_either_host(self):
        self.backend.fail_preflight=True
        with self.assertRaises(RuntimeError):self.transition.execute(self.op,'takeover')
        self.assertEqual(self.backend.events,['preflight'])
