import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('watch',ROOT/'server/standby/panel-ha-watch.py')
w=importlib.util.module_from_spec(spec);spec.loader.exec_module(w)
class WatchTests(unittest.TestCase):
    def test_healthy_primary_does_not_trigger_transition(self):self.assertEqual(w.decision({},True,False,500),'healthy')
    def test_startup_grace_and_confirmed_unavailability(self):
        self.assertEqual(w.decision({'unavailable_since':400},False,False,500),'observe')
        self.assertEqual(w.decision({'unavailable_since':100},False,False,500),'takeover')
    def test_unknown_attempt_never_replays_even_if_primary_recovers(self):
        for phase in ['attempt_pending','requires_reconciliation']:
            self.assertEqual(w.decision({'phase':phase},True,False,500),'reconcile')
    def test_existing_active_marker_prevents_duplicate_takeover(self):self.assertEqual(w.decision({},False,True,500),'active')


class WatchRoundTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        spec=importlib.util.spec_from_file_location('watch_test_control',ROOT/'scripts/panel-ha-control.py')
        self.ha=importlib.util.module_from_spec(spec);spec.loader.exec_module(self.ha)
        self.op='b'*32
        self.ha.atomic(self.root/'verified-monitor-state.json',{'phase':'observing','unavailable_since':100})
        for target,value in [('ROOT',self.root),('primary_healthy',lambda:False)]:
            p=patch.object(w,target,value);p.start();self.addCleanup(p.stop)
        self.clock=patch.object(w.time,'time',return_value=500);self.clock.start();self.addCleanup(self.clock.stop)
        self.nonce=patch.object(w.uuid,'uuid4',return_value=SimpleNamespace(hex=self.op));self.nonce.start();self.addCleanup(self.nonce.stop)
        self.notifier=patch.object(w,'notify');self.notify=self.notifier.start();self.addCleanup(self.notifier.stop)
        self.healthy=patch.object(self.ha,'api_healthy',return_value=True);self.api=self.healthy.start();self.addCleanup(self.healthy.stop)
        p=patch.object(w,'WHOLE_POLICY',self.root/'whole-host-policy.json');p.start();self.addCleanup(p.stop)

    def complete(self,*args,**kwargs):
        directory=self.root/'operations'/self.op/'transition';directory.mkdir(parents=True)
        record={'operation_id':self.op,'phase':'active','snapshot_sha256':'c'*64}
        self.ha.atomic(self.root/'ACTIVE',record)
        self.ha.atomic(directory/'journal.json',dict(record,direction='takeover',mode='automatic'))
        return subprocess.CompletedProcess(args,0,json.dumps({'operation_id':self.op,'phase':'active'}).encode(),b'')

    def state(self):return json.loads((self.root/'verified-monitor-state.json').read_text())

    def test_success_requires_durable_role_and_live_api_then_notifies_once(self):
        with patch.object(w.subprocess,'run',side_effect=self.complete) as engine:
            w.run_round(self.ha);w.run_round(self.ha)
        self.assertEqual(engine.call_count,1)
        self.assertEqual(self.state()['phase'],'active')
        self.assertEqual(self.notify.call_count,1)
        self.assertIn('--mode',engine.call_args.args[0])
        self.assertEqual(engine.call_args.args[0][-1],'automatic')

    def test_stdout_success_without_role_receipt_is_not_success(self):
        result=subprocess.CompletedProcess([],0,json.dumps({'operation_id':self.op,'phase':'active'}).encode(),b'')
        with patch.object(w.subprocess,'run',return_value=result) as engine:
            with self.assertRaises(SystemExit):w.run_round(self.ha)
            w.run_round(self.ha)
        self.assertEqual(engine.call_count,1)
        self.assertEqual(self.state()['phase'],'requires_reconciliation')
        self.assertNotIn('已验证自动接管完成',self.notify.call_args.args[1])

    def test_timeout_is_latched_even_after_primary_recovers(self):
        with patch.object(w.subprocess,'run',side_effect=subprocess.TimeoutExpired('fixture',240)) as engine:
            with self.assertRaises(SystemExit):w.run_round(self.ha)
            with patch.object(w,'primary_healthy',return_value=True):w.run_round(self.ha)
        self.assertEqual(engine.call_count,1)
        self.assertEqual(self.state()['phase'],'requires_reconciliation')

    def test_failed_engine_never_sends_success(self):
        with patch.object(w.subprocess,'run',return_value=subprocess.CompletedProcess([],1,b'',b'')):
            with self.assertRaises(SystemExit):w.run_round(self.ha)
        self.assertEqual(self.state()['phase'],'requires_reconciliation')
        self.assertNotIn('已验证自动接管完成',self.notify.call_args.args[1])

    def test_completion_rejects_mismatched_snapshot_and_inactive_api(self):
        result=json.loads(self.complete().stdout)
        self.api.return_value=False
        with self.assertRaises(RuntimeError):w.verify_completion(self.ha,self.op,result)
        self.api.return_value=True
        path=self.root/'ACTIVE';record=json.loads(path.read_text());record['snapshot_sha256']='d'*64
        self.ha.atomic(path,record)
        with self.assertRaises(RuntimeError):w.verify_completion(self.ha,self.op,result)

    def test_notification_failure_keeps_verified_active_without_resend(self):
        self.notify.side_effect=RuntimeError('fixture notification unavailable')
        with patch.object(w.subprocess,'run',side_effect=self.complete) as engine:
            with self.assertRaises(SystemExit):w.run_round(self.ha)
            w.run_round(self.ha)
        self.assertEqual(self.state()['phase'],'active')
        self.assertEqual(engine.call_count,1)
        self.assertEqual(self.notify.call_count,1)

    def test_healthy_primary_and_maintenance_never_call_engine(self):
        with patch.object(w.subprocess,'run') as engine:
            with patch.object(w,'primary_healthy',return_value=True):w.run_round(self.ha)
            (self.root/'MAINTENANCE').touch()
            w.run_round(self.ha)
        engine.assert_not_called();self.notify.assert_not_called()

    def test_world_readable_lock_is_rejected_before_probe(self):
        path=self.root/'monitor.lock';path.touch();path.chmod(0o644)
        with patch.object(w.subprocess,'run') as engine:
            with self.assertRaises(RuntimeError):w.run_round(self.ha)
        engine.assert_not_called()

    def complete_whole(self,*args,**kwargs):
        directory=self.root/'operations'/self.op/'whole-host';directory.mkdir(parents=True)
        record={'operation_id':self.op,'phase':'active','snapshot_sha256':'c'*64,'authority_epoch':2,
                'source':'LAX','destination':'IAD'}
        self.ha.atomic(self.root/'ACTIVE',dict(record,whole_host=True))
        self.ha.atomic(directory/'journal.json',record)
        return subprocess.CompletedProcess(args,0,json.dumps(record).encode(),b'')
    def test_disabled_whole_policy_never_falls_back_to_legacy_takeover(self):
        self.ha.atomic(w.WHOLE_POLICY,{'enabled':False})
        with patch.object(w.subprocess,'run') as engine:w.run_round(self.ha)
        engine.assert_not_called();self.notify.assert_not_called()
        self.assertEqual(self.state()['phase'],'observing')
    def test_whole_takeover_requires_matching_durable_generation_and_notifies_once(self):
        self.ha.atomic(w.WHOLE_POLICY,{'enabled':True})
        with patch.object(w.subprocess,'run',side_effect=self.complete_whole) as engine:
            w.run_round(self.ha);w.run_round(self.ha)
        self.assertEqual(engine.call_args.args[0],['/usr/bin/python3',str(w.WHOLE_ENGINE),self.op])
        self.assertEqual(engine.call_count,1);self.assertEqual(self.notify.call_count,1)
    def test_whole_journal_with_wrong_generation_cannot_announce_success(self):
        result=json.loads(self.complete_whole().stdout)
        path=self.root/'operations'/self.op/'whole-host/journal.json'
        value=json.loads(path.read_text());value['authority_epoch']=3;self.ha.atomic(path,value)
        with self.assertRaises(RuntimeError):w.verify_completion(self.ha,self.op,result)
    def test_unprotected_whole_policy_is_rejected_before_engine(self):
        w.WHOLE_POLICY.write_text('{"enabled":true}');w.WHOLE_POLICY.chmod(0o644)
        with patch.object(w.subprocess,'run') as engine:
            with self.assertRaises(RuntimeError):w.run_round(self.ha)
        engine.assert_not_called();self.notify.assert_not_called()
