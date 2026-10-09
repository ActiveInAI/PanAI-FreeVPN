import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
s=importlib.util.spec_from_file_location('provider_fence',ROOT/'scripts/panel-provider-fence.py')
f=importlib.util.module_from_spec(s);s.loader.exec_module(f)


class ProviderFenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name);self.path=self.root/'provider.json'
        self.cfg={'schema':1,'source':'LAX','expected_ip':f.ADDRESS,'veid':'12345','api_key':'fixture-only-'+'x'*24,'allow_stop':True}
        self.path.write_text(json.dumps(self.cfg));self.path.chmod(0o600)
        self.calls=[];self.state='Running';self.stop_timeout=False;self.change_checkpoint=False
        self.provider=f.Provider(self.path,self.transport)
        self.op='a'*32;self.now=0
        self.fence=f.Fence(self.root,self.provider,self.ready,clock=lambda:self.now,pause=self.pause)
    def pause(self,seconds):self.now+=seconds
    def ready(self,operation):
        return {'operation_id':operation,'source':'LAX','primary_unhealthy':True,
                'independent_observer_unhealthy':True,'startup_writer_guard_verified':True,
                'committed_checkpoint_frozen':True,'destination_ready':True,
                'revision':4 if not self.change_checkpoint else 5,'commit_sha256':'b'*64}
    def transport(self,cfg,action):
        self.calls.append(action)
        if action=='stop':
            if self.stop_timeout:raise f.UnknownFenceOutcome('fixture lost reply')
            self.state='Stopped'
            return {'error':0}
        return {'error':0,'vm_type':'kvm','veid':'12345','ip_addresses':[f.ADDRESS],'ve_status':self.state,'suspended':False}
    def test_fence_checks_binding_then_stops_once_and_confirms_off(self):
        proof=self.fence.execute(self.op)
        self.assertEqual(proof['proof_kind'],'provider_vm_stopped')
        self.assertEqual(proof['power_state'],'stopped')
        self.assertEqual(self.calls,['getLiveServiceInfo','stop','getLiveServiceInfo'])
        self.assertEqual(proof['revision'],4)
        with self.assertRaises(f.UnknownFenceOutcome):self.fence.execute(self.op)
        self.assertEqual(self.calls.count('stop'),1)
    def test_read_only_reconciliation_never_repeats_power_action(self):
        self.fence.execute(self.op)
        result=self.fence.reconcile(self.op)
        self.assertTrue(result['read_only']);self.assertEqual(result['power_state'],'stopped')
        self.assertEqual(self.calls.count('stop'),1)
    def test_unknown_stop_reply_is_latched_without_retry(self):
        self.stop_timeout=True
        with self.assertRaises(f.UnknownFenceOutcome):self.fence.execute(self.op)
        with self.assertRaises(f.UnknownFenceOutcome):self.fence.execute(self.op)
        journal=json.loads((self.root/'operations'/self.op/'provider-fence/journal.json').read_text())
        self.assertEqual(journal['phase'],'stop_pending');self.assertEqual(self.calls.count('stop'),1)
    def test_disabled_policy_never_sends_provider_action(self):
        self.provider.config['allow_stop']=False
        with self.assertRaises(RuntimeError):self.fence.execute(self.op)
        self.assertEqual(self.calls,[])
    def test_incomplete_ready_or_healthy_witness_prevents_any_power_action(self):
        for key in ['primary_unhealthy','independent_observer_unhealthy','startup_writer_guard_verified',
                    'committed_checkpoint_frozen','destination_ready']:
            self.fence.readiness=lambda op,key=key:self.ready(op)|{key:False}
            with self.assertRaises(RuntimeError):self.fence.execute(self.op)
        self.assertEqual(self.calls,[])
    def test_wrong_vm_or_IP_binding_prevents_stop(self):
        for changes in [{'veid':'54321'},{'ip_addresses':['192.0.2.1']},{'vm_type':'ovz'},{'suspended':True}]:
            self.provider.transport=lambda cfg,action,changes=changes:self.transport(cfg,action)|changes
            with self.assertRaises(RuntimeError):self.fence.execute(self.op)
        self.assertNotIn('stop',self.calls)
    def test_unknown_power_state_never_stops_or_promotes(self):
        self.state='Ambiguous'
        with self.assertRaises(RuntimeError):self.fence.execute(self.op)
        self.assertNotIn('stop',self.calls)
    def test_existing_startup_is_not_interrupted(self):
        self.state='Starting'
        with self.assertRaises(RuntimeError):self.fence.execute(self.op)
        self.assertNotIn('stop',self.calls)
    def test_stopped_observation_is_validated_without_second_stop(self):
        self.state='STOPPED';proof=self.fence.execute(self.op)
        self.assertEqual(proof['power_state'],'stopped');self.assertNotIn('stop',self.calls)
    def test_checkpoint_change_after_stop_does_not_authorize_activation(self):
        old=self.transport
        def changed(cfg,action):
            value=old(cfg,action)
            if action=='stop':self.change_checkpoint=True
            return value
        self.provider.transport=changed
        with self.assertRaises(f.UnknownFenceOutcome):self.fence.execute(self.op)
        journal=json.loads((self.root/'operations'/self.op/'provider-fence/journal.json').read_text())
        self.assertEqual(journal['phase'],'stop_pending')
    def test_deadline_does_not_force_kill_or_retry(self):
        self.provider.transport=lambda cfg,action:({'error':0} if action=='stop' else self.transport(cfg,action))
        with self.assertRaises(f.UnknownFenceOutcome):self.fence.execute(self.op,deadline_seconds=3)
        self.assertNotIn('kill',self.calls)
    def test_secret_is_never_in_proof_or_journal(self):
        result=self.fence.execute(self.op)
        text=json.dumps(result)+(self.root/'operations'/self.op/'provider-fence/journal.json').read_text()
        self.assertNotIn(self.cfg['api_key'],text);self.assertNotIn('api_key',text)
    def test_unprotected_configuration_is_rejected(self):
        self.path.chmod(0o644)
        with self.assertRaises(RuntimeError):f.Provider(self.path,self.transport)
