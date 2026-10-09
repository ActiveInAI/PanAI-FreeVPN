import importlib.util
from pathlib import Path
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from threading import Event

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('node_gate',ROOT/'scripts/panel-ha-node-gate.py')
g=importlib.util.module_from_spec(spec);spec.loader.exec_module(g)
PAYLOAD={'uuid':'11111111-1111-4111-8111-111111111111','alias':'fixture','present':True}


class NodeGateTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name);self.gate=g.Gate(self.root)
        self.gate.initialize('LAX',1,'a'*32)
    def apply(self,op='b'*32,sequence=1,execute=lambda *args:True,holder='LAX',epoch=1):
        return self.gate.apply(holder,epoch,sequence,op,'user',PAYLOAD,execute)
    def test_same_operation_receipt_never_reexecutes(self):
        called=[];self.apply(execute=lambda *args:called.append(1) or True)
        receipt=self.apply(execute=lambda *args:called.append(2) or True)
        self.assertTrue(receipt['historical_receipt']);self.assertEqual(called,[1])
    def test_prior_operation_cannot_replay_after_newer_effect(self):
        self.apply();self.apply(op='c'*32,sequence=2)
        called=[];result=self.apply(execute=lambda *args:called.append(1) or True)
        self.assertTrue(result['historical_receipt']);self.assertEqual(called,[])
        with self.assertRaises(RuntimeError):self.apply(op='d'*32,sequence=1)

    def test_successor_can_read_every_completed_operation_in_an_unacknowledged_batch(self):
        self.apply();self.apply(op='c'*32,sequence=2)
        self.gate.advance('LAX',1,'IAD','d'*32)
        for sequence,operation in ((1,'b'*32),(2,'c'*32)):
            receipt=self.gate.receipt('IAD',2,'LAX',1,sequence,operation,'user',PAYLOAD)
            self.assertEqual(receipt['phase'],'done')
    def test_stale_generation_cannot_execute_even_a_historical_operation(self):
        self.apply();self.gate.advance('LAX',1,'IAD','c'*32)
        with self.assertRaises(RuntimeError):self.apply()
        self.apply(op='d'*32,sequence=2,holder='IAD',epoch=2)
    def test_unknown_effect_blocks_later_effects_and_role_transfer(self):
        called=[]
        def unknown(*args):called.append(1);raise TimeoutError('fixture timeout')
        with self.assertRaises(TimeoutError):self.apply(execute=unknown)
        with self.assertRaises(RuntimeError):self.apply(execute=unknown)
        with self.assertRaises(RuntimeError):self.apply(op='c'*32,sequence=2)
        with self.assertRaises(RuntimeError):self.gate.advance('LAX',1,'IAD','d'*32)
        self.assertEqual(called,[1])
    def test_readonly_reconciliation_releases_exact_pending_operation(self):
        with self.assertRaises(RuntimeError):self.apply(execute=lambda *args:False)
        with self.assertRaises(RuntimeError):self.gate.reconcile('LAX',1,1,'b'*32,'user',PAYLOAD,lambda *args:False)
        receipt=self.gate.reconcile('LAX',1,1,'b'*32,'user',PAYLOAD,lambda *args:True)
        self.assertTrue(receipt['reconciled_read_only'])
        self.gate.advance('LAX',1,'IAD','c'*32)
    def test_inflight_effect_drains_before_generation_advance(self):
        entered=Event();release=Event();advanced=Event()
        def execute(*args):entered.set();self.assertTrue(release.wait(3));return True
        def advance():self.gate.advance('LAX',1,'IAD','c'*32);advanced.set()
        with ThreadPoolExecutor(max_workers=2) as pool:
            effect=pool.submit(self.apply,execute=execute);self.assertTrue(entered.wait(3))
            transfer=pool.submit(advance);self.assertFalse(advanced.wait(.03));release.set()
            effect.result(timeout=3);transfer.result(timeout=3)
        with self.assertRaises(RuntimeError):self.apply(op='d'*32,sequence=2)
    def test_journal_contains_binding_but_no_account_or_subscription_content(self):
        self.apply();raw=(self.root/'effect.json').read_text()
        self.assertNotIn(PAYLOAD['uuid'],raw);self.assertNotIn(PAYLOAD['alias'],raw)
    def test_payloads_cannot_select_paths_commands_or_invalid_addresses(self):
        for kind,payload in [('shell',{'cmd':'true'}),('subscription',{'subid':'../fixture','links':'x','config':'','present':True}),('user',dict(PAYLOAD,alias='$(fixture) x'))]:
            with self.subTest(kind=kind),self.assertRaises(RuntimeError):g.validate_effect(kind,payload)
        firewall={key:[] for key in ('block4','block6','throttle4','throttle6','node4','node6','slow4','slow6')}
        firewall['block4']=['192.0.2.1; true']
        with self.assertRaises(ValueError):g.validate_effect('firewall',firewall)
    def test_reprovisioning_and_wrong_generation_are_refused(self):
        with self.assertRaises(RuntimeError):self.gate.initialize('LAX',1,'b'*32)
        with self.assertRaises(RuntimeError):self.gate.advance('LAX',2,'IAD','b'*32)

    def test_trusted_frozen_controller_can_inspect_predecessor_after_source_disappears(self):
        with self.assertRaises(RuntimeError):self.apply(execute=lambda *args:False)
        intent={'source':'LAX','source_epoch':1,'sequence':1,'operation_id':'b'*32,
                'kind':'user','target':'USA-IAD-A1','payload':PAYLOAD}
        checkpoint={'phase':'fencing_pending','operation_id':'c'*32,'holder':'LAX','epoch':1,
                    'commit_sha256':'a'*64,'records':{'ha-effects.json':{'intents':{'b'*32:intent}}}}
        self.gate.reconcile_frozen('c'*32,'USA-IAD-A1',intent,lambda operation:checkpoint,lambda *args:True)
        self.gate.advance('LAX',1,'IAD','c'*32)
        self.assertEqual(self.gate.generation()['epoch'],2)

    def test_frozen_controller_cannot_inspect_an_uncommitted_or_mismatched_intent(self):
        with self.assertRaises(RuntimeError):self.apply(execute=lambda *args:False)
        intent={'source':'LAX','source_epoch':1,'sequence':1,'operation_id':'b'*32,
                'kind':'user','target':'USA-IAD-A1','payload':PAYLOAD}
        checkpoint={'phase':'fencing_pending','operation_id':'c'*32,'holder':'LAX','epoch':1,
                    'commit_sha256':'a'*64,'records':{'ha-effects.json':{'intents':{}}}}
        called=[]
        with self.assertRaises(RuntimeError):
            self.gate.reconcile_frozen('c'*32,'USA-IAD-A1',intent,lambda operation:checkpoint,lambda *args:called.append(1) or True)
        self.assertEqual(called,[])

    def test_partial_declarative_effect_can_be_repaired_once_with_exact_frozen_identity(self):
        with self.assertRaises(RuntimeError):self.apply(execute=lambda *args:False)
        intent={'source':'LAX','source_epoch':1,'sequence':1,'operation_id':'b'*32,
                'kind':'user','target':'USA-IAD-A1','payload':PAYLOAD}
        checkpoint={'phase':'fencing_pending','operation_id':'c'*32,'holder':'LAX','epoch':1,
                    'commit_sha256':'a'*64,'records':{'ha-effects.json':{'intents':{'b'*32:intent}}}}
        present=[False];calls=[]
        def repair(*args):calls.append(1);present[0]=True;return True
        result=self.gate.reconcile_frozen('c'*32,'USA-IAD-A1',intent,lambda operation:checkpoint,
                                         lambda *args:present[0],repair)
        self.assertEqual(result['phase'],'done');self.assertEqual(calls,[1])
        self.gate.advance('LAX',1,'IAD','c'*32)

    def test_partial_repair_unknown_outcome_cannot_be_automatically_repeated(self):
        with self.assertRaises(RuntimeError):self.apply(execute=lambda *args:False)
        intent={'source':'LAX','source_epoch':1,'sequence':1,'operation_id':'b'*32,
                'kind':'user','target':'USA-IAD-A1','payload':PAYLOAD}
        checkpoint={'phase':'fencing_pending','operation_id':'c'*32,'holder':'LAX','epoch':1,
                    'commit_sha256':'a'*64,'records':{'ha-effects.json':{'intents':{'b'*32:intent}}}}
        calls=[]
        def repair(*args):calls.append(1);raise TimeoutError('fixture unknown repair')
        for attempt in range(2):
            with self.assertRaises((RuntimeError,TimeoutError)):
                self.gate.reconcile_frozen('c'*32,'USA-IAD-A1',intent,lambda operation:checkpoint,lambda *args:False,repair)
        self.assertEqual(calls,[1])

    def test_unknown_disconnect_is_not_repeated_or_reported_as_success_during_transfer(self):
        import sys
        sys.path.insert(0,str(ROOT/'panel-api'))
        with self.assertRaises(RuntimeError):self.gate.apply('LAX',1,1,'b'*32,'kick',PAYLOAD,lambda *args:False)
        intent={'source':'LAX','source_epoch':1,'sequence':1,'operation_id':'b'*32,
                'kind':'kick','target':'USA-IAD-A1','payload':PAYLOAD}
        checkpoint={'phase':'fencing_pending','operation_id':'c'*32,'holder':'LAX','epoch':1,'commit_sha256':'a'*64,
            'records':{'ha-effects.json':{'intents':{'b'*32:intent}},
                       'roster.json':{PAYLOAD['uuid']:{'name':'fixture','enable':True}},
                       'panel-shared-config.json':{'nodes':[{'code':'USA-IAD-A1','address':'192.0.2.2'}]}}}
        called=[]
        def repair(kind,payload):called.append(kind);return True
        present=[False]
        def inspect(kind,payload):
            self.assertEqual(kind,'user')
            result=present[0];present[0]=True;return result
        receipt=self.gate.reconcile_frozen('c'*32,'USA-IAD-A1',intent,lambda operation:checkpoint,inspect,repair)
        self.assertEqual(receipt['phase'],'aborted_unconfirmed');self.assertEqual(called,['user'])
        self.gate.advance('LAX',1,'IAD','c'*32)

    def test_receipts_are_not_pruned_until_their_intents_are_confirmed_absent(self):
        self.apply();self.apply(op='c'*32,sequence=2)
        checkpoint={'phase':'active','holder':'LAX','epoch':1,'sha256':'a'*64,
                    'records':{'ha-effects.json':{'intents':{'b'*32:{}}}}}
        self.assertEqual(self.gate.compact_receipts(lambda:checkpoint),0)
        checkpoint['records']['ha-effects.json']['intents']={}
        self.assertEqual(self.gate.compact_receipts(lambda:checkpoint),1)
        with self.assertRaises(RuntimeError):self.apply()
