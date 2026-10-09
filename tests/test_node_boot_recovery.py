import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'panel-api'))
import panai_ha_state as state
import panai_ha_effects as effects
import panai_node_boot as boot
ng=state.load_node_protocol();protocol=state.load_protocol();a=protocol.rpc.authority
UID='11111111-1111-4111-8111-111111111111'
OLD='22222222-2222-4222-8222-222222222222'


class Observer:
    def __init__(self,records,holder='IAD',epoch=2):
        self.holder=holder;self.epoch=epoch;self.phase='active';self.records=records
    def request(self,action,**fields):
        raw=a.encoded({'schema':1,'operation_id':'a'*32,'records':self.records,
            'manifest':{name:a.ha.digest(a.encoded(value)) for name,value in self.records.items()},
            'absent_files':sorted(set(a.ha.STATE_FILES)-set(self.records))})
        status={'holder':self.holder,'epoch':self.epoch,'revision':4,'phase':self.phase,'sha256':a.ha.digest(raw),
                'checkpoint_operation_id':'a'*32,'covered_sequence':self.records.get('ha-effects.json',{}).get('next_sequence',1)-1}
        return status,raw if action=='snapshot' else b''


class FakeExecutor(effects.Executor):
    def __init__(self,config,sub):
        super().__init__('USA-LAX-A1',config,sub);self.running={};self.firewall_value=None
    def firewall(self,payload):self.firewall_value=payload;return True
    def inspect_firewall(self,payload):return self.firewall_value==payload
    def runtime_users(self):return self.running


class NodeBootRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);root=Path(self.tmp.name)
        gate_root=root/'gate';gate_root.mkdir(mode=0o700);self.gate=ng.Gate(gate_root);self.gate.initialize('LAX',1,'a'*32)
        self.gate.ha.atomic(gate_root/'boot-identity.json',{'boot_id':'prior-kernel'})
        self.gate.ha.atomic(gate_root/'managed-users.json',[UID,OLD])
        self.config=root/'config.json';self.config.write_text(json.dumps({'inbounds':[{'tag':'vless-in','settings':{'clients':[{'id':OLD,'email':'retired'}]},'streamSettings':{}}]}));self.config.chmod(0o640)
        self.sub=root/'sub';self.sub.mkdir();(self.sub/'u87654321').write_text('old-subscription')
        (self.sub/'u87654321.json').write_text('{}')
        nodes=[{'code':'USA-LAX-A1','address':effects.NODES['USA-LAX-A1'],'port':443,'encryption':'fixture','sni':'example.invalid','pbk':'fixture1','sid':'00000001'},
               {'code':'USA-IAD-A1','address':effects.NODES['USA-IAD-A1'],'port':443,'encryption':'fixture','sni':'example.invalid','pbk':'fixture2','sid':'00000002'}]
        self.records={name:{} for name in a.ha.STATE_FILES[:4]}
        self.records.update({'roster.json':{UID:{'name':'fixture','subid':'u12345678','enable':True}},
            'panel-shared-config.json':{'nodes':nodes,'roles':{'business':['USA-IAD-A1','USA-LAX-A1']}},
            'ha-effects.json':{'next_sequence':3,'intents':{}},
            'ha-node-status.json':{'nodes':{'USA-LAX-A1':{'phase':'isolated','declared_by':'IAD','declared_epoch':2,'operation_id':'b'*32}}}})
        self.observer=Observer(self.records);self.executor=FakeExecutor(self.config,self.sub)
        self.boot=boot.Boot(self.gate,self.observer,self.executor,boot_id=lambda:'new-kernel',stopped=lambda:True)
    def start_runtime(self):
        clients=json.loads(self.config.read_text())['inbounds'][0]['settings']['clients']
        self.executor.running={client['email']:client['id'] for client in clients}
    def test_changed_kernel_restores_latest_authorized_accounts_and_revokes_old_subscriptions(self):
        result=self.boot.prepare();self.assertEqual(result['epoch'],2)
        clients=json.loads(self.config.read_text())['inbounds'][0]['settings']['clients']
        self.assertEqual({client['id'] for client in clients},{UID})
        self.assertFalse((self.sub/'u87654321').exists());self.assertFalse((self.sub/'u87654321.json').exists())
        self.assertTrue((self.sub/'u12345678').exists());self.assertEqual(self.config.stat().st_mode&0o777,0o640)
        self.start_runtime();proof=self.boot.verify()
        self.assertEqual(proof['phase'],'ready');self.assertEqual(proof['covered_sequence'],2)
        self.assertEqual(self.gate.generation()['holder'],'IAD')
    def test_same_kernel_cannot_adopt_a_successor_generation(self):
        self.boot.boot_id=lambda:'prior-kernel';before=self.config.read_bytes()
        with self.assertRaises(RuntimeError):self.boot.prepare()
        self.assertEqual(self.config.read_bytes(),before);self.assertFalse(self.boot.marker.exists())
    def test_changed_kernel_without_committed_isolation_cannot_adopt_generation(self):
        self.records['ha-node-status.json']={'nodes':{}}
        with self.assertRaises(RuntimeError):self.boot.prepare()
        self.assertFalse(self.boot.marker.exists())
    def test_running_xray_or_unknown_authority_does_not_allow_boot_overwrite(self):
        self.boot.stopped=lambda:False
        with self.assertRaises(RuntimeError):self.boot.prepare()
        self.boot.stopped=lambda:True;self.observer.phase='fencing_pending'
        with self.assertRaises(RuntimeError):self.boot.prepare()
    def test_runtime_extra_account_or_wrong_epoch_prevents_ready_marker(self):
        self.boot.prepare();self.start_runtime();self.executor.running['retired']=OLD
        with self.assertRaises(RuntimeError):self.boot.verify()
        self.executor.running.pop('retired');self.observer.epoch=3
        with self.assertRaises(RuntimeError):self.boot.verify()
        self.assertEqual(json.loads(self.boot.marker.read_text())['phase'],'prepared')
    def test_restoring_forwarding_never_reassigns_panel_writer_policy(self):
        panel_policy=Path(self.tmp.name)/'panel-policy.json';panel_policy.write_text('{"holder":"LAX","epoch":1}')
        before=panel_policy.read_bytes();self.boot.prepare();self.start_runtime();self.boot.verify()
        self.assertEqual(panel_policy.read_bytes(),before)

    def test_runtime_match_does_not_allow_changed_persistent_configuration_to_rejoin(self):
        self.boot.prepare();self.start_runtime()
        value=json.loads(self.config.read_bytes())
        value['inbounds'][0]['settings']['clients']=[];self.config.write_text(json.dumps(value))
        with self.assertRaises(RuntimeError):self.boot.verify()
        self.assertEqual(json.loads(self.boot.marker.read_bytes())['phase'],'prepared')

    def test_changed_boot_last_marker_failure_can_resume_same_kernel_without_adopting_another_role(self):
        original=self.gate.ha.atomic
        def write(path,value):
            if path==self.boot.marker and value.get('phase')=='prepared':raise OSError('fixture final marker disk failure')
            return original(path,value)
        with patch.object(self.gate.ha,'atomic',side_effect=write),self.assertRaises(OSError):self.boot.prepare()
        self.assertEqual(self.gate.generation()['holder'],'IAD')
        self.assertEqual(json.loads(self.boot.marker.read_text())['phase'],'preparing')
        result=self.boot.recover_prepare();self.assertEqual(result['phase'],'prepared')
        self.start_runtime();self.assertEqual(self.boot.verify()['phase'],'ready')
