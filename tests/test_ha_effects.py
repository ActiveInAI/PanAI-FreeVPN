import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'panel-api'))
import panai_ha_effects as effects
spec=importlib.util.spec_from_file_location('node_rpc_test',ROOT/'scripts/panel-ha-node-rpc.py')
rpc=importlib.util.module_from_spec(spec);spec.loader.exec_module(rpc)
UID='11111111-1111-4111-8111-111111111111'
USER={'uuid':UID,'alias':'fixture','present':True}


class ExecutorTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name);self.cfg=self.root/'config.json';self.sub=self.root/'sub';self.sub.mkdir()
        self.cfg.write_text(json.dumps({'inbounds':[{'tag':'vless-in','settings':{'clients':[]},'streamSettings':{}}]}));self.cfg.chmod(0o640)
        self.users={};self.calls=[]
        self.executor=effects.Executor('USA-IAD-A1',self.cfg,self.sub,'fixture-xray',self.run_command)
    def run_command(self,args,**kwargs):
        self.calls.append(args)
        if args[2]=='inbounduser':
            value={'users':[{'account':{'id':uid},'email':alias} for alias,uid in self.users.items()]}
            return subprocess.CompletedProcess(args,0,json.dumps(value).encode(),b'')
        if args[2]=='adu':
            value=json.loads(Path(args[-1]).read_bytes())
            for user in value['inbounds'][0]['settings']['clients']:self.users[user['email']]=user['id']
        elif args[2]=='rmu':self.users.pop(args[-1],None)
        else:raise AssertionError('unexpected fixture command')
        return subprocess.CompletedProcess(args,0,b'',b'')
    def test_user_set_checks_runtime_and_persistent_state_and_preserves_mode(self):
        self.assertTrue(self.executor('user',USER));self.assertTrue(self.executor.inspect('user',USER))
        self.assertEqual(self.cfg.stat().st_mode&0o777,0o640)
        before=sum(call[2]=='adu' for call in self.calls)
        self.assertTrue(self.executor('user',USER))
        self.assertEqual(sum(call[2]=='adu' for call in self.calls),before)
        deleted=dict(USER,present=False);self.assertTrue(self.executor('user',deleted))
        self.assertTrue(self.executor.inspect('user',deleted));self.assertEqual(self.users,{})
    def test_alias_change_removes_only_this_accounts_previous_alias(self):
        self.executor('user',USER);self.users['unrelated']='22222222-2222-4222-8222-222222222222'
        self.assertTrue(self.executor('user',dict(USER,alias='renamed')))
        self.assertNotIn('fixture',self.users);self.assertEqual(self.users['renamed'],UID)
        self.assertIn('unrelated',self.users)

    def test_queryable_runtime_with_missing_or_extra_persistent_accounts_is_not_ready(self):
        self.executor('user',USER);self.assertTrue(self.executor.verify_runtime_configuration())
        self.users.clear()
        with self.assertRaises(RuntimeError):self.executor.verify_runtime_configuration()
        self.users['fixture']=UID;self.users['unexpected']='22222222-2222-4222-8222-222222222222'
        with self.assertRaises(RuntimeError):self.executor.verify_runtime_configuration()

    def test_stale_runtime_alias_is_reconciled_even_when_canonical_alias_is_present(self):
        self.executor('user',USER);self.users['stale-alias']=UID
        self.users['unrelated']='22222222-2222-4222-8222-222222222222'
        self.assertFalse(self.executor.inspect_user(USER));start=len(self.calls)
        self.assertTrue(self.executor('user',USER))
        self.assertEqual(self.users,{'fixture':UID,'unrelated':'22222222-2222-4222-8222-222222222222'})
        commands=self.calls[start:]
        removals=[command[-1] for command in commands if command[2]=='rmu']
        self.assertEqual(set(removals),{'fixture','stale-alias'})
        self.assertTrue(any(command[2]=='adu' for command in commands))
    def test_account_deletion_removes_unpersisted_alias_and_uuid_alias_blocks_before_side_effects(self):
        self.executor('user',USER);self.users['stale-alias']=UID
        self.assertTrue(self.executor('user',dict(USER,present=False)));self.assertEqual(self.users,{})
        self.executor('user',USER);self.users[UID]=UID;before=len(self.calls)
        with self.assertRaises(RuntimeError):self.executor('user',USER)
        self.assertFalse(any(command[2]=='rmu' for command in self.calls[before:]))

    def test_disconnect_removes_then_restores_only_the_target_runtime_account(self):
        self.executor('user',USER);self.users['other']='22222222-2222-4222-8222-222222222222'
        start=len(self.calls);self.assertTrue(self.executor('kick',USER))
        commands=[command[2] for command in self.calls[start:]]
        self.assertLess(commands.index('rmu'),commands.index('adu'))
        self.assertEqual(self.users['fixture'],UID);self.assertIn('other',self.users)
        with self.assertRaises(RuntimeError):self.executor.inspect('kick',USER)
    def test_subscription_pair_is_read_back_and_removed_together(self):
        value={'subid':'u12345678','links':'fixture-links','config':'{}','present':True}
        self.assertTrue(self.executor('subscription',value));self.assertTrue(self.executor.inspect('subscription',value))
        self.assertEqual((self.sub/value['subid']).stat().st_mode&0o777,0o640)
        deleted=dict(value,links='',config='',present=False)
        self.assertTrue(self.executor('subscription',deleted));self.assertFalse(list(self.sub.iterdir()))
    def test_symlink_subscription_cannot_overwrite_other_file(self):
        (self.sub/'u12345678').symlink_to(self.cfg)
        with self.assertRaises(RuntimeError):self.executor('subscription',{'subid':'u12345678','links':'x','config':'','present':True})
    def test_runtime_query_failure_cannot_be_treated_as_absent_user(self):
        self.executor.runner=lambda *args,**kwargs:subprocess.CompletedProcess(args,1,b'',b'')
        with self.assertRaises(RuntimeError):self.executor('user',USER)
        self.assertEqual(json.loads(self.cfg.read_text())['inbounds'][0]['settings']['clients'],[])

    def test_matching_runtime_email_without_account_id_is_never_absence(self):
        self.executor.runner=lambda args,**kwargs:subprocess.CompletedProcess(args,0,
            json.dumps({'users':[{'email':'fixture','account':{}}]}).encode(),b'')
        with self.assertRaises(RuntimeError):self.executor.runtime_user('fixture')

    def test_matching_policy_sets_without_actual_hooks_and_rules_is_not_verified(self):
        payload={key:[] for key in ('block4','block6','throttle4','throttle6','node4','node6','slow4','slow6')}
        raw=json.dumps({'nftables':[{'set':{'name':key,'elem':[]}} for key in payload]}).encode()
        self.executor.runner=lambda args,**kwargs:subprocess.CompletedProcess(args,0,raw,b'')
        self.assertFalse(self.executor.inspect_firewall(payload))

    def test_both_existing_web_hosts_preserve_their_node_loop_filter_exception(self):
        import panai_admin
        payload={key:[] for key in ('block4','block6','throttle4','throttle6','node4','node6','slow4','slow6')}
        for node,expected in (('USA-LAX-A1',True),('USA-IAD-A1',True),('NLD-AMS-A1',False),('NZL-AKL-A1',False)):
            executor=effects.Executor(node,self.cfg,self.sub)
            with patch.object(panai_admin,'firewall_script',return_value='fixture') as build,\
                 patch.object(executor,'run'),patch.object(executor,'inspect_firewall',return_value=True):
                self.assertTrue(executor.firewall(payload))
                self.assertEqual(build.call_args.args[0]['web_host'],expected)


class NodeRpcTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.gate=rpc.gate_module.Gate(Path(self.tmp.name));self.gate.initialize('LAX',1,'a'*32)
        self.intent={'operation_id':'b'*32,'sequence':1,'source':'LAX','source_epoch':1,
                     'kind':'user','target':'USA-IAD-A1','payload':USER}
        self.frame={'schema':1,'action':'apply','holder':'LAX','epoch':1,'intent':self.intent}
    def test_forced_command_checks_both_connection_endpoints(self):
        env={'SSH_ORIGINAL_COMMAND':rpc.COMMAND,'SSH_CONNECTION':'93.179.112.188 1000 45.11.230.84 22'}
        rpc.authenticate('LAX','USA-IAD-A1',env)
        for change in ({'SSH_ORIGINAL_COMMAND':'sh'},{'SSH_CONNECTION':'192.0.2.1 1000 45.11.230.84 22'},{'SSH_CONNECTION':'93.179.112.188 1000 192.0.2.1 22'}):
            with self.assertRaises(RuntimeError):rpc.authenticate('LAX','USA-IAD-A1',dict(env,**change))
    def test_declarative_rpc_cannot_advance_epoch_or_accept_another_target(self):
        for change in ({'action':'advance'},{'holder':'IAD'},{'intent':dict(self.intent,target='USA-LAX-A1')}):
            with self.assertRaises(RuntimeError):rpc.dispatch(self.gate,lambda *args:True,'LAX','USA-IAD-A1',dict(self.frame,**change))
    def test_node_reply_is_bound_to_original_operation_and_successor_can_read_it(self):
        result=rpc.dispatch(self.gate,lambda *args:True,'LAX','USA-IAD-A1',self.frame)
        self.assertEqual(result['operation_id'],'b'*32)
        self.gate.advance('LAX',1,'IAD','c'*32)
        frame=dict(self.frame,action='receipt',holder='IAD',epoch=2)
        observed=rpc.dispatch(self.gate,None,'IAD','USA-IAD-A1',frame)
        self.assertEqual(observed['result']['phase'],'done')
        frame['action']='apply'
        with self.assertRaises(RuntimeError):rpc.dispatch(self.gate,lambda *args:True,'IAD','USA-IAD-A1',frame)

    def test_boot_observation_is_current_generation_only_and_cannot_accept_an_intent(self):
        proof={'phase':'ready','node':'USA-IAD-A1','checkpoint':{'holder':'LAX','epoch':1}}
        executor=SimpleNamespace(boot_proof=Mock(return_value=proof))
        frame={'schema':1,'action':'boot-proof','holder':'LAX','epoch':1}
        result=rpc.dispatch(self.gate,executor,'LAX','USA-IAD-A1',frame)
        self.assertEqual(result['result'],proof)
        for change in ({'epoch':2},{'holder':'IAD'},{'intent':self.intent}):
            with self.assertRaises(RuntimeError):rpc.dispatch(self.gate,executor,'LAX','USA-IAD-A1',dict(frame,**change))
        self.assertEqual(executor.boot_proof.call_count,1)
        self.assertFalse(self.gate.journal.exists())
    def test_boot_observation_cannot_trust_a_previous_kernel_or_another_node(self):
        frame={'schema':1,'action':'boot-proof','holder':'LAX','epoch':1}
        executor=SimpleNamespace(boot_proof=Mock(return_value={'phase':'ready','node':'USA-LAX-A1','checkpoint':{'holder':'LAX','epoch':1}}))
        with self.assertRaises(RuntimeError):rpc.dispatch(self.gate,executor,'LAX','USA-IAD-A1',frame)
        self.gate.ha.atomic(self.gate.root/'boot-identity.json',{'boot_id':'previous-kernel'})
        with self.assertRaises(RuntimeError):rpc.dispatch(self.gate,executor,'LAX','USA-IAD-A1',frame)
        self.assertEqual(executor.boot_proof.call_count,1)


class BootObservationClientTests(unittest.TestCase):
    def setUp(self):
        import panai_ha_state
        self.client=object.__new__(effects.Client);self.client.holder='IAD'
        self.client.protocol=panai_ha_state.load_protocol();self.client.ssh=['fixture-ssh']
        self.proof={'phase':'ready','node':'USA-LAX-A1','checkpoint':{'holder':'IAD','epoch':2}}
        self.client.runner=Mock(side_effect=lambda command,**kwargs:subprocess.CompletedProcess(command,0,
            json.dumps({'schema':1,'action':'boot-proof','result':self.proof}).encode(),b''))
    def test_query_carries_no_business_intent_or_account_data(self):
        self.assertEqual(self.client.boot_proof('IAD',2,'USA-LAX-A1'),self.proof)
        outgoing=json.loads(self.client.runner.call_args.kwargs['input'])
        self.assertEqual(outgoing,{'schema':1,'action':'boot-proof','holder':'IAD','epoch':2})
    def test_mismatched_boot_proof_or_unknown_transport_cannot_be_accepted(self):
        self.proof['checkpoint']['epoch']=1
        with self.assertRaises(RuntimeError):self.client.boot_proof('IAD',2,'USA-LAX-A1')
        self.client.runner.side_effect=None;self.client.runner.return_value=subprocess.CompletedProcess([],1,b'',b'')
        with self.assertRaises(RuntimeError):self.client.boot_proof('IAD',2,'USA-LAX-A1')
