import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
import uuid
import io
import os
from contextlib import redirect_stdout
from unittest.mock import Mock, patch

ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'panel-api'))
import panai_ha_state as state
import panai_locfix as loc
import panai_conn as conn
import panai_admin as admin
import panai_alert as alert
import panai_ha_notifications as notices
protocol=state.load_protocol();a=protocol.rpc.authority


class Gateway:
    def __init__(self,store,holder='LAX'):self.store=store;self.holder=holder;self.calls=[];self.lose_reply=False
    def request(self,action,operation=None,raw=b'',**fields):
        self.calls.append(action)
        if action=='status':return self.store.status(),b''
        if action=='snapshot':
            result=self.store.snapshot();raw=result.pop('raw');return result,raw
        if action=='checkpoint_receipt':return self.store.checkpoint_receipt(fields['checkpoint_operation_id']),b''
        if action=='commit_patch':
            result=self.store.commit_patch(self.holder,fields['epoch'],fields['revision'],operation,raw,
                                          fields['patch_sha256'],fields['snapshot_sha256'])
            if self.lose_reply:raise protocol.UnknownOutcome('fixture lost response')
            return result,b''
        raise AssertionError('unexpected fixture action')
    def resolve_patch(self,operation,epoch,revision,patch_sha,state_sha):
        self.calls.append('receipt')
        value=self.store.commit_receipt(self.holder,operation)
        assert value['epoch']==epoch and value['revision']==revision+1
        assert value['payload_sha256']==patch_sha and value['sha256']==state_sha
        return value


class StateTransactionTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);root=Path(self.tmp.name)
        self.data=root/'data';self.data.mkdir(mode=0o700);remote=root/'replica';remote.mkdir(mode=0o700)
        self.store=a.Authority(remote,create=True);op='a'*32
        records={name:{'fixture':0} for name in a.ha.STATE_FILES[:4]}
        raw=a.encoded({'schema':1,'operation_id':op,'records':records,
                       'manifest':{n:a.ha.digest(a.encoded(v)) for n,v in records.items()},
                       'absent_files':list(a.ha.STATE_FILES[4:])})
        self.store.bootstrap('LAX',op,raw);self.gateway=Gateway(self.store)
        self.backend=state.Backend(self.data,self.gateway,'LAX',1,protocol);self.backend.bootstrap()
    def value(self,name):return json.loads((self.data/name).read_text())

    def test_effect_queue_is_owned_once_and_payloads_and_reads_remain_isolated(self):
        tx=state.Transaction(self.backend,{}, {'records':{}})
        payload={'subid':'u12345678','links':'fixture','config':'{}','present':True}
        with patch.object(self.backend.authority,'encoded',wraps=self.backend.authority.encoded) as encoded:
            first=tx.effect('subscription','USA-IAD-A1',payload)
            payload['links']='caller mutation'
            for _ in range(100):tx.effect('subscription','USA-IAD-A1',dict(payload,subid='u87654321'))
            self.assertEqual(encoded.call_count,0)
        view=tx.read('ha-effects.json');view['intents'][first]['payload']['links']='read mutation'
        actual=tx.read('ha-effects.json')
        self.assertEqual(actual['intents'][first]['payload']['links'],'fixture')
        self.assertEqual(actual['next_sequence'],102)
        self.assertEqual(tx.base,{'records':{}})

    def test_invalid_effect_does_not_mutate_already_staged_queue(self):
        tx=state.Transaction(self.backend,{}, {'records':{}})
        payload={'subid':'u12345678','links':'fixture','config':'{}','present':True}
        tx.effect('subscription','USA-IAD-A1',payload)
        queue=tx.read('ha-effects.json');queue['next_sequence']=0;tx.save('ha-effects.json',queue)
        with patch.object(state,'isolated_node',return_value=True),self.assertRaises(state.StateBlocked):
            tx.effect('subscription','USA-IAD-A1',payload)
        self.assertEqual(tx.read('ha-effects.json'),queue)

    def test_failed_transaction_does_not_publish_an_accumulated_queue(self):
        with state.using_backend(self.backend),self.assertRaises(ValueError):
            with state.transaction():
                for _ in range(20):
                    state.effect('subscription','USA-IAD-A1',{'subid':'u12345678','links':'fixture','config':'{}','present':True})
                raise ValueError('abort before commit')
        self.assertEqual(self.store.status()['revision'],0)
        self.assertFalse((self.data/'ha-effects.json').exists())
    def test_read_view_reuses_one_verified_snapshot_without_committing(self):
        name=a.ha.STATE_FILES[0]
        with state.using_backend(self.backend), patch.object(self.backend,'_read_records',wraps=self.backend._read_records) as capture:
            with state.read_view():
                for _ in range(100):self.assertEqual(state.load(name),{'fixture':0})
            self.assertEqual(capture.call_count,1)
        self.assertEqual(self.store.status()['revision'],0)

    def test_verified_read_cache_detects_same_size_and_mtime_tampering(self):
        name=a.ha.STATE_FILES[0];path=self.data/name
        with state.using_backend(self.backend):
            with state.read_view():self.assertEqual(state.load(name),{'fixture':0})
            info=path.stat();raw=path.read_bytes()
            path.write_bytes(raw.replace(b'0',b'9',1))
            os.utime(path,ns=(info.st_atime_ns,info.st_mtime_ns))
            self.assertEqual(path.stat().st_size,info.st_size)
            with self.assertRaises(state.StateBlocked):
                with state.read_view():pass

    def test_read_view_stays_consistent_when_a_new_projection_arrives(self):
        name=a.ha.STATE_FILES[0]
        with state.using_backend(self.backend):
            with state.read_view():
                self.assertEqual(state.load(name),{'fixture':0})
                # Model a different writer publishing a confirmed new projection.
                raw=json.loads(self.backend.ha.protected(self.backend.meta))
                value={'fixture':9}
                self.backend.ha.atomic(self.data/name,value)
                raw['manifest'][name]=self.backend.ha.digest(a.encoded(value))
                self.backend.ha.atomic(self.backend.meta,raw)
                self.assertEqual(state.load(name),{'fixture':0})
            self.assertEqual(state.load(name),{'fixture':9})

    def test_read_view_refuses_pending_or_tampered_state_and_mutation(self):
        with state.using_backend(self.backend):
            self.backend.ha.atomic(self.backend.pending,{'fixture':'unknown'})
            with patch.object(self.gateway,'request',side_effect=protocol.UnknownOutcome('fixture unavailable')):
                with self.assertRaises(state.StateBlocked):
                    with state.read_view():pass
            self.backend.pending.unlink()
            with state.read_view():
                with self.assertRaises(state.StateBlocked):
                    with self.backend.transaction():pass
            self.backend.ha.atomic(self.data/a.ha.STATE_FILES[0],{'fixture':77})
            with self.assertRaises(state.StateBlocked):
                with state.read_view():pass

    def test_pending_read_uses_committed_authority_without_resubmitting_or_clearing(self):
        name=a.ha.STATE_FILES[0];self.gateway.lose_reply=True
        with self.assertRaises(state.StateBlocked):
            with self.backend.transaction() as tx:tx.save(name,{'fixture':9})
        original=self.backend.pending.read_bytes();before=self.gateway.calls.count('commit_patch')
        with state.using_backend(self.backend):
            with state.read_view():self.assertEqual(state.load(name),{'fixture':9})
            with state.read_view():self.assertEqual(state.load(name),{'fixture':9})
            with self.assertRaises(state.StateBlocked):
                with self.backend.transaction():pass
        self.assertEqual(self.backend.pending.read_bytes(),original)
        self.assertEqual(self.value(name),{'fixture':0})
        self.assertEqual(self.gateway.calls.count('commit_patch'),before)
        self.assertEqual(self.gateway.calls.count('snapshot'),1) # exact fresh digest proves prepared bytes
        stale=dict(self.store.status(),holder='IAD',epoch=2)
        with state.using_backend(self.backend):
            with self.assertRaises(state.StateBlocked):
                with state.read_view(status=stale):pass

    def test_pending_prepared_bytes_are_not_read_before_authority_commit(self):
        name=a.ha.STATE_FILES[0]
        base=self.backend._base(json.loads(self.backend.ha.protected(self.backend.meta)))
        raw=self.backend.authority.apply_patch_value(base,
            {name:{'base_sha256':base['manifest'][name],'present':True,'value':{'fixture':9}}},'f'*32)
        self.backend._prepared_read=(('LAX',1,1,self.backend.ha.digest(raw)),raw)
        self.backend.ha.atomic(self.backend.pending,{'fixture':'inflight'})
        with state.using_backend(self.backend):
            with state.read_view():self.assertEqual(state.load(name),{'fixture':0})
    def test_business_group_is_staged_and_acknowledged_once_before_projection_changes(self):
        with self.backend.transaction() as tx:
            for name in a.ha.STATE_FILES[:3]:tx.save(name,{'fixture':9})
            self.assertEqual(self.value(a.ha.STATE_FILES[0]),{'fixture':0})
            self.assertEqual(self.store.status()['revision'],0)
        self.assertEqual(self.store.status()['revision'],1)
        for name in a.ha.STATE_FILES[:3]:self.assertEqual(self.value(name),{'fixture':9})
        self.assertFalse(self.backend.pending.exists())
    def test_failed_business_validation_commits_nothing(self):
        with self.assertRaises(ValueError):
            with self.backend.transaction() as tx:
                tx.save(a.ha.STATE_FILES[0],{'fixture':9});raise ValueError('fixture invalid request')
        self.assertEqual(self.store.status()['revision'],0)
        self.assertEqual(self.value(a.ha.STATE_FILES[0]),{'fixture':0})
    def test_unknown_ack_blocks_new_writes_until_read_only_reconciliation(self):
        self.gateway.lose_reply=True
        with self.assertRaises(state.StateBlocked):
            with self.backend.transaction() as tx:tx.save(a.ha.STATE_FILES[0],{'fixture':9})
        self.assertEqual(self.store.status()['revision'],1)
        self.assertEqual(self.value(a.ha.STATE_FILES[0]),{'fixture':0})
        with self.assertRaises(state.StateBlocked):
            with self.backend.transaction():pass
        self.gateway.lose_reply=False;self.backend.reconcile()
        self.assertEqual(self.value(a.ha.STATE_FILES[0]),{'fixture':9})
        self.assertEqual(self.gateway.calls.count('commit_patch'),1)
        self.assertEqual(self.gateway.calls.count('receipt'),1)
    def test_projection_failure_after_remote_commit_is_recoverable_without_resubmission(self):
        project=self.backend._project
        with patch.object(self.backend,'_project',side_effect=OSError('fixture disk failure')):
            with self.assertRaises(state.StateBlocked):
                with self.backend.transaction() as tx:tx.save(a.ha.STATE_FILES[0],{'fixture':9})
        self.backend.reconcile()
        self.assertEqual(self.store.status()['revision'],1)
        self.assertEqual(self.gateway.calls.count('commit_patch'),1)
        self.assertFalse(self.backend.pending.exists())
    def test_stale_process_epoch_cannot_write_after_handover(self):
        self.store.begin_handover('b'*32,'LAX','IAD',1,0)
        self.store.complete_handover('b'*32,lambda *args:True)
        with self.assertRaises(state.StateBlocked):
            with self.backend.transaction():pass
        self.assertNotIn('commit_patch',self.gateway.calls)
    def test_unmanaged_local_write_cannot_be_acknowledged(self):
        with self.assertRaises(state.StateBlocked):
            with self.backend.transaction():
                (self.data/a.ha.STATE_FILES[0]).write_text('{"fixture":99}')
        self.assertEqual(self.store.status()['revision'],0)

    def test_unmanaged_projection_is_also_refused_by_readers(self):
        (self.data/'roster.json').write_text('{"fixture":99}')
        with state.using_backend(self.backend),self.assertRaises(state.StateBlocked):
            state.load('roster.json',{})

    def test_no_change_transaction_cannot_return_success_after_epoch_changes(self):
        with self.assertRaises(state.StateBlocked):
            with self.backend.transaction():
                self.store.begin_handover('b'*32,'LAX','IAD',1,0)
                self.store.complete_handover('b'*32,lambda *args:True)

    def test_missing_policy_is_not_permanently_cached(self):
        with patch.object(state,'POLICY',self.data/'missing'),patch.object(state,'_loaded',False):
            self.assertIsNone(state.get_backend())
            self.assertFalse(state._loaded)
    def test_nested_state_helpers_share_one_commit_and_writes_require_a_transaction(self):
        with state.using_backend(self.backend):
            with self.assertRaises(state.StateBlocked):state.save(a.ha.STATE_FILES[0],{})
            with state.transaction():
                state.save(a.ha.STATE_FILES[0],{'fixture':8})
                with state.transaction():
                    state.save(a.ha.STATE_FILES[1],{'fixture':7})
                    self.assertEqual(state.load(a.ha.STATE_FILES[0]),{'fixture':8})
        self.assertEqual(self.gateway.calls.count('commit_patch'),1)
    def test_receipt_metadata_does_not_archive_account_changes(self):
        with self.backend.transaction() as tx:tx.save(a.ha.STATE_FILES[0],{'fixture':9})
        receipt=json.loads((self.data/'.ha-state-last-confirmed.json').read_text())
        self.assertNotIn('patch',receipt);self.assertNotIn('records',receipt)
        self.assertFalse(list(self.data.glob('.ha-state-confirmed-*')))
    def test_sparse_nested_changes_do_not_transfer_the_whole_large_record(self):
        large={str(i):{'value':i} for i in range(3000)}
        with self.backend.transaction() as tx:tx.save(a.ha.STATE_FILES[0],large)
        large['120']['value']=99
        before_finish=self.backend.finish_pending
        captured={}
        def finish(operation):
            captured.update(json.loads(self.backend.pending.read_text()));before_finish(operation)
        with patch.object(self.backend,'finish_pending',side_effect=finish):
            with self.backend.transaction() as tx:tx.save(a.ha.STATE_FILES[0],large)
        payload=captured['patch']['changes'][a.ha.STATE_FILES[0]]
        self.assertIn('operations',payload)
        self.assertLess(len(a.encoded(payload)),len(a.encoded(large))/10)

    def test_location_fix_and_token_consumption_share_one_confirmed_revision(self):
        uid='11111111-1111-4111-8111-111111111111'
        with self.backend.transaction() as tx:tx.save('roster.json',{uid:{'name':'fixture'}})
        cfg={'roster':str(self.data/'roster.json'),'no_record_names':[]}
        with patch.object(loc,'CFG',cfg),state.using_backend(self.backend):
            invite=loc.invite(uid);revision=self.store.status()['revision']
            result=loc.report(invite['token'],{'lat':0,'lon':0,'accuracy':5})
        self.assertTrue(result['ok']);self.assertEqual(self.store.status()['revision'],revision+1)
        self.assertNotIn(invite['token'],self.value('loc-invites.json'))
        self.assertIn(uid,self.value('loc-fix.json'))

    def test_location_accuracy_failure_is_committed_without_consuming_token(self):
        uid='11111111-1111-4111-8111-111111111111'
        with self.backend.transaction() as tx:tx.save('roster.json',{uid:{'name':'fixture'}})
        cfg={'roster':str(self.data/'roster.json'),'no_record_names':[]}
        with patch.object(loc,'CFG',cfg),state.using_backend(self.backend):
            invite=loc.invite(uid);revision=self.store.status()['revision']
            with self.assertRaises(loc.NotAccurateEnough):loc.report(invite['token'],{'lat':0,'lon':0,'accuracy':100})
        self.assertEqual(self.store.status()['revision'],revision+1)
        self.assertIn(invite['token'],self.value('loc-invites.json'))
        self.assertEqual(self.value('loc-attempts.json')[uid]['count'],1)

    def test_actual_collector_commits_offsets_with_history_audit_and_binding(self):
        with self.backend.transaction() as tx:tx.save('roster.json',{})
        cfg={'roster':str(self.data/'roster.json'),'no_traffic_record_groups':[],
             'no_record_names':[],'xray_access_log':'fixture-xray','nginx_access_log':'fixture-nginx'}
        def ingest_xray(text,code,hist,index):hist['fixture']={'ips':{},'clients':{}}
        def ingest_nginx(text,submap,hist,code,audit,binding,geo):
            audit.setdefault('events',[]).append({'fixture':True});binding['fixture']={'accepted':True}
        revision=self.store.status()['revision']
        with state.using_backend(self.backend),patch.object(conn,'CFG',cfg),patch.object(conn,'_nodes',return_value=[{'code':'F'}]),patch.object(conn,'_subid_map',return_value={}),patch.object(conn,'_read_incremental',return_value=('fixture',7)),patch.object(conn,'_ingest_xray',side_effect=ingest_xray),patch.object(conn,'_ingest_nginx',side_effect=ingest_nginx),patch.object(conn,'_geo_enrich'):
            conn._collect_log_state()
        self.assertEqual(self.store.status()['revision'],revision+1)
        self.assertEqual(self.value('conn-offsets.json'),{'F:xray':7,'F:nginx':7})
        self.assertIn('fixture',self.value('conn-history.json'))
        self.assertIn('fixture',self.value('sub-binding.json'))

    def test_actual_ip_accumulator_commits_baseline_total_daily_and_current_together(self):
        cfg={'roster':str(self.data/'roster.json'),'nodes':[{'code':'F','address':'192.0.2.2'}]}
        revision=self.store.status()['revision']
        with state.using_backend(self.backend),patch.object(admin,'CFG',cfg),patch.object(conn,'recordable_ips',return_value={'192.0.2.1'}),patch.object(conn,'private_active_ips',return_value=set()),patch.object(admin,'firewall_pass',return_value={'192.0.2.1':{'up':10,'down':20}}):
            admin.sync_all()
        self.assertEqual(self.store.status()['revision'],revision+1)
        self.assertEqual(self.value('ip-traffic-last.json')['F']['192.0.2.1'],{'up':10,'down':20})
        self.assertEqual(self.value('ip-traffic-total.json')['192.0.2.1']['up'],10)
        self.assertEqual(self.value('ip-traffic.json')['192.0.2.1'],{'up':10,'down':20})

    def monthly_fixture(self):
        with patch('panai_ha_gate.acquire_writer_lease'):
            spec=importlib.util.spec_from_file_location('monthly_fixture',ROOT/'panel-api/monthly_quota.py')
            module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
        uid='11111111-1111-4111-8111-111111111111'
        private=str(uuid.uuid4())
        cfg={'nodes':[{'code':'USA-LAX-A1','address':'192.0.2.2','local':True}],
             'no_record_names':['private-fixture'],'no_traffic_record_groups':[]}
        (self.data/'config.json').write_text(json.dumps(cfg))
        with self.backend.transaction() as tx:
            tx.save('roster.json',{uid:{'name':'public-fixture'},private:{'name':'private-fixture'}})
            tx.save('monthly-usage.json',{uid:1,private:2})
            tx.save('userstats-snapshot.json',{'_schema':2,'nodes':{'USA-LAX-A1':{uid:100,'public-fixture':200,'private-fixture':300}}})
            tx.save('panel-shared-config.json',module._shared_cfg.business(cfg))
        module.D=str(self.data)+'/'
        return module,uid,private

    def test_actual_monthly_snapshot_ledger_and_roster_are_one_commit(self):
        module,uid,private=self.monthly_fixture();revision=self.store.status()['revision']
        stats={uid:100000100,'public-fixture':200000200,'private-fixture':900000300,'unknown':123}
        result=type('Result',(),{'returncode':0,'stdout':json.dumps({'stat':[
            {'name':'user>>>'+email+'>>>traffic>>>uplink','value':value} for email,value in stats.items()]})})()
        with state.using_backend(self.backend),patch.object(module.subprocess,'run',return_value=result),patch.object(module.time,'strftime',return_value='02'),redirect_stdout(io.StringIO()):
            module.main()
        self.assertEqual(self.store.status()['revision'],revision+1)
        self.assertEqual(self.value('monthly-usage.json'),{uid:1.3,private:2})
        self.assertEqual(self.value('roster.json')[uid]['current_usage_GB'],1.3)
        baseline=self.value('userstats-snapshot.json')['nodes']['USA-LAX-A1']
        self.assertEqual(baseline['private-fixture'],300)
        self.assertNotIn('unknown',baseline)
        self.assertEqual(baseline[uid],100000100)

    def test_monthly_failed_final_save_does_not_commit_partial_accounting(self):
        module,uid,private=self.monthly_fixture();revision=self.store.status()['revision']
        original=module.save
        def fail(name,value):
            if name=='roster.json':raise OSError('fixture disk failure')
            original(name,value)
        with state.using_backend(self.backend),patch.object(module.subprocess,'run',return_value=type('Result',(),{'returncode':0,'stdout':'{"stat":[]}'})()),patch.object(module.time,'strftime',return_value='02'),patch.object(module,'save',side_effect=fail):
            with self.assertRaises(OSError):module.main()
        self.assertEqual(self.store.status()['revision'],revision)
        self.assertEqual(self.value('monthly-usage.json'),{uid:1,private:2})

    def test_node_intent_executes_only_after_business_state_is_committed(self):
        observed=[]
        def execute(holder,epoch,intent):
            remote=json.loads(self.store.snapshot()['raw'])['records']
            observed.append(remote['roster.json']['fixture'])
            self.assertIn(intent['operation_id'],remote['ha-effects.json']['intents'])
            return True
        self.backend.effect_runner=execute
        with state.using_backend(self.backend),state.transaction():
            state.save('roster.json',{'fixture':8})
            state.effect('user','USA-IAD-A1',{'uuid':'11111111-1111-4111-8111-111111111111','alias':'fixture','present':True})
            self.assertEqual(observed,[])
        self.assertEqual(observed,[8]);self.assertEqual(self.store.status()['revision'],2)
        self.assertEqual(self.value('ha-effects.json')['intents'],{})

    def test_lost_node_reply_keeps_intent_and_blocks_new_business_until_exact_receipt(self):
        node_root=Path(self.tmp.name)/'node';node_root.mkdir(mode=0o700)
        ng=state.load_node_protocol();gate=ng.Gate(node_root);gate.initialize('LAX',1,'a'*32)
        calls=[];lost=[True]
        def execute(holder,epoch,intent):
            receipt=gate.receipt(holder,epoch,intent['source'],intent['source_epoch'],intent['sequence'],
                                 intent['operation_id'],intent['kind'],intent['payload'])
            if receipt is not None:
                if receipt['phase']!='done':raise TimeoutError('fixture pending receipt')
                return True
            gate.apply(holder,epoch,intent['sequence'],intent['operation_id'],intent['kind'],intent['payload'],lambda *args:calls.append(1) or True)
            if lost[0]:raise TimeoutError('fixture lost node reply')
            return True
        self.backend.effect_runner=execute
        with self.assertRaises(state.StateBlocked),state.using_backend(self.backend),state.transaction():
            state.save('roster.json',{'fixture':8})
            state.effect('user','USA-IAD-A1',{'uuid':'11111111-1111-4111-8111-111111111111','alias':'fixture','present':True})
        self.assertEqual(self.store.status()['revision'],1)
        self.assertEqual(len(self.value('ha-effects.json')['intents']),1)
        lost[0]=False;self.backend.reconcile_effects()
        self.assertEqual(calls,[1]);self.assertEqual(self.value('ha-effects.json')['intents'],{})

    def test_unknown_node_intent_prevents_later_business_function_from_running(self):
        self.backend.effect_runner=lambda *args:False
        with self.assertRaises(state.StateBlocked),state.using_backend(self.backend),state.transaction():
            state.effect('user','USA-IAD-A1',{'uuid':'11111111-1111-4111-8111-111111111111','alias':'fixture','present':True})
        entered=[]
        with self.assertRaises(state.StateBlocked),self.backend.transaction():entered.append(1)
        self.assertEqual(entered,[])

    def panel_fixture(self):
        spec=importlib.util.spec_from_file_location('panel_ha_fixture',ROOT/'panel-api/panai-panel-api.py')
        module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
        module.CFG={'roster':str(self.data/'roster.json'),'sub_dir':str(self.data/'subscriptions'),
                    'sub_base':'https://example.invalid/sub','roles':{'business':['USA-IAD-A1']},
                    'default_role':'business','nodes':[{'code':'USA-IAD-A1','address':'192.0.2.2',
                        'port':443,'sni':'example.invalid','pbk':'fixture','sid':'00000000','encryption':'fixture'}]}
        module.panai_conn=None
        with self.backend.transaction() as tx:tx.save('roster.json',{})
        self.backend.effect_runner=lambda *args:True
        return module

    def test_actual_api_create_confirms_roster_and_node_subscription_intents_before_return(self):
        api=self.panel_fixture();observed=[]
        def execute(holder,epoch,intent):
            roster=json.loads(self.store.snapshot()['raw'])['records']['roster.json']
            self.assertEqual(len(roster),1);observed.append(intent['kind']);return True
        self.backend.effect_runner=execute
        with state.using_backend(self.backend):user=api.add_user({'name':'fixture-created'})
        self.assertIn(user['uuid'],self.value('roster.json'))
        self.assertEqual(observed,['user','subscription'])
        self.assertFalse((self.data/'subscriptions').exists())

    def test_api_node_failure_does_not_return_success_or_roll_back_confirmed_roster(self):
        api=self.panel_fixture();self.backend.effect_runner=lambda *args:False
        with self.assertRaises(state.StateBlocked),state.using_backend(self.backend):
            api.add_user({'name':'fixture-created'})
        self.assertEqual(len(self.value('roster.json')),1)
        self.assertEqual(len(self.value('ha-effects.json')['intents']),2)

    def test_actual_subscription_rotation_commits_history_with_roster_and_revocation(self):
        api=self.panel_fixture()
        with state.using_backend(self.backend):
            user=api.add_user({'name':'fixture-created'})
            old=self.value('roster.json')[user['uuid']]['subid']
            result=api.rotate_sub(user['uuid'])
        self.assertNotEqual(result['subid'],old)
        self.assertEqual(self.value('roster.json')[user['uuid']]['subid'],result['subid'])
        self.assertEqual(self.value('subid-history.json')[-1]['old'],old)
        self.assertTrue(result['sync']['old_revoked'])

    def test_masked_subscription_handover_schedules_redaction_before_revoke(self):
        import hashlib
        api=self.panel_fixture()
        observed=[]
        def execute(holder,epoch,intent):
            if intent['kind']=='subscription':observed.append(intent['payload'])
            return True
        self.backend.effect_runner=execute
        with state.using_backend(self.backend):
            user=api.add_user({'name':'fixture-audit'})
            old=self.value('roster.json')[user['uuid']]['subid']
            observed.clear()
            with patch.dict(api.CFG,masked_subscription_accounts=['fixture-audit']):
                result=api.rotate_sub(user['uuid'])
        self.assertTrue(result['sync']['old_revoked'])
        self.assertEqual([x['present'] for x in observed],[True,False])
        self.assertEqual(observed[0]['audit_previous_sha256'],hashlib.sha256(old.encode()).hexdigest())
        self.assertEqual(observed[1]['subid'],old)
        receipt=self.value('subid-history.json')[-1]
        self.assertTrue(receipt['uuid'].startswith('pa1_'))
        for value in (old,observed[0]['subid'],user['uuid']):
            self.assertFalse(value in json.dumps([receipt,result]))

    def alert_fixture(self):
        cfg={'roster':str(self.data/'roster.json'),'no_traffic_record_groups':[],'no_record_names':[],
             'alerts':{'feishu':{'app_id':'fixture','app_secret':'fixture','chat_id':'fixture-chat'}}}
        event={'type':'new_ip','uuid':'fixture-user','name':'fixture','key':'fixture-key','msg':'fixture-message','ts':100}
        return cfg,event

    def test_alert_cooldown_log_and_delivery_intent_are_committed_before_any_send(self):
        cfg,event=self.alert_fixture();revision=self.store.status()['revision']
        with state.using_backend(self.backend),patch.object(alert,'CFG',cfg),patch.object(alert,'_push_event') as send:
            alert.dispatch([event])
            send.assert_not_called()
        self.assertEqual(self.store.status()['revision'],revision+1)
        self.assertEqual(len(self.value('ha-notifications.json')['notices']),1)
        self.assertEqual(self.value('alert-log.json')[0]['channels'],[])
        self.assertTrue(self.value('alert-state.json')['fired'])

    def test_successful_notification_has_durable_attempt_identity_and_atomic_completion(self):
        cfg,event=self.alert_fixture();seen=[]
        def send(url,body,**kwargs):
            records=json.loads(self.store.snapshot()['raw'])['records']['ha-notifications.json']['notices']
            self.assertEqual(records[body['uuid']]['phase'],'pending');seen.append(body['uuid'])
            return {'code':0,'data':{}}
        with state.using_backend(self.backend),patch.object(alert,'CFG',cfg),patch.object(alert,'_feishu_token',return_value='fixture-token'),patch.object(alert,'_http_json',side_effect=send):
            alert.dispatch([event]);notices.deliver_pending(alert)
        self.assertEqual(len(seen),1);self.assertEqual(self.value('ha-notifications.json')['notices'],{})
        self.assertEqual(self.value('alert-log.json')[0]['channels'],['feishu'])

    def test_unknown_feishu_message_uses_same_uuid_for_one_bounded_retry(self):
        cfg,event=self.alert_fixture();seen=[]
        def send(url,body,**kwargs):
            seen.append(body['uuid'])
            if len(seen)==1:raise TimeoutError('fixture lost response')
            return {'code':0,'data':{}}
        with state.using_backend(self.backend),patch.object(alert,'CFG',cfg),patch.object(alert,'_feishu_token',return_value='fixture-token'),patch.object(alert,'_http_json',side_effect=send):
            alert.dispatch([event]);notices.deliver_pending(alert);notices.deliver_pending(alert)
        self.assertEqual(len(seen),2);self.assertEqual(seen[0],seen[1])
        self.assertEqual(self.value('ha-notifications.json')['notices'],{})

    def test_notification_provider_rejection_is_not_retried(self):
        cfg,event=self.alert_fixture()
        with state.using_backend(self.backend),patch.object(alert,'CFG',cfg),patch.object(alert,'_feishu_token',return_value='fixture-token'),patch.object(alert,'_http_json',return_value={'code':999}) as send:
            alert.dispatch([event]);notices.deliver_pending(alert);notices.deliver_pending(alert)
            self.assertEqual(send.call_count,1)
        notice=next(iter(self.value('ha-notifications.json')['notices'].values()))
        self.assertEqual(notice['phase'],'requires_reconciliation')

    def test_private_alert_has_no_cooldown_log_or_delivery_intent(self):
        cfg,event=self.alert_fixture();cfg['no_record_names']=['fixture']
        with state.using_backend(self.backend),patch.object(alert,'CFG',cfg):alert.dispatch([event])
        self.assertFalse((self.data/'ha-notifications.json').exists())
        self.assertEqual(self.value('alert-log.json'),[])

    def test_backfill_completion_marker_and_history_share_one_commit(self):
        cfg={'roster':str(self.data/'roster.json'),'no_traffic_record_groups':[],'no_record_names':[]}
        revision=self.store.status()['revision']
        with state.using_backend(self.backend),patch.object(conn,'CFG',cfg),patch.object(conn,'_nodes',return_value=[]),patch.object(conn,'_subid_map',return_value={}),patch.object(conn,'_purge_no_record'):
            conn.backfill_once();conn.backfill_once()
        self.assertEqual(self.store.status()['revision'],revision+1)
        self.assertIn('_backfill_done',self.value('conn-offsets.json'))
        self.assertFalse((self.data/'conn-backfill.done').exists())

    def isolated_successor(self):
        payload={'uuid':'11111111-1111-4111-8111-111111111111','alias':'fixture','present':True}
        with self.assertRaises(state.StateBlocked),self.backend.transaction() as tx:
            tx.effect('user','USA-LAX-A1',payload)
        current=self.store.status();operation='c'*32
        self.store.begin_handover(operation,'LAX','IAD',1,current['revision'])
        self.store.complete_handover(operation,lambda *args:True)
        destination=Path(self.tmp.name)/'destination';destination.mkdir(mode=0o700)
        calls=[]
        class Runner:
            def __call__(self,holder,epoch,intent):calls.append(intent['target']);return True
            def observe(self,holder,epoch,intent):return None
        backend=state.Backend(destination,Gateway(self.store,'IAD'),'IAD',2,protocol,Runner());backend.bootstrap()
        proof={'operation_id':operation,'proof_kind':'provider_vm_stopped','power_state':'stopped',
               'binding_sha256':'a'*64,'revision':current['revision'],'commit_sha256':current['sha256']}
        backend.initialize_isolation(operation,'USA-LAX-A1',lambda op:proof)
        return backend,calls,payload

    def test_isolated_source_does_not_block_successor_business_and_latest_intent_supersedes_old(self):
        backend,calls,payload=self.isolated_successor()
        with state.using_backend(backend),state.transaction():
            state.save('roster.json',{'fixture':9})
            state.effect('user','USA-LAX-A1',dict(payload,present=False))
            state.effect('user','USA-IAD-A1',payload)
        self.assertEqual(calls,['USA-IAD-A1'])
        values=json.loads((backend.root/'ha-effects.json').read_text())['intents']
        self.assertEqual(len(values),1);intent=next(iter(values.values()))
        self.assertEqual(intent['target'],'USA-LAX-A1');self.assertFalse(intent['payload']['present'])
        self.assertEqual(json.loads((backend.root/'roster.json').read_text()),{'fixture':9})

    def test_verified_rejoin_discards_only_intents_covered_by_restored_checkpoint(self):
        backend,calls,payload=self.isolated_successor()
        covered=json.loads((backend.root/'ha-effects.json').read_text())['next_sequence']-1
        boot_status=self.store.snapshot();boot_status.pop('raw')
        with state.using_backend(backend),state.transaction():
            state.effect('subscription','USA-LAX-A1',{'subid':'u12345678','links':'fixture','config':'','present':True})
        proof={'node':'USA-LAX-A1','phase':'ready','boot_id':'fixture-current-kernel','checkpoint':boot_status,'covered_sequence':covered,
               'configuration_verified':True,'subscriptions_verified':True,'kernel_verified':True}
        result=backend.rejoin_node('USA-LAX-A1',lambda node:proof)
        self.assertEqual(result['phase'],'rejoined');self.assertEqual(calls,['USA-LAX-A1'])
        self.assertEqual(json.loads((backend.root/'ha-effects.json').read_text())['intents'],{})
        self.assertEqual(json.loads((backend.root/'ha-node-status.json').read_text())['nodes'],{})

    def test_unverified_rejoin_cannot_drop_pending_source_intents(self):
        backend,calls,payload=self.isolated_successor()
        revision=self.store.status()['revision']
        with self.assertRaises(state.StateBlocked):backend.rejoin_node('USA-LAX-A1',lambda node:{'phase':'ready','node':node})
        self.assertEqual(self.store.status()['revision'],revision)
        self.assertTrue(json.loads((backend.root/'ha-effects.json').read_text())['intents'])

    def test_rejoin_polling_transport_failure_preserves_isolation_and_pending_effects(self):
        backend,calls,payload=self.isolated_successor()
        before=self.store.status()
        backend.effect_runner.boot_proof=Mock(side_effect=TimeoutError('fixture unavailable'))
        self.assertEqual(backend.poll_rejoins(),[])
        self.assertEqual(self.store.status(),before)
        self.assertEqual(calls,[])
    def test_rejoin_polling_uses_fresh_proof_and_receipt_before_automatically_admitting_node(self):
        backend,calls,payload=self.isolated_successor()
        checkpoint=self.store.snapshot();checkpoint.pop('raw')
        covered=json.loads((backend.root/'ha-effects.json').read_text())['next_sequence']-1
        proof={'node':'USA-LAX-A1','phase':'ready','boot_id':'fixture-kernel','checkpoint':checkpoint,
            'covered_sequence':covered,'configuration_verified':True,'subscriptions_verified':True,'kernel_verified':True}
        backend.effect_runner.boot_proof=Mock(return_value=proof)
        results=backend.poll_rejoins();self.assertEqual(results[0]['phase'],'rejoined')
        backend.effect_runner.boot_proof.assert_called_once_with('IAD',2,'USA-LAX-A1')
        self.assertEqual(backend.poll_rejoins(),[])
        self.assertEqual(json.loads((backend.root/'ha-node-status.json').read_text())['nodes'],{})

    def test_existing_predecessor_projection_restores_into_a_controlled_new_generation(self):
        current=self.store.status();self.store.begin_handover('b'*32,'LAX','IAD',1,current['revision'])
        self.store.complete_handover('b'*32,lambda *args:True)
        successor=state.Backend(self.data,Gateway(self.store,'IAD'),'IAD',2,protocol)
        successor.restore_generation('b'*32,lambda:True)
        metadata=json.loads(successor.meta.read_text())
        self.assertEqual(metadata['status']['epoch'],2);self.assertEqual(metadata['status']['holder'],'IAD')
        archive=self.data/'.ha-generation-restores'/('b'*32)
        self.assertTrue((archive/'.ha-state-meta.json').exists())
        self.assertEqual(json.loads((archive/'.ha-state-meta.json').read_text())['status']['epoch'],1)
        successor.restore_generation('b'*32,lambda:True)  # Exact completed restore readback, no rewrite.

    def test_generation_restore_refuses_unverified_stop_and_same_epoch_overwrite(self):
        with self.assertRaises(state.StateBlocked):self.backend.restore_generation('b'*32,lambda:False)
        with self.assertRaises(state.StateBlocked):self.backend.restore_generation('b'*32,lambda:True)
        self.assertFalse((self.data/'.ha-generation-restores').exists())

    def test_rejoin_cannot_claim_sequence_coverage_outside_its_historical_checkpoint(self):
        backend,calls,payload=self.isolated_successor()
        status=self.store.snapshot();status.pop('raw')
        with state.using_backend(backend),state.transaction():
            state.effect('subscription','USA-LAX-A1',{'subid':'u12345678','links':'fixture','config':'','present':True})
        value=json.loads((backend.root/'ha-effects.json').read_text())
        proof={'node':'USA-LAX-A1','phase':'ready','boot_id':'fixture-kernel','checkpoint':status,
               'covered_sequence':value['next_sequence']-1,'configuration_verified':True,
               'subscriptions_verified':True,'kernel_verified':True}
        revision=self.store.status()['revision']
        with self.assertRaises(state.StateBlocked):backend.rejoin_node('USA-LAX-A1',lambda node:proof)
        self.assertEqual(self.store.status()['revision'],revision)
