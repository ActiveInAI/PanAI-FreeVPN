import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'panel-api'))
import panai_identity as identity
import panai_conn as conn
import panai_node_quota as quota
import panai_alert as alert
import panai_locfix as loc
s=importlib.util.spec_from_file_location('rate_policy',ROOT/'panel-api/user_rate_policy.py')
rate=importlib.util.module_from_spec(s);s.loader.exec_module(rate)


class AccountPolicyTests(unittest.TestCase):
    def setUp(self):
        self.cfg={'no_record_names':['开发专用-003'],'no_traffic_record_groups':[]}
        self.roster={'target':{'name':'开发专用-003'},'other':{'name':'开发专用-0030'}}
    def test_exact_account_only(self):
        self.assertTrue(identity.future_no_record(self.roster['target'],self.cfg))
        self.assertFalse(identity.future_no_record(self.roster['other'],self.cfg))
    def test_collector_skips_new_activity_but_preserves_existing_history(self):
        with patch.object(conn,'CFG',self.cfg),patch.object(conn,'_load_roster',return_value=self.roster):
            self.assertEqual(conn._no_record_uuids(),{'target'})
            self.assertEqual(conn._no_record_uuids(include_future=False),set())
    def test_quota_collection_skips_future_account(self):
        with patch.object(quota,'_ident',return_value=identity):
            self.assertEqual(quota.no_record_uuids(self.cfg,self.roster),{'target'})
    def test_existing_target_quota_is_frozen_while_other_account_updates(self):
        import time
        store={'period':time.strftime('%Y-%m'),'nodes':{'fixture':{'target':{'used':7,'last':10},'other':{'used':2,'last':10}}}}
        cfg=self.cfg|{'nodes':[{'code':'fixture'}]}
        with patch.object(quota,'_ident',return_value=identity),patch.object(quota,'load_json',return_value=store),patch.object(quota,'node_stats',return_value={'target':999,'other':20}),patch.object(quota,'save_store'):
            result=quota.collect(cfg,{'target'},self.roster)
        self.assertEqual(result['nodes']['fixture']['target'],{'used':7,'last':10})
        self.assertEqual(result['nodes']['fixture']['other'],{'used':12,'last':20})
    def test_month_change_preserves_target_and_resets_ordinary_account(self):
        store={'period':'2000-01','nodes':{'fixture':{'target':{'used':7,'last':10},'other':{'used':2,'last':10}}}}
        cfg=self.cfg|{'nodes':[{'code':'fixture'}]}
        with patch.object(quota,'_ident',return_value=identity),patch.object(quota,'load_json',return_value=store),patch.object(quota,'node_stats',return_value={'target':999,'other':20}),patch.object(quota,'save_store'):
            result=quota.collect(cfg,{'target'},self.roster)
        self.assertEqual(result['nodes']['fixture']['target'],{'used':7,'last':10})
        self.assertEqual(result['nodes']['fixture']['other'],{'used':10,'last':20})
    def test_alerts_do_not_include_target_or_match_other_number(self):
        with patch.object(alert,'CFG',self.cfg):
            self.assertTrue(alert._no_record_name('开发专用-003'))
            self.assertFalse(alert._no_record_name('开发专用-0030'))
    def test_location_rejected_before_any_write_or_accuracy_attempt(self):
        with patch.object(loc,'CFG',self.cfg),patch.object(loc,'_load',return_value=self.roster),patch.object(loc,'_save') as save:
            with self.assertRaises(ValueError):loc._store_fix('target',{},'fixture','')
            save.assert_not_called()


class IsolatedRateTests(unittest.TestCase):
    def test_route_appended_after_existing_security_rules(self):
        source={'outbounds':[{'tag':'direct','protocol':'freedom','settings':{}},{'tag':'block','protocol':'blackhole'}],
                'routing':{'rules':[{'type':'field','protocol':['bittorrent'],'outboundTag':'block'}]},'inbounds':[{'fixture':True}]}
        output,clone=rate.build_config(source,'target-fixture')
        self.assertEqual(output['routing']['rules'][:-1],source['routing']['rules'])
        self.assertEqual(output['inbounds'],source['inbounds'])
        self.assertEqual(output['outbounds'][:-1],source['outbounds'])
        self.assertEqual(clone['streamSettings']['sockopt']['mark'],rate.MARK)
        self.assertEqual(output['routing']['rules'][-1]['user'],['target-fixture'])
        with self.assertRaises(RuntimeError):rate.build_config(output,'target-fixture')
    def test_catch_all_direct_rule_cannot_bypass_account_cap(self):
        source={'outbounds':[{'tag':'direct','protocol':'freedom'}],
                'routing':{'rules':[{'type':'field','network':'tcp,udp','outboundTag':'direct'}]}}
        with self.assertRaises(RuntimeError):rate.build_config(source,'target-fixture')
    def test_rules_do_not_match_public_ips_or_write_usage_logs(self):
        rules=rate.nft_rules()
        self.assertNotIn('saddr',rules);self.assertNotIn('daddr',rules)
        self.assertNotIn('counter',rules);self.assertNotIn(' log ',rules)
        self.assertEqual(rules.count('2 mbytes/second'),2)
    def test_native_nft_unit_representation_is_normalized_and_wrong_rate_rejected(self):
        value=self.native_table()
        rate.verify_table(value)
        value['nftables'][-1]['rule']['expr'][-2]['limit']['rate']=1
        with self.assertRaises(RuntimeError):rate.verify_table(value)
    @staticmethod
    def native_table():
        value={'nftables':[{'chain':{'family':'inet','name':n,'table':rate.TABLE,'hook':h,'prio':-150,'type':'filter','policy':'accept'}} for n,h in [('account_out','output'),('account_in','prerouting')]]}
        match={'match':{'op':'==','left':{'meta':{'key':'mark'}},'right':rate.MARK}}
        setter={'mangle':{'key':{'ct':{'key':'mark'}},'value':{'meta':{'key':'mark'}}}}
        value['nftables'].append({'rule':{'family':'inet','table':rate.TABLE,'chain':'account_out','expr':[match,setter]}})
        for chain in ['account_out','account_in']:
            value['nftables'].append({'rule':{'family':'inet','table':rate.TABLE,'chain':chain,'expr':[{'match':{'op':'==','left':{'ct':{'key':'mark'}},'right':rate.MARK}},{'limit':{'rate':2,'rate_unit':'mbytes','burst':256,'burst_unit':'kbytes','per':'second','inv':True}},{'drop':None}]}})
        return value
    def test_incomplete_rule_semantics_are_rejected(self):
        for change in ['hook','drop','match','setter']:
            value=self.native_table()
            if change=='hook':value['nftables'][0]['chain']['hook']='input'
            elif change=='drop':value['nftables'][-1]['rule']['expr'].pop()
            elif change=='match':value['nftables'][-1]['rule']['expr'][0]['match']['left']={'meta':{'key':'mark'}}
            else:value['nftables'][2]['rule']['expr'].pop()
            with self.assertRaises(RuntimeError):rate.verify_table(value)
    def test_other_forwarding_outbound_requires_review(self):
        source={'outbounds':[{'tag':'direct','protocol':'freedom'},{'tag':'other','protocol':'freedom'}],
                'routing':{'rules':[{'type':'field','network':'tcp','outboundTag':'other'}]}}
        with self.assertRaises(RuntimeError):rate.build_config(source,'target-fixture')
