import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import uuid
from urllib.parse import urlsplit, parse_qs

ROOT=Path(__file__).parents[1];sys.path.insert(0,str(ROOT/'panel-api'))
import panai_transport as t
import panai_ha_effects as effects
from panai_xray_sub import outbound_for
from panai_subscriptions import vless_link_for

UID='11111111-1111-4111-8111-111111111111'
USER={'uuid':UID,'alias':'fixture','present':True}


class H3Accounts(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name);self.config=self.root/'config.json';self.sub=self.root/'sub';self.sub.mkdir()
        main={'tag':'vless-in','protocol':'vless','settings':{'clients':[],'decryption':'fixture'},'streamSettings':{}}
        self.config.write_text(json.dumps({'inbounds':[main,t.server_inbound(main)]}));self.config.chmod(0o640)
        self.users={'vless-in':{},'vless-h3':{}};self.fail=None
        self.executor=effects.Executor('USA-IAD-A1',self.config,self.sub,'fixture-xray',self.run_command)

    def run_command(self,args,**kwargs):
        action=args[2]
        tag=next((v.split('=',1)[1] for v in args if v.startswith('-tag=')),None)
        if action=='adu':
            value=json.loads(Path(args[-1]).read_text())['inbounds'][0];tag=value['tag']
        if self.fail==(action,tag):return subprocess.CompletedProcess(args,1,b'',b'')
        if action=='inbounduser':
            value={'users':[{'email':email,'account':{'id':uid}} for email,uid in self.users[tag].items()]}
            return subprocess.CompletedProcess(args,0,json.dumps(value).encode(),b'')
        if action=='adu':
            for user in value['settings']['clients']:self.users[tag][user['email']]=user['id']
        elif action=='rmu':self.users[tag].pop(args[-1],None)
        else:raise AssertionError(action)
        return subprocess.CompletedProcess(args,0,b'',b'')

    def test_add_revoke_and_rebind_apply_to_both_transports(self):
        self.assertTrue(self.executor.user(USER))
        self.assertTrue(self.executor.verify_runtime_configuration())
        renamed=dict(USER,alias='updated');self.assertTrue(self.executor.user(renamed))
        self.assertEqual(self.users,{'vless-in':{'updated':UID},'vless-h3':{'updated':UID}})
        self.assertTrue(self.executor.user(dict(renamed,present=False)))
        self.assertEqual(self.users,{'vless-in':{},'vless-h3':{}})
        self.assertEqual(self.config.stat().st_mode&0o777,0o640)

    def test_missing_runtime_account_on_either_transport_is_not_accepted(self):
        self.executor.user(USER);self.users['vless-h3'].clear()
        self.assertFalse(self.executor.inspect_user(USER))
        with self.assertRaises(RuntimeError):self.executor.verify_runtime_configuration()

    def test_failed_second_transport_is_not_acknowledged_or_persisted(self):
        before=self.config.read_bytes();self.fail=('adu','vless-h3')
        with self.assertRaises(RuntimeError):self.executor.user(USER)
        self.assertFalse(self.executor.inspect_user(USER));self.assertEqual(self.config.read_bytes(),before)

    def test_failed_revoke_on_second_transport_is_not_reported_done(self):
        self.executor.user(USER);self.fail=('rmu','vless-h3')
        with self.assertRaises(RuntimeError):self.executor.user(dict(USER,present=False))
        self.assertFalse(self.executor.inspect_user(dict(USER,present=False)))

    def test_kick_rebinds_both_and_preserves_unrelated_users(self):
        self.executor.user(USER)
        other_uid=str(uuid.uuid4())
        for users in self.users.values():users['other']=other_uid
        self.assertTrue(self.executor.kick(USER))
        for users in self.users.values():
            self.assertEqual(users['fixture'],UID)
            self.assertEqual(users['other'],other_uid)

    def test_public_or_untrusted_backend_is_refused(self):
        config=json.loads(self.config.read_text());config['inbounds'][1]['listen']='0.0.0.0'
        with self.assertRaises(ValueError):t.managed_inbounds(config)
        config=json.loads(self.config.read_text());config['inbounds'][1]['streamSettings']['sockopt']['trustedXForwardedFor']=['0.0.0.0/0']
        with self.assertRaises(ValueError):t.managed_inbounds(config)


class H3Rendering(unittest.TestCase):
    def node(self):return {'code':'USA-IAD-A1','address':'45.11.230.84','port':443,'encryption':'fixture','sni':'www.apple.com','pbk':'fixture','sid':'1234'}

    def test_legacy_and_h3_preserve_identity_and_endpoint(self):
        node=self.node();legacy=outbound_for(UID,node)
        self.assertEqual(legacy['streamSettings']['security'],'reality')
        node['transport']=dict(t.H3_DESCRIPTOR);new=outbound_for(UID,node)
        self.assertEqual(new['settings'],legacy['settings']);self.assertEqual(new['tag'],legacy['tag'])
        self.assertEqual(new['streamSettings']['tlsSettings'],{'serverName':t.H3_HOST,'alpn':['h3']})
        self.assertNotIn('allowInsecure',json.dumps(new))
        q=parse_qs(urlsplit(vless_link_for(UID,'fixture',node)).query)
        self.assertEqual(q['type'],['xhttp']);self.assertEqual(q['security'],['tls']);self.assertEqual(q['alpn'],['h3'])

    def test_unknown_descriptor_is_rejected(self):
        node=self.node();node['transport']={'type':'anything'}
        with self.assertRaises(ValueError):outbound_for(UID,node)

    def test_frontend_overwrites_client_origin_headers_and_uses_existing_certificate(self):
        conf=t.nginx_frontend()
        self.assertIn('proxy_set_header X-Forwarded-For $remote_addr;',conf)
        self.assertNotIn('$proxy_add_x_forwarded_for',conf)
        self.assertIn('proxy_pass http://127.0.0.1:25443;',conf)
        self.assertIn('access_log off;',conf)

    def snapshot(self):
        rows=[]
        for name,(hook,priority) in t.H3_CHAINS.items():
            rows.append({'chain':{'name':name,'type':'filter','hook':hook,'prio':priority,'policy':'accept','comment':'panai-h3-v1'}})
        for name,rules in t.h3_rules().items():
            rows.extend({'rule':{'chain':name,'expr':expr}} for expr in rules)
        return {'nftables':rows}

    def test_udp_policy_checks_blocking_isolation_metering_and_accounting(self):
        snapshot=self.snapshot();self.assertTrue(t.h3_rules_match(snapshot))
        for chain in t.H3_CHAINS:
            changed=copy.deepcopy(snapshot)
            index=next(i for i,row in enumerate(changed['nftables']) if row.get('rule',{}).get('chain')==chain)
            del changed['nftables'][index]
            self.assertFalse(t.h3_rules_match(changed),chain)

    def test_foreign_chain_is_not_overwritten(self):
        value=self.snapshot();value['nftables'][0]['chain']['comment']='another-owner'
        with self.assertRaises(RuntimeError):t.h3_policy_commands(value)

    def test_udp_meters_do_not_match_existing_tcp_meter_rebuild_pattern(self):
        text=t.h3_policy_commands({})
        self.assertNotIn('meter thr_',text);self.assertNotIn('meter slw_',text)
        self.assertIn('udp dport 443',text);self.assertIn('@node4 drop',text)


if __name__=='__main__':unittest.main()
