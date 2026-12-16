from pathlib import Path
import sys
import json
import tempfile
import unittest
import uuid
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'panel-api'))
import panai_guarded as guard
import panai_safe


class GuardedManagement(unittest.TestCase):
    def test_partial_result_stops_before_more_writes_and_keeps_receipt(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(panai_safe, 'MARKER', Path(tmp)/'OFF'):
            nodes=[dict(code=k) for k in ('a','b','c')]
            calls=[]
            def apply(node,cfg,intent,check_only):
                calls.append((node['code'], check_only))
                if not check_only and node['code']=='b':
                    raise TimeoutError()
            with patch.object(guard,'dispatch',side_effect=apply):
                with self.assertRaises(RuntimeError):
                    guard.converge(nodes,{},dict(kind='block',present=True))
            self.assertEqual(calls,[('a',True),('b',True),('c',True),('a',False),('b',False)])
            receipt=json.loads((Path(tmp)/'management-pending.json').read_bytes())
            self.assertEqual(set(receipt),{'op','kind','present'})

    def test_guarded_blocklist_retains_original_ten_across_add_remove(self):
        import panai_admin as admin
        import panai_ha_state as state
        with tempfile.TemporaryDirectory() as tmp, patch.object(panai_safe, 'MARKER', Path(tmp)/'OFF'), \
                patch.object(state,'get_backend',return_value=None), \
                patch.object(admin,'CFG',{'roster':str(Path(tmp)/'roster.json'),'nodes':[{'code':'fixture'}]}), \
                patch.object(admin,'sync_all',side_effect=AssertionError('unexpected full sync')), \
                patch.object(guard,'dispatch') as send:
            (Path(tmp)/'MANUAL_ONLY').touch(mode=0o600)
            prior={f'192.0.2.{i}':{'reason':'fixture'} for i in range(1,11)}
            admin._save_blocklist(prior)
            with panai_safe.manual_request():
                admin.block_ip('192.0.2.40')
                self.assertEqual(len(admin.load_blocklist()),11)
                admin.unblock_ip('192.0.2.40')
            self.assertEqual(send.call_count,4)
            self.assertEqual(admin.load_blocklist(),prior)
            self.assertFalse((Path(tmp)/'management-pending.json').exists())

    def test_manual_requests_do_not_authorize_automatic_enforcement(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with patch.object(panai_safe, 'MARKER', root/'ENFORCEMENT_OFF'):
                (root/'MANUAL_ONLY').touch(mode=0o600)
                self.assertTrue(panai_safe.off())
                with panai_safe.manual_request():
                    self.assertFalse(panai_safe.off())
                    panai_safe.MARKER.touch()
                    self.assertTrue(panai_safe.off())
                panai_safe.MARKER.unlink()
                self.assertTrue(panai_safe.off())

    def test_one_identity_in_both_inbounds_and_preserve_unrelated_fields(self):
        uid, other = str(uuid.uuid4()), str(uuid.uuid4())
        users = [{'id':uid,'email':'fixture'}, {'id':other,'email':'other'}]
        config = {'inbounds':[dict(tag=tag,settings={'clients':users})
                              for tag in ('vless-in','vless-h3')], 'routing':{'rules':[]}}
        without = guard.account_candidate(config, uid, 'fixture', False)
        for inbound in without['inbounds']:
            self.assertEqual(inbound['settings']['clients'], [users[1]])
        restored = guard.account_candidate(without, uid, 'fixture', True)
        self.assertEqual(restored['routing'], config['routing'])
        self.assertEqual(len(config['inbounds'][0]['settings']['clients']),2)
        for inbound in restored['inbounds']:
            self.assertCountEqual(inbound['settings']['clients'],users)
        for alias in ('other',uid,'invalid alias'):
            with self.assertRaises(ValueError):
                guard.account_candidate(without,uid,alias,True)
        with self.assertRaises(ValueError):
            guard.account_candidate({'inbounds':config['inbounds'][:1]},uid,'fixture',False)

    def test_firewall_delta_preserves_all_other_rules_and_rejects_stale_state(self):
        before = {'nftables':[{'set':{'family':'inet','table':'panai_gate','name':'block4',
                                        'elem':['192.0.2.1']}}, {'rule':{'expr':['fixture']}}]}
        new = guard.block_candidate(before, '192.0.2.2', True, ['192.0.2.1'])
        self.assertEqual(new['nftables'][1],before['nftables'][1])
        self.assertEqual(new['nftables'][0]['set']['elem'],['192.0.2.1','192.0.2.2'])
        with self.assertRaises(ValueError):
            guard.block_candidate(before,'192.0.2.2',True,[])
        self.assertEqual(guard.block_candidate(new,'192.0.2.2',False,
                         ['192.0.2.1','192.0.2.2']),before)

    def test_explicit_request_requires_bounded_intent(self):
        for item in ({'kind':'shell'}, {'kind':'block','ip':'not-address','present':True},
                     {'kind':'user','uid':'invalid','alias':'fixture','present':True}):
            with self.assertRaises(ValueError):
                guard.validate(item)
