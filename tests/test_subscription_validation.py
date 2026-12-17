import copy
import importlib.util
import json
from pathlib import Path
import sys
import unittest
from urllib.parse import urlsplit, urlunsplit, parse_qsl, urlencode
ROOT=Path(__file__).parents[1]
sys.path.insert(0,str(ROOT/'panel-api'))
from panai_subscription_validation import validate_links, validate_config, validate_inventory
from panai_subscriptions import vless_link_for
from panai_xray_sub import xray_config_for
from panai_transport import H3_DESCRIPTOR
UID='11111111-1111-4111-8111-111111111111'

class SubscriptionValidation(unittest.TestCase):
    def setUp(self):
        self.nodes=[dict(code='USA-LAX-A1',address='192.0.2.1',port=443,encryption='fixture1',sni='example.org',pbk='key1',sid='01'),
                    dict(code='USA-IAD-A1',address='192.0.2.2',port=443,encryption='fixture2',sni='example.com',pbk='key2',sid='02',transport=dict(H3_DESCRIPTOR))]
        self.links=[vless_link_for(UID,'fixture',node) for node in self.nodes]
        self.conf=json.loads(xray_config_for(UID,'fixture',self.nodes))
    def test_dual_paths_follow_account_scope(self):
        import base64
        from panai_subscriptions import render
        for node in self.nodes:
            node.update(transport=dict(H3_DESCRIPTOR), reality_fallback_port=4443)
        selected = self.nodes[1]
        encoded, raw = render(UID, {'name':'test','nodes':[selected['code']]}, {'nodes':self.nodes})
        links = base64.b64decode(encoded).decode().splitlines()
        conf = json.loads(raw)
        self.assertEqual(len(links), 2)
        self.assertEqual([urlsplit(link).port for link in links], [443, 4443])
        validate_links(links, UID, [selected])
        validate_config(conf, UID, [selected])
        tags = [selected['code'], 'tcp-' + selected['code']]
        self.assertEqual(conf['observatory']['subjectSelector'], tags)
        self.assertEqual(conf['routing']['balancers'][0]['fallbackTag'], tags[-1])
        self.assertEqual(render(UID, {'enable':False}, {'nodes':self.nodes}), ('',''))
        bad = copy.deepcopy(conf)
        bad['routing']['balancers'][0]['fallbackTag'] = 'direct'
        with self.assertRaises(ValueError):
            validate_config(bad, UID, [selected])
        with self.assertRaises(ValueError):
            validate_links(links[:-1], UID, [selected])

    def test_tcp_and_udp_may_share_a_port(self):
        import base64
        from panai_subscriptions import render
        dual = dict(self.nodes[1], reality_fallback_port=443)
        links, raw = render(UID, {}, {'nodes': [dual]})
        values = base64.b64decode(links).decode().splitlines()
        validate_links(values, UID, [dual])
        validate_config(json.loads(raw), UID, [dual])
        with self.assertRaises(ValueError):
            validate_links(values[:1] * 2, UID, [dual])

    def test_invalid_fallback_never_adds_transport(self):
        for port in (True, 0, 65536, '443'):
            with self.assertRaises(ValueError):
                xray_config_for(UID,'test',[dict(self.nodes[1],reality_fallback_port=port)])
        with self.assertRaises(ValueError):
            xray_config_for(UID,'test',[dict(self.nodes[0],reality_fallback_port=443)])

    def test_mixed_transport_artifacts(self):
        validate_links(self.links,UID,self.nodes);validate_config(self.conf,UID,self.nodes)
    def test_query_fields_individually_corrupted(self):
        for index,link in enumerate(self.links):
            parsed=urlsplit(link);query=dict(parse_qsl(parsed.query))
            for key in query:
                changed=dict(query);changed[key]='wrong'
                links=list(self.links);links[index]=urlunsplit(parsed._replace(query=urlencode(changed)))
                with self.subTest(index=index,key=key),self.assertRaises(ValueError):validate_links(links,UID,self.nodes)
    def test_duplicate_query_and_wrong_port(self):
        for suffix in ('&alpn=h3','&allowInsecure=1'):
            links=list(self.links);parsed=urlsplit(links[1]);links[1]=urlunsplit(parsed._replace(query=parsed.query+suffix))
            with self.assertRaises(ValueError):validate_links(links,UID,self.nodes)
        with self.assertRaises(ValueError):validate_links([self.links[0].replace(':443?',':444?'),self.links[1]],UID,self.nodes)
    def test_json_tls_and_identity_fail_closed(self):
        for field in ('serverName','alpn','allowInsecure'):
            conf=copy.deepcopy(self.conf);conf['outbounds'][1]['streamSettings']['tlsSettings'][field]='wrong'
            with self.assertRaises(ValueError):validate_config(conf,UID,self.nodes)
        for field in ('id','encryption'):
            conf=copy.deepcopy(self.conf);conf['outbounds'][1]['settings']['vnext'][0]['users'][0][field]='wrong'
            with self.assertRaises(ValueError):validate_config(conf,UID,self.nodes)
    def test_json_xhttp_and_reality_fields_fail_closed(self):
        for index,section in ((0,'realitySettings'),(1,'xhttpSettings')):
            for field in self.conf['outbounds'][index]['streamSettings'][section]:
                conf=copy.deepcopy(self.conf);conf['outbounds'][index]['streamSettings'][section][field]='wrong'
                with self.assertRaises(ValueError):validate_config(conf,UID,self.nodes)
    def test_duplicate_missing_tags_and_wrong_selectors(self):
        for action in ('duplicate','missing','balancer','observatory'):
            conf=copy.deepcopy(self.conf)
            if action=='duplicate':conf['outbounds'].append(copy.deepcopy(conf['outbounds'][0]))
            elif action=='missing':conf['outbounds'].pop(0)
            elif action=='balancer':conf['routing']['balancers'][0]['selector'][0]='wrong'
            else:conf['observatory']['subjectSelector'][0]='wrong'
            with self.subTest(action=action),self.assertRaises(ValueError):validate_config(conf,UID,self.nodes)
    def test_all_missing_json_is_rejected(self):
        with self.assertRaises(ValueError):validate_inventory([Path('u1')],[],{'u1.json'})
        validate_inventory([Path('u1')],[Path('u1.json')],{'u1.json'})
    def test_both_importers_preserve_h3_and_legacy(self):
        for relative in ('src/register-node.py','panel-api/deploy/register-node.py'):
            spec=importlib.util.spec_from_file_location('register_fixture',ROOT/relative);mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
            for index,link in enumerate(self.links):
                out=mod.make_outbound(self.nodes[index]['code'],mod.parse_vless(link))
                if index: self.assertEqual(out['streamSettings'],self.conf['outbounds'][index]['streamSettings'])
                else:
                    reality=out['streamSettings']['realitySettings'];self.assertEqual(reality.pop('show'),False);self.assertEqual(reality.pop('spiderX'),'/')
                    self.assertEqual(out['streamSettings'],self.conf['outbounds'][index]['streamSettings'])
            for change in ('&alpn=bad','&allowInsecure=1'):
                parsed=urlsplit(self.links[1]);bad=urlunsplit(parsed._replace(query=parsed.query+change))
                with self.assertRaises(ValueError):mod.parse_vless(bad)
            with self.assertRaises(ValueError):mod.parse_vless(self.links[1].replace(':443?',':0?'))
