import copy
import importlib.util
from pathlib import Path
import tempfile
import unittest

spec=importlib.util.spec_from_file_location('client_transport',Path(__file__).parents[1]/'src/xray_transport_restore.py')
c=importlib.util.module_from_spec(spec);spec.loader.exec_module(c)


def native():
    return {'tag':'USA-IAD-A1','proxySettings':{'_TypedMessage_':'xray.proxy.vless.outbound.Config',
        'vnext':{'address':'45.11.230.84','port':443,'user':{'account':{
            '_TypedMessage_':'xray.proxy.vless.Account','id':'11111111-1111-4111-8111-111111111111',
            'encryption':'fixture-public-key','seconds':1}}}},
        'senderSettings':{'_TypedMessage_':'xray.app.proxyman.SenderConfig','streamSettings':{
            'protocolName':'tcp','securityType':'xray.transport.internet.reality.Config','securitySettings':[{
                '_TypedMessage_':'xray.transport.internet.reality.Config','serverName':'www.apple.com',
                'Fingerprint':'chrome','publicKey':list(range(32)),'shortId':list(range(8)),
                'spiderX':'/','spiderY':[0]*10}]}}}


class ClientTransportTests(unittest.TestCase):
    def test_conversion_preserves_identity_address_and_mlkem_parameters(self):
        before=native();old=c.profile(before);new=c.profile(before,h3=True)
        self.assertEqual(before,native())
        self.assertEqual(new['settings'],old['settings'])
        peer=new['settings']['vnext'][0]
        self.assertEqual(peer['address'],'45.11.230.84')
        self.assertEqual(peer['users'][0]['id'],'11111111-1111-4111-8111-111111111111')
        self.assertEqual(peer['users'][0]['encryption'],'mlkem768x25519plus.native.0rtt.fixture-public-key')

    def test_altered_endpoint_or_unsupported_crypto_refuses_before_write(self):
        for field,value in [('address','192.0.2.1'),('port',444)]:
            item=native();item['proxySettings']['vnext'][field]=value
            with self.assertRaises(ValueError):c.profile(item,h3=True)
        item=native();item['proxySettings']['vnext']['user']['account']['encryption']='none'
        with self.assertRaises(ValueError):c.profile(item,h3=True)

    def test_non_target_and_nondefault_legacy_fields_are_not_silently_overwritten(self):
        item=native();item['tag']='JPN-TYO-A1'
        with self.assertRaises(ValueError):c.profile(item,h3=True)
        item=native();item['senderSettings']['streamSettings']['socketSettings']={'mark':42}
        with self.assertRaises(ValueError):c.profile(item)

    def test_lax_uses_its_canonical_endpoint_and_preserves_account(self):
        item=native();item['tag']='USA-LAX-A1'
        item['proxySettings']['vnext']['address']='93.179.112.188'
        legacy=c.profile(item);h3=c.profile(item,h3=True)
        self.assertEqual(h3['settings'],legacy['settings'])
        self.assertEqual(h3['settings']['vnext'][0]['address'],'93.179.112.188')
        self.assertEqual(h3['streamSettings'],c.h3_stream())
        item['proxySettings']['vnext']['address']='45.11.230.84'
        with self.assertRaises(ValueError):c.profile(item,h3=True)
        item=native();item['senderSettings']['streamSettings']['securitySettings'][0]['spiderY'][0]=1
        with self.assertRaises(ValueError):c.profile(item)

    def test_runtime_verification_requires_tls_hostname_alpn_and_path(self):
        item=native();item['senderSettings']['streamSettings']={
            'protocolName':'splithttp','securityType':'xray.transport.internet.tls.Config',
            'securitySettings':[{'serverName':c.HOST,'nextProtocol':['h3']}],
            'transportSettings':[{'protocolName':'splithttp','settings':{'host':c.HOST,'path':c.PATH,'mode':'packet-up'}}]}
        self.assertTrue(c.is_h3(item))
        bad=copy.deepcopy(item);bad['senderSettings']['streamSettings']['securitySettings'][0]['allowInsecure']=True
        self.assertFalse(c.is_h3(bad))
        bad=copy.deepcopy(item);bad['senderSettings']['streamSettings']['transportSettings'][0]['settings']['path']='/other/'
        self.assertFalse(c.is_h3(bad))

    def test_state_directory_and_journals_are_private(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)/'restore';restore=c.Restore(state=root)
            c.atomic(root/'test.json',{'phase':'fixture'})
            self.assertEqual(root.stat().st_mode&0o777,0o700)
            self.assertEqual((root/'test.json').stat().st_mode&0o777,0o600)

    def test_remote_management_target_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):c.Restore(api='192.0.2.2:10855',state=Path(tmp)/'state')


if __name__=='__main__':unittest.main()
