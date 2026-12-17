"""Authenticated read-only provider tests use a synthetic endpoint and no network."""
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'panel-api'))
spec = importlib.util.spec_from_file_location('provider_api', ROOT/'panel-api/panai-panel-api.py')
api = importlib.util.module_from_spec(spec)
spec.loader.exec_module(api)


class KuroitTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.profile = self.root/'kuroit-api.json'
        self.token = self.root/'kuroit-api.token'
        self.token.write_text('fixture-only')
        self.token.chmod(0o600)
        self.node = dict(code='test', provider='kuroit')
        self.config = dict(path='/api/fixture/servers/{id}/traffic', nodes={'test': '17'},
                           fields=dict(id='data.id', used='data.used', quota='data.limit',
                                       rx='data.received', tx='data.sent'), unit='GiB')
        self.payload = {'data': {'id':17, 'used':12, 'limit':20, 'received':4, 'sent':8}}
        self.save()

    def save(self):
        self.profile.write_text(json.dumps(self.config))
        self.profile.chmod(0o600)

    def read(self):
        self.read_calls = []
        def get(path, token):
            self.read_calls.append(path)
            return self.payload
        return api._kuroit_traffic(self.node, self.root, get)

    def test_account_bound_and_converted(self):
        result = self.read()
        self.assertEqual(self.read_calls, ['/api/fixture/servers/17/traffic'])
        self.assertEqual(result['remaining_gb'],8.6)
        self.assertEqual(result['used_gb'],12.9)
        self.assertEqual(result['tx_gb'],8.59)
        self.assertNotIn('fixture-only',json.dumps(result))

    def test_credential_permissions_symlink_and_missing(self):
        self.token.chmod(0o644)
        self.assertEqual(self.read()['api_status'],'configuration_error')
        self.assertFalse(self.read_calls)
        self.token.unlink()
        self.token.symlink_to(self.profile)
        self.assertEqual(self.read()['api_status'],'configuration_error')
        self.profile.unlink()
        self.assertEqual(self.read()['api_status'],'not_configured')

    def test_bad_identity_partial_data_and_non_finite_usage(self):
        for k,v in [('id',99),('limit',0),('used',-1),('used','NaN'),('used',True),('limit',None)]:
            with self.subTest(field=k):
                self.payload['data'][k]=v
                self.assertEqual(self.read(),{'api_status':'invalid_response'})
                self.payload['data'][k]={'id':17,'limit':20,'used':12}[k]

    def test_no_arbitrary_destination_or_path(self):
        for path in ['https://invalid.example/{id}','//other/{id}', '/api/../{id}', '/api/{id}?key=1', '/api/no-id']:
            self.config['path']=path
            self.save()
            self.assertEqual(self.read()['api_status'],'configuration_error')
            self.assertFalse(self.read_calls)

    def test_provider_failure_falls_back_without_secrets(self):
        with patch.object(api,'all_nodes',return_value=[self.node]), patch.object(api,'_TRAFFIC_CACHE',{'ts':0,'data':[]}), \
             patch.object(api,'_kuroit_traffic',return_value={'api_status':'access_denied'}), \
             patch.object(api,'_vnstat_traffic',return_value=dict(remaining_gb=120,used_gb=30,quota_gb=150)):
            row=api.node_traffic()[0]
            self.assertEqual((row['source'],row['api_status']),('vnstat','access_denied'))

    def test_no_redirect_or_retry(self):
        for status, expected in [(301,'unavailable'),(401,'access_denied'),(403,'access_denied'),(429,'rate_limited')]:
            with patch('http.client.HTTPSConnection') as conn:
                conn.return_value.getresponse.return_value.status=status
                self.assertEqual(api._kuroit_traffic(self.node,self.root),{'api_status':expected})
                conn.assert_called_once_with('console.webpillar.co.uk',timeout=8)
                conn.return_value.request.assert_called_once()
                self.assertEqual(conn.return_value.request.call_args.args[0],'GET')
                conn.return_value.close.assert_called_once()
