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

    def official(self, limit=None):
        import uuid
        import datetime
        self.profile.unlink()
        self.node.update(address='192.0.2.8', vnstat={'quota_gb': 100})
        self.sid = str(uuid.uuid4())
        today = datetime.datetime.now(datetime.timezone.utc).date()
        server = {'id':self.sid, 'network':{'primary':{
            'ipv4':[{'address':self.node['address']}], 'limit':limit}},
            'currentMonthlyPeriod':{'start':str(today)+'T00:00:00.000000Z',
                                    'end':str(today)+'T23:59:59.999999Z'},
            'state':{'network':{'primary':{'traffic':{
                'rx':1000000000,'tx':2000000000,'total':3000000000}}}}}
        self.listing = {'current_page':1, 'last_page':1, 'data':[server]}
        self.paths = []
        def get(path, token):
            self.paths.append(path)
            return self.listing if path.startswith('/api/server?') else {'data':server}
        self.fetch = lambda: api._kuroit_traffic(self.node, self.root, get)
        return server

    def test_official_list_and_state_with_plan_fallback(self):
        server = self.official()
        row = self.fetch()
        self.assertEqual(row['source'], 'kuroit')
        self.assertEqual(row['quota_source'],'plan')
        self.assertEqual((row['used_gb'], row['remaining_gb'],row['rx_gb'],row['tx_gb']), (3,97,1,2))
        self.assertEqual(self.paths, ['/api/server?results=20&page=1','/api/server/'+self.sid+'?state=true'])
        self.assertNotIn(self.sid,json.dumps(row))
        self.assertNotIn(self.node['address'],json.dumps(row))
        server['network']['primary']['limit']=50
        self.assertEqual(self.fetch()['remaining_gb'],47)

    def test_official_decimal_gb_suffix_and_exact_bytes(self):
        server = self.official('3072 GB')
        row = self.fetch()
        self.assertEqual(row['quota_source'], 'kuroit')
        self.assertEqual((row['quota_gb'], row['used_gb'], row['remaining_gb']), (3072, 3, 3069))
        server['network']['primary']['limit'] = '5120 GB'
        self.assertEqual(self.fetch()['remaining_gb'], 5117)

    def test_official_unknown_units_are_not_inferred(self):
        server = self.official()
        for raw in ['1 GiB', '10 MB', 'no limit', '0 GB', '-1 GB', '10 GB extra']:
            server['network']['primary']['limit'] = raw
            self.assertEqual(self.fetch(), {'api_status': 'invalid_response'})

    def test_official_ambiguous_identity_is_rejected(self):
        server=self.official()
        self.listing['data'].append(server)
        self.assertEqual(self.fetch()['api_status'],'invalid_response')
        self.assertEqual(len(self.paths),1)

    def test_missing_state_or_inconsistent_bytes_is_not_zero(self):
        server=self.official()
        server['state']['network']['primary']['traffic']['total']=1
        self.assertEqual(self.fetch()['api_status'],'invalid_response')
        server['state']=None
        self.assertEqual(self.fetch()['api_status'],'invalid_response')

    def test_pagination_uses_only_fixed_base_and_validates_dates(self):
        server=self.official()
        self.listing.update(current_page=1, last_page=2, next_page_url='https://invalid.example/')
        self.assertEqual(self.fetch()['api_status'],'invalid_response')
        self.assertEqual(self.paths[-1],'/api/server?results=20&page=2')
        self.listing.update(last_page=1)
        server['currentMonthlyPeriod']['end']='2001-01-01T23:59:59Z'
        self.assertEqual(self.fetch()['api_status'],'invalid_response')

    def test_credential_permissions_symlink_and_missing(self):
        self.token.chmod(0o644)
        self.assertEqual(self.read()['api_status'],'configuration_error')
        self.assertFalse(self.read_calls)
        self.token.unlink()
        self.token.symlink_to(self.profile)
        self.assertEqual(self.read()['api_status'],'configuration_error')
        self.profile.unlink()
        self.assertEqual(self.read()['api_status'],'configuration_error')
        self.token.unlink()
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
