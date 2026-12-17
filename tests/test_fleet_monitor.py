"""Offline acceptance for dual transports, ranking and encrypted snapshot validation."""
import io
import json
import hashlib
from pathlib import Path
import sys
import tarfile
import unittest
import tempfile
import os

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts'))
sys.path.insert(0,str(ROOT/'src'))
import fleet_quality as quality
import fleet_backup as backup
import xray_transport_restore as transport


class MonitorTests(unittest.TestCase):
    def test_backup_retention(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = []
            for i in range(5):
                path = Path(tmp)/f'panel-2026120{i+1}-120000-{i:032x}.tar.gz.gpg'
                path.write_bytes(bytes([i]))
                os.utime(path, (0, i * 86400))
                path.with_suffix('.verified').write_text(json.dumps({'sha256': backup.sha(path.read_bytes())}))
                paths.append(path)
            paths[-1].write_bytes(b'corrupt')
            backup.expire_verified(Path(tmp), 8 * 86400)
            self.assertEqual([p.exists() for p in paths], [False, True, True, True, True])
            backup.expire_verified(Path(tmp), 20 * 86400)
            self.assertEqual([p.exists() for p in paths], [False, False, True, True, True])

    def test_history_and_recommendation(self):
        history = {}
        fast = {'ok':True, 'targets':2, 'ms':100}
        slow = dict(fast, ms=140)
        failed = {'ok':False, 'targets':0, 'ms':None}
        rows = {('node','tcp'):slow, ('node','h3'):fast}
        self.assertEqual(quality.summarize(history,None,rows,0)['preferred'], 'node-h3')
        self.assertEqual(quality.summarize(history,'node-tcp',rows,15)['preferred'], 'node-tcp')
        rows['node','tcp'] = failed
        current = quality.summarize(history,'node-tcp',rows,30)
        self.assertEqual(current['preferred'],'node-h3')
        self.assertEqual(current['rows'][0]['success'],66.7)
        rows['node','h3'] = failed
        self.assertIsNone(quality.summarize(history,None,rows,4000)['preferred'])
        self.assertEqual(len(history['node-h3']),1)

    def test_local_paths_preserve_account_and_existing_rules(self):
        codes=list(transport.TARGETS)
        source = {'routing':{'balancers':[{'tag':'auto','selector':codes,'strategy':{'type':'leastPing'}}]},
                  'observatory':{'subjectSelector':codes},
                  'outbounds':[{'protocol':'vless','tag':tag,'settings':{'vnext':[{'address':addr,'port':443}]},
                                'streamSettings':{'security':'reality'}} for tag,addr in transport.TARGETS.items()]}
        result = transport.dual_path_config(source)
        self.assertEqual(len(result['outbounds']),6)
        self.assertEqual(len(source['outbounds']),3)
        self.assertEqual(result,transport.dual_path_config(result))
        result['outbounds'][-1]['settings']['vnext'][0]['port']=80
        with self.assertRaises(ValueError):
            transport.dual_path_config(result)

    def test_restore_checks_each_member_and_manifest(self):
        import base64
        files={'etc/panai-panel/roster.json':b'{"sample":{"subid":"u11111111"}}',
               'etc/panai-panel/config.json':b'{"nodes":[{}]}',
               'opt/panai-panel/.panai-deployment.json':b'{"revision":"test","files":{}}',
               'var/www/sub/u11111111':base64.b64encode(b'vless://sample@example.invalid'),
               'var/www/sub/u11111111.json':b'{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"users":[{"id":"sample"}]}]}}]}'}
        files['manifest.json']=json.dumps({k:hashlib.sha256(v).hexdigest() for k,v in files.items()}).encode()
        def archive():
            stream=io.BytesIO()
            with tarfile.open(fileobj=stream,mode='w:gz') as tar:
                for name,data in files.items():
                    entry=tarfile.TarInfo(name)
                    entry.size=len(data)
                    tar.addfile(entry,io.BytesIO(data))
            return stream.getvalue()
        self.assertEqual(backup.verify(archive())['pairs'],1)
        files['var/www/sub/u11111111']=b'corrupt'
        with self.assertRaises(RuntimeError):
            backup.verify(archive())
