"""Exercise the FIFO and panel with synthetic accounts and no network."""
import base64
import hashlib
import importlib.util
import json
import sys
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'scripts'))
import masked_subscription_audit as renderer
import privacy_log_filter as flt
import panai_conn as conn
import panai_alert

spec = importlib.util.spec_from_file_location('masked_panel', Path(conn.__file__).with_name('panai-panel-api.py'))
panel = importlib.util.module_from_spec(spec)
spec.loader.exec_module(panel)


class MaskedAudit(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.uid = str(uuid.uuid4())
        self.key = 'fixtureSecret_987654'
        self.name = 'fixture-003'
        self.ref = 'pa1_' + hashlib.sha256(self.uid.encode()).hexdigest()
        self.sub = self.root / self.key
        self.sub.write_bytes(base64.b64encode(('vless://' + self.uid + '@example.invalid').encode()))
        self.sub.with_suffix('.json').write_text(json.dumps({'id': self.uid}))
        self.path = self.root / 'policy'
        self.settings = dict(aliases=[self.uid, self.key, 'keep-private'], groups=['hidden'],
                             streams=[], sub_dir=str(self.root))
        self.path.write_text(json.dumps(self.settings))
        self.path.chmod(0o600)
        self.p = flt.Policy(self.path)
        self.roster = self.root / 'roster.json'
        self.roster.write_text(json.dumps({self.uid: {'name': self.name, 'subid': self.key}}))
        cfg = dict(roster=str(self.roster), sub_dir=str(self.root), no_traffic_record_groups=[],
                   masked_subscription_accounts=[self.name])
        for obj, attr, value in [(conn, 'CFG', cfg), (conn, '_LOAD_CACHE', {}),
                                 (conn, '_own_node_ips', lambda: set())]:
            ctx = patch.object(obj, attr, value)
            ctx.start()
            self.addCleanup(ctx.stop)

    def line(self, key=None, status=200, suffix='', method='GET'):
        return ('198.51.100.14 - - [16/Dec/2026:10:00:00 +0800] '
                f'"{method} /{key or self.key}{suffix} HTTP/2.0" {status} 15 '
                f'"https://invalid/{self.key}" "v2rayNG/1.2 {self.uid}"\n').encode()

    def clean(self, raw):
        self.assertFalse(self.uid.encode() in raw or self.key.encode() in raw)

    def masked_line(self, status=200, suffix=''):
        return ('PANAI-AUDIT/1 198.51.100.14 - - [16/Dec/2026:10:00:00 +0800] '
                f'"GET /{self.ref}{suffix} HTTP/1.1" {status} 15 "-" "v2rayNG"\n').encode()

    def test_masked_roundtrip(self):
        data = b''.join(self.masked_line(s, '.json') for s in (200, 206, 304, 403))
        self.clean(data)
        hist, audit, binding = {}, {}, {}
        conn._ingest_nginx(data.decode(), conn._subid_map(), hist, 'test', audit, binding)
        self.assertEqual([v['status'] for v in audit['events']], [200, 206, 304, 403])
        self.assertTrue(audit['events'][2]['cache_not_modified'])
        self.assertTrue(audit['events'][3]['blocked'])
        self.assertEqual(audit['events'][0]['app'], 'v2rayNG')
        self.assertEqual(hist[self.uid]['ips']['198.51.100.14']['count'], 1)
        self.assertIn(self.uid, binding)
        for f, obj in [('sub-audit.json', audit), ('conn-history.json', hist),
                       ('sub-binding.json', binding)]:
            conn._save(f, obj)
            self.clean((self.root / f).read_bytes())
            conn._LOAD_CACHE.clear()
            self.assertEqual(conn._load(f, {}), obj)

    def test_only_exact_target_and_no_unsafe_fallback(self):
        common, server = renderer.render(self.uid, self.key)
        self.clean((common + server).encode())
        self.assertIn(self.ref, common)
        self.assertNotIn('$request_uri', common)
        self.assertNotIn('$http_user_agent', common.split('log_format')[-1])
        self.assertNotIn('$http_referer', common)
        self.assertIn('if=$panai_audit_regular', server)
        self.assertIn('if=$panai_audit_write', server)
        self.assertTrue(self.p.private(self.line(), 'nginx_access'))
        self.assertTrue(self.p.private(self.line('%66' + self.key[1:]), 'nginx_access'))
        self.assertTrue(self.p.private(self.line('keep-private'), 'nginx_access'))
        self.assertFalse(self.p.private(self.masked_line(), 'nginx_access'))
        self.assertFalse(self.p.private(self.masked_line(suffix='.json'), 'nginx_access'))
        self.assertTrue(self.p.private(b'email: ' + self.uid.encode(), 'xray_access'))
        with self.assertRaises(ValueError):
            renderer.render(self.uid, self.key + ';\n')

    def test_legacy_records_masked_without_changing_history(self):
        old = {'events': [{'uuid': self.uid, 'sub': self.key, 'ts': 17, 'status': 200},
                          {'uuid': 'other', 'sub': 'public', 'ts': 23, 'status': 304}]}
        conn._save('sub-audit.json', old)
        self.assertEqual(old['events'][0]['uuid'], self.uid)
        saved = (self.root / 'sub-audit.json').read_bytes()
        self.clean(saved)
        self.assertEqual(json.loads(saved)['events'][1], old['events'][1])
        self.assertEqual(conn._load('sub-audit.json', {})['events'][0]['ts'], 17)

    def test_admin_readback_and_exclusion(self):
        text = self.masked_line().decode()
        audit, binding = {}, {}
        conn._ingest_nginx(text, {}, {}, 'test', audit, binding)
        conn._save('sub-audit.json', audit)
        conn._save('sub-binding.json', binding)
        with patch.object(panel, 'load_roster', conn._load_roster), patch.object(panel, 'CFG', conn.CFG):
            for selector in (self.uid, self.ref, None):
                result = panel.sub_audit(uuid=selector)
                self.clean(json.dumps(result).encode())
                self.assertEqual(result['events'][0]['user_name'], self.name)
            result = panel.sub_bindings()
            self.clean(json.dumps(result).encode())
            self.assertEqual(result['bindings'][0]['name'], self.name)
            with patch.dict(conn.CFG, panel_hidden_groups=['fixture']):
                self.assertEqual(panel.sub_audit()['events'], [])
                self.assertEqual(panel.sub_bindings()['bindings'], [])
            with patch.dict(conn.CFG, no_record_names=[self.name]):
                excluded = {}
                conn._ingest_nginx(text, {}, {}, 'test', excluded)
                self.assertFalse(excluded)
            with patch.dict(conn.CFG, state_dir=str(self.root)):
                panel._record_subid_history(self.uid, self.key, 'freshToken')
                payload = (self.root / 'subid-history.json').read_bytes()
                self.clean(payload)
                self.assertNotIn(b'freshToken', payload)

    def test_storage_missing_roster_rejects_write(self):
        with patch.object(conn, '_load_roster', return_value={}):
            with self.assertRaises(ValueError):
                conn._save('sub-audit.json', {'events': [{'uuid': self.uid, 'sub': self.key}]})
        self.assertFalse((self.root / 'sub-audit.json').exists())

    def test_alert_uses_reference(self):
        event = {'ts': 5, 'ip': '192.0.2.1', 'cc': 'AU', 'app': 'v2rayN',
                 'reasons': [{'level': 'high', 'text': 'fixture'}]}
        with patch.object(panai_alert, 'dispatch', return_value=1) as dispatch:
            conn._alert_sub_violations({self.uid: {'violations': [event]}}, {})
        events = dispatch.call_args.args[0]
        self.clean(json.dumps(events).encode())
        self.assertEqual(events[0]['uuid'], self.ref)

    def test_invalid_marker_and_other_accounts(self):
        text = self.masked_line().decode()
        hist, audit = {}, {}
        for line in [text.replace(self.ref, 'pa1_' + '0' * 64), text.removeprefix('PANAI-AUDIT/1 '),
                     self.line().decode()]:
            conn._ingest_nginx(line, {self.key: {self.uid}}, hist, 'test', audit)
        self.assertFalse(audit)
        ordinary = self.line('ordinary').replace(self.uid.encode(), b'agent').replace(self.key.encode(), b'other')
        self.assertFalse(self.p.private(ordinary, 'nginx_access'))
        conn._ingest_nginx(ordinary.decode(), {'ordinary': {'control'}}, hist, 'test', audit)
        self.assertEqual(audit['events'][0]['uuid'], 'control')
