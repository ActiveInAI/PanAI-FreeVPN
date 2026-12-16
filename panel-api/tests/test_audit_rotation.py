import base64
import importlib.util
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
import uuid
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'panel-api'), str(ROOT / 'scripts')]
import masked_subscription_audit as renderer
import panai_audit_rotation as rotate


class AuditRotationTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.uid = str(uuid.uuid4())
        self.old, self.new = ['u'+uuid.uuid4().hex[:16] for _ in range(2)]
        self.policy, self.ng = self.root/'policy', self.root/'audit.conf'
        self.policy.write_text(json.dumps({'aliases': [self.uid, self.old, 'control'], 'groups': ['protected']}))
        self.policy.chmod(0o600)
        self.ng.write_text(renderer.render(self.uid, self.old)[0])
        self.ng.chmod(0o600)
        self.reload = Mock()
        self.node = rotate.AuditNode(self.policy, self.ng, self.root, self.reload)
        self.data = {'uid': self.uid, 'old': self.old, 'new': self.new,
                     'links': base64.b64encode(('vless://'+self.uid+'@example.invalid').encode()).decode(),
                     'config': json.dumps({'id': self.uid})}
        for ext, k in (('', 'links'), ('.json', 'config')):
            (self.root/(self.old+ext)).write_text(self.data[k])

    def test_rotation_updates_both_selectors_before_publication(self):
        self.node.execute('check', self.data)
        self.reload.assert_not_called()
        self.node.execute('stage', self.data)
        self.assertEqual(self.ng.read_text(), renderer.render(self.uid, self.new)[0])
        self.assertNotIn(self.new, self.ng.read_text())
        self.assertNotIn(self.uid, self.ng.read_text())
        self.assertEqual(json.loads(self.policy.read_bytes())['aliases'], [self.uid,self.old,'control',self.new])
        self.assertTrue((self.root/self.old).exists())
        self.node.execute('finish', self.data)
        self.assertFalse((self.root/self.old).exists())
        self.assertFalse((self.root/(self.old+'.json')).exists())
        self.assertTrue((self.root/self.new).exists())
        self.assertEqual((self.root/(self.new+'.json')).read_text(), self.data['config'])
        self.reload.assert_called_once()

    def test_failed_reload_keeps_old_access_and_blocks_new_files(self):
        self.reload.side_effect = RuntimeError('test refusal')
        with self.assertRaises(RuntimeError):
            self.node.execute('stage',self.data)
        self.assertTrue((self.root/self.old).exists())
        self.assertFalse((self.root/self.new).exists())
        self.assertEqual(self.ng.read_text(),renderer.render(self.uid,self.old)[0])

    def test_fenced_effect_requires_privacy_and_selector_readback(self):
        import panai_ha_state
        validate = panai_ha_state.load_node_protocol().validate_effect
        effect = dict(subid=self.new, present=True, links=self.data['links'], config=self.data['config'],
                      audit_previous_sha256=hashlib.sha256(self.old.encode()).hexdigest())
        validate('subscription', effect)
        for change in [dict(present=False), dict(audit_previous_sha256='invalid'), dict(extra=True)]:
            with self.assertRaises(RuntimeError):
                validate('subscription',dict(effect,**change))
        self.assertFalse(self.node.matches(effect))
        self.node.execute('stage', self.node.from_effect(effect))
        self.assertTrue(self.node.matches(effect))
        self.ng.write_text('drift')
        self.assertFalse(self.node.matches(effect))

    def test_wrong_account_or_config_drift_cannot_change_state(self):
        for data in (dict(self.data,uid=str(uuid.uuid4())), dict(self.data, new='../invalid'),
                     dict(self.data, config='{}'), dict(self.data,old=self.new)):
            with self.assertRaises(ValueError):
                self.node.execute('check',data)
        self.ng.write_text('drift')
        with self.assertRaises(ValueError):
            self.node.execute('stage',self.data)
        self.reload.assert_not_called()
        self.assertFalse((self.root/self.new).exists())

    def test_partial_stage_does_not_revoke_or_publish_success(self):
        actions=[]
        def call(host, action, _data, _cfg):
            actions.append(action)
            if host and action=='stage':
                raise RuntimeError('unknown peer outcome')
        commit = Mock()
        with patch.object(rotate,'dispatch',side_effect=call), self.assertRaises(RuntimeError):
            rotate.publish(self.data, {'sub_peers':['192.0.2.15']}, commit)
        commit.assert_not_called()
        self.assertEqual(actions,['check','check','stage','stage'])

    def test_live_api_path_uses_coordinated_publication_for_masked_accounts(self):
        spec = importlib.util.spec_from_file_location('isolated_rotation', ROOT/'panel-api/panai-panel-api.py')
        api = importlib.util.module_from_spec(spec)
        with patch.dict('os.environ', PANAI_PANEL_CONFIG=str(self.root/'empty.json')), \
                patch('panai_ha_state.POLICY', self.root/'no-ha'):
            spec.loader.exec_module(api)
        roster = self.root/'roster.json'
        roster.write_text(json.dumps({self.uid: {'name': 'audit-fixture', 'subid': self.old}}))
        cfg = dict(roster=str(roster), state_dir=str(self.root), masked_subscription_accounts=['audit-fixture'],
                   sub_peers=[], no_traffic_record_groups=[])
        with patch.dict(api.CFG, cfg), patch.object(rotate, 'AuditNode', return_value=self.node), \
                patch.object(api, 'render_sub', return_value=(self.data['links'],self.data['config'])), \
                patch.object(api.secrets, 'token_hex', return_value=self.new[1:]):
            result = api.rotate_sub(self.uid)
        self.assertTrue(result['sync']['old_revoked'])
        self.assertEqual(json.loads(roster.read_bytes())[self.uid]['subid'], self.new)
        self.assertEqual(self.ng.read_text(), renderer.render(self.uid, self.new)[0])
        self.assertFalse((self.root/self.old).exists())
        audit = (self.root/'subid-history.json').read_text()+json.dumps(result)
        self.assertFalse(any(key in audit for key in (self.uid,self.old,self.new)))

    def test_protected_node_rejects_before_file_changes(self):
        with patch.object(rotate.panai_safe, 'off', return_value=True):
            with self.assertRaises(rotate.panai_safe.Refused):
                self.node.execute('stage', self.data)
        self.reload.assert_not_called()
        self.assertFalse((self.root/self.new).exists())
        self.assertNotIn(self.new, self.policy.read_text())
