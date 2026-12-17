import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch, Mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import fleet_center as center
import fleet_worker as worker


class FleetTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.version = '26.11.9'
        self.info = {'version': self.version, 'sha': hashlib.sha256(b'new').hexdigest()}
        self.release = self.root / self.version
        self.release.mkdir()
        center.save(self.release / 'release.json', self.info)
        (self.release / 'xray').write_bytes(b'new')
        self.fleet = center.Fleet.__new__(center.Fleet)
        self.fleet.root = self.root
        self.fleet.event = Mock()
        self.fleet.selection = Mock(return_value=None)
        self.fleet.select = Mock()
        self.fleet.inspect = Mock(return_value={'version':'26.7.28', 'binary':'old'})

    def test_check_only_downloads(self):
        self.fleet.check = Mock(return_value={'nodes':{'akl':{'status':'verified','version':'26.7.28'}},'checked':0})
        self.fleet.apply = Mock()
        with patch.object(center, 'release_info', return_value=self.info), \
             patch.object(center, 'download', return_value=self.info), patch.object(center.shutil,'which',return_value=None):
            center.scan(self.fleet)
        self.fleet.apply.assert_not_called()
        self.assertTrue(center.load(self.root/'last-check.json')['update_available'])

    def test_serial_stops_at_first_failure_and_restores_selection(self):
        self.fleet.update_one = Mock(side_effect=[None, RuntimeError()])
        with self.assertRaises(RuntimeError):
            self.fleet.apply(self.version)
        self.assertEqual([c.args[0] for c in self.fleet.update_one.call_args_list], ['akl','lax'])
        self.fleet.select.assert_called_with(None)

    def test_equal_version_never_restarts(self):
        self.fleet.inspect.return_value = dict(version=self.version, binary=self.info['sha'])
        self.fleet.update_one = Mock()
        self.fleet.apply(self.version)
        self.fleet.update_one.assert_not_called()
        self.fleet.select.assert_not_called()

    def test_bad_candidate_never_uploads(self):
        (self.release/'xray').write_bytes(b'bad')
        self.fleet.remote = Mock()
        with self.assertRaises(RuntimeError):
            self.fleet.update_one('akl', {}, self.info)
        self.fleet.remote.assert_not_called()

    def test_failed_egress_reverts_before_next_host(self):
        self.fleet.options = []
        self.fleet.transaction = 'a'*32
        self.fleet.worker = ''
        self.fleet.remote = Mock(side_effect=[
            {'destination':'/var/lib/panai-akl-local/' + 'a'*32 + '/candidate'},
            {'phase':'testing'}, {'phase':'rolled_back'}])
        self.fleet.probe = Mock(side_effect=[False, False, True])
        with patch.object(center, 'run'), patch.object(center.time, 'sleep'), self.assertRaises(RuntimeError):
            self.fleet.update_one('akl', {}, self.info)
        self.assertEqual(self.fleet.remote.call_args.args, ('akl','rollback'))

    def test_worker_reverts_files_after_failed_start_or_lost_controller(self):
        binary = self.root/'binary'
        config = self.root/'config'
        config.write_bytes(b'config')
        node = worker.Node.__new__(worker.Node)
        node.alias = 'akl'
        node.root = self.root
        node.guard = self.root/'guard'
        node.base = self.root/'baseline'
        node.pending = self.root/'pending'
        binary.write_bytes(b'old')
        before = dict(binary=worker.digest(binary),config=worker.digest(config),users={'main':2},pending=False)
        node.base.write_text(json.dumps({'xray_binary_sha256':before['binary']}))
        baseline = node.base.read_bytes()
        node.inspect = Mock(return_value=before)
        with patch.object(worker,'BINARY',binary), patch.object(worker,'CONFIG',config), \
             patch.object(worker,'command') as command:
            for fail in (True,False):
                folder=self.root / ('f'*32 if fail else 'a'*32)
                folder.mkdir()
                (folder/'candidate').write_bytes(b'new')
                after=dict(before,binary=self.info['sha'],version=self.version,pending=True)
                node.restart=Mock(side_effect=[RuntimeError() if fail else after,before])
                result=node.start(folder,dict(self.info,before=before,worker=''))
                if not fail:
                    self.assertEqual(result['phase'],'testing')
                    self.assertEqual(binary.read_bytes(),b'new')
                    result=node.rollback(folder)
                self.assertEqual(result['phase'],'rolled_back')
                self.assertFalse(node.pending.exists())
                self.assertEqual(binary.read_bytes(),b'old')
                self.assertEqual(node.base.read_bytes(),baseline)
                self.assertEqual(node.rollback(folder)['phase'],'idle')
            self.assertTrue(any(c.args[0]=='systemd-run' for c in command.call_args_list))

    def test_weekly_schedule_is_read_only(self):
        service = (ROOT/'desktop/panai-fleet.service').read_text()
        timer = (ROOT/'desktop/panai-fleet.timer').read_text()
        self.assertIn('OnCalendar=Mon *-*-* 15:00:00',timer)
        self.assertIn('/center check',service)
        self.assertNotIn('upgrade',service)
