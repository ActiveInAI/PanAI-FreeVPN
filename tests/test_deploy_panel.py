import base64
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch
from types import SimpleNamespace

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts/deploy-panel.py'
spec = importlib.util.spec_from_file_location('deploy_panel', SCRIPT)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class DeployTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.ns = {'__name__': 'worker_test'}
        exec(compile(module.WORKER, str(SCRIPT), 'exec'), self.ns)
        self.ns['healthy'] = lambda: True
        self.ns['wait_healthy'] = lambda: True
        self.run = Mock()
        (self.root/'app.py').write_text('value = 1\n')

    def req(self, action, text='value = 1\n'):
        return {'action': action, 'revision': 'test',
                'files': {'app.py': base64.b64encode(text.encode()).decode()}}

    def execute(self, action, text='value = 1\n'):
        return self.ns['execute'](self.req(action, text), self.root, self.run)

    def test_check_does_not_write_or_restart(self):
        before = sorted(self.root.iterdir())
        self.assertEqual(self.execute('check')['changed'], [])
        self.assertEqual(before, sorted(self.root.iterdir()))
        self.run.assert_not_called()

    def test_initialize_requires_identical_content(self):
        with self.assertRaises(ValueError):
            self.execute('initialize', 'value = 2\n')
        self.assertFalse((self.root/'.panai-deployment.json').exists())

    def test_apply_needs_baseline(self):
        with self.assertRaises(ValueError):
            self.execute('apply', 'value = 2\n')
        self.run.assert_not_called()

    def test_hotfix_is_never_overwritten(self):
        self.execute('initialize')
        (self.root/'app.py').write_text('hotfix = True\n')
        with self.assertRaisesRegex(ValueError, 'drift'):
            self.execute('apply', 'value = 2\n')
        self.assertEqual((self.root/'app.py').read_text(), 'hotfix = True\n')
        self.run.assert_not_called()

    def test_syntax_error_cannot_touch_live_files(self):
        self.execute('initialize')
        with self.assertRaises(SyntaxError):
            self.execute('apply', 'def broken(\n')
        self.assertEqual((self.root/'app.py').read_text(), 'value = 1\n')
        self.run.assert_not_called()

    def test_noop_does_not_restart(self):
        self.execute('initialize')
        self.assertIn('unchanged', self.execute('apply')['status'])
        self.run.assert_not_called()

    def test_install_updates_bytes_and_baseline_only_after_health(self):
        self.execute('initialize')
        result = self.execute('apply', 'value = 2\n')
        self.assertEqual(result['status'], 'deployed')
        self.assertEqual((self.root/'app.py').read_text(), 'value = 2\n')
        self.assertEqual(self.execute('check', 'value = 2\n')['drift'], [])
        self.assertEqual(self.run.call_args.args[0], ['systemctl', 'restart', 'panai-panel-api'])

    def test_failed_health_restores_bytes_and_baseline(self):
        self.execute('initialize')
        before = (self.root/'.panai-deployment.json').read_bytes()
        self.ns['wait_healthy'] = Mock(side_effect=[False, True])
        with self.assertRaisesRegex(RuntimeError, 'original files and healthy panel restored'):
            self.execute('apply', 'value = 2\n')
        self.assertEqual((self.root/'app.py').read_text(), 'value = 1\n')
        self.assertEqual((self.root/'.panai-deployment.json').read_bytes(), before)
        self.assertEqual(self.run.call_count, 2)

    def test_symlink_is_rejected(self):
        (self.root/'app.py').unlink()
        (self.root/'app.py').symlink_to(self.root/'elsewhere')
        with self.assertRaisesRegex(ValueError, 'symlink'):
            self.execute('check')

    def test_empty_payload_is_not_success(self):
        req = self.req('initialize'); req['files'] = {}
        with self.assertRaises(ValueError):
            self.ns['execute'](req, self.root, self.run)

    def test_frontend_update_keeps_old_assets_and_does_not_restart(self):
        (self.root/'dist/assets').mkdir(parents=True)
        (self.root/'dist/index.html').write_text('old index')
        (self.root/'dist/assets/old.js').write_text('old asset')
        req = self.req('initialize')
        req['files']['dist/index.html'] = base64.b64encode(b'old index').decode()
        req['files']['dist/assets/old.js'] = base64.b64encode(b'old asset').decode()
        self.ns['execute'](req, self.root, self.run)
        req['action'] = 'apply'
        del req['files']['dist/assets/old.js']
        req['files']['dist/assets/new.js'] = base64.b64encode(b'new asset').decode()
        req['files']['dist/index.html'] = base64.b64encode(b'new index').decode()
        self.ns['execute'](req, self.root, self.run)
        self.assertEqual((self.root/'dist/index.html').read_text(), 'new index')
        self.assertEqual((self.root/'dist/assets/old.js').read_text(), 'old asset')
        self.run.assert_not_called()

    def test_path_traversal_is_rejected(self):
        req = self.req('apply')
        req['files']['dist/../../outside'] = base64.b64encode(b'bad').decode()
        with self.assertRaises(ValueError):
            self.ns['execute'](req, self.root, self.run)

    def test_frontend_parent_symlink_is_rejected(self):
        (self.root/'dist').symlink_to(self.root)
        req = self.req('check')
        req['files']['dist/app.py'] = req['files']['app.py']
        with self.assertRaises(ValueError):
            self.ns['execute'](req, self.root, self.run)


class OrchestrationTests(unittest.TestCase):
    @staticmethod
    def response(value=None, code=0):
        return SimpleNamespace(returncode=code, stdout=json.dumps(value or {}), stderr='')

    def test_ha_deployment_never_uses_legacy_cron_pause(self):
        state = {"baseline": True, "drift": [], "changed": ["app.py"], "ha_managed": True}
        with patch.object(module, "request", return_value={"action": "apply"}), \
             patch.object(module.sys, "argv", ["deploy-panel.py", "--apply"]), \
             patch.object(module, "remote", return_value=self.response(state)) as remote:
            with self.assertRaisesRegex(RuntimeError, "HA panel"):
                module.main()
            self.assertEqual(remote.call_count, 1)
            self.assertEqual(remote.call_args.args[2]["action"], "check")

    def test_noop_never_pauses_monitor(self):
        state = {'baseline': True, 'drift': [], 'changed': []}
        with patch.object(module, 'request', return_value={'action': 'apply'}), \
             patch.object(module.sys, 'argv', ['deploy-panel.py', '--apply']), \
             patch.object(module, 'remote', side_effect=[self.response(state), self.response(state)]) as remote:
            self.assertEqual(module.main(), 0)
            self.assertTrue(all(c.args[0] == module.HOST for c in remote.call_args_list))

    def test_failed_deployment_restores_monitor(self):
        state = {'baseline': True, 'drift': [], 'changed': ['app.py']}
        replies = [self.response(state), self.response({'saved': '/root/panai-panel-maintenance-test'}),
                   self.response(code=1), self.response({'restored': True})]
        with patch.object(module, 'request', return_value={'action': 'apply'}), \
             patch.object(module.sys, 'argv', ['deploy-panel.py', '--apply']), \
             patch.object(module, 'remote', side_effect=replies) as remote:
            self.assertEqual(module.main(), 1)
            self.assertEqual(remote.call_args.args[2]['action'], 'restore')

    def test_unknown_drift_never_pauses_or_deploys(self):
        state = {'baseline': True, 'drift': ['app.py'], 'changed': ['app.py']}
        with patch.object(module, 'request', return_value={'action': 'apply'}), \
             patch.object(module.sys, 'argv', ['deploy-panel.py', '--apply']), \
             patch.object(module, 'remote', return_value=self.response(state)) as remote:
            with self.assertRaises(RuntimeError):
                module.main()
            self.assertEqual(remote.call_count, 1)


if __name__ == '__main__':
    unittest.main()


class StandbyGateTests(unittest.TestCase):
    """--standby-down 的放行判据。

    这个函数决定"能不能绕过值守暂停去部署生产面板"。它此前**零测试覆盖** ——
    2026-09-17 的变异测试里,把两条核心判断都改成恒真,测试全绿。
    我当时只在会话里手动验过,从没写成测试:手动验过的东西不会在下次改动时
    再验一遍,那和没验只差一个时间差。

    两条必须分开的失败:
      · 远端 Python 断言失败(rc=1)—— standby 活着、cron 不是预期的样子,
        最该停下来的情形,绝不能放行
      · ssh 连不上(rc=255)—— standby 整台不在,它的 cron 不可能运行
    """
    @staticmethod
    def _r(rc):
        return SimpleNamespace(returncode=rc, stdout='', stderr='')

    def test_remote_assertion_failure_is_never_allowed(self):
        """standby 只要答得出话就不许放行 —— 这是最危险的那一侧。"""
        for rc in (1, 2, 3, 127):
            with self.subTest(rc=rc):
                with patch.object(module, 'remote') as rm:
                    self.assertFalse(module.standby_confirmed_down(self._r(rc)))
                    rm.assert_not_called()   # 连复核都不该发起

    def test_ssh_unreachable_plus_cross_check_allows(self):
        probe = SimpleNamespace(returncode=0, stdout=json.dumps({'reachable': False}), stderr='')
        with patch.object(module, 'remote', return_value=probe):
            self.assertTrue(module.standby_confirmed_down(self._r(255)))

    def test_cross_check_saying_reachable_blocks(self):
        """第二道复核:HOST 侧说 standby 还在,就不许放行。

        一个观测点证明不了对端不在 —— 本机到 standby 的网络问题,与 standby
        真的死了,在本机看来完全一样。
        """
        probe = SimpleNamespace(returncode=0, stdout=json.dumps({'reachable': True}), stderr='')
        with patch.object(module, 'remote', return_value=probe):
            self.assertFalse(module.standby_confirmed_down(self._r(255)))

    def test_cross_check_itself_failing_blocks(self):
        """复核本身跑不起来 = 无从证明,按危险侧处理。"""
        probe = SimpleNamespace(returncode=1, stdout='', stderr='boom')
        with patch.object(module, 'remote', return_value=probe):
            self.assertFalse(module.standby_confirmed_down(self._r(255)))

    def test_cross_check_probes_the_monitor_host_not_a_literal(self):
        """复核要探 MONITOR_HOST。写死 IP 的话,值守机一迁走就在探一台无关主机。"""
        probe = SimpleNamespace(returncode=0, stdout=json.dumps({'reachable': False}), stderr='')
        with patch.object(module, 'remote', return_value=probe) as rm:
            module.standby_confirmed_down(self._r(255))
            args, _ = rm.call_args
            self.assertEqual(args[0], module.HOST, "复核应从面板机发起")
            self.assertEqual(args[2], {'host': module.MONITOR_HOST},
                             "被探的应是 MONITOR_HOST 常量")
