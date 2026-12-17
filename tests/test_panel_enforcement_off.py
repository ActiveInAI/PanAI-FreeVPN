"""处置总开关(panai_safe)。每个拦截点两类用例:

    标记存在 → 写动作的执行点没被调到(subprocess.run / urlopen / 内部函数),
               或直接得到 Refused / 403;
    标记不在 → 原行为不变(同一个执行点**被调到了**)。

只验"标记存在时没出事"不够 —— 一个什么都不做的函数也满足它。所以每个点都配
一条"标记不在时执行点确实被调到"的对照,证明被拦的正是那条写路径。

全程不执行任何真实命令:setUp 把 subprocess.run / Popen / urlopen 换成 mock,
标记靠给 panai_safe.MARKER 打补丁指向临时目录来切换。
"""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import urllib.request
from unittest.mock import MagicMock, Mock, call, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'panel-api'))

import panai_admin  # noqa: E402
import panai_alert  # noqa: E402
import panai_conn  # noqa: E402
import panai_ha_state  # noqa: E402
import panai_safe  # noqa: E402

PRODUCTION_MARKER = panai_safe.MARKER     # 在任何测试给它打补丁之前取走

spec = importlib.util.spec_from_file_location('enforcement_api_fixture', ROOT / 'panel-api/panai-panel-api.py')
api = importlib.util.module_from_spec(spec);spec.loader.exec_module(api)

LIST = 'nft -j list table inet panai_gate'
WRITE_WORDS = ('add element', 'flush', 'delete', 'nft -f', 'add rule', 'add chain', 'add set')
COUNTERS = json.dumps({'nftables': [
    {'set': {'name': 'up4', 'elem': [{'elem': {'val': '198.51.100.8', 'counter': {'bytes': 10}}}]}},
    {'set': {'name': 'down4', 'elem': [{'elem': {'val': '198.51.100.8', 'counter': {'bytes': 32}}}]}},
]})
LOCAL = {'code': 'USA-LAX-A1', 'address': '192.0.2.11', 'local': True}
REMOTE = {'code': 'NZL-AKL-A1', 'address': '192.0.2.12'}
UID = '00000000-0000-4000-8000-000000000001'
DENIED = {'detail': '处置与写操作已关闭'}


def node(code, address, local=False):
    return {'code': code, 'label': code, 'address': address, 'port': 443, 'sni': 'example.com',
            'pbk': 'public-key-placeholder', 'sid': '0123456789abcdef', 'fp': 'chrome',
            'encryption': 'mlkem768x25519plus.native.0rtt.placeholder', 'local': local}


class Switch(unittest.TestCase):
    """临时目录 + 可切换的标记 + 一律不许真执行的执行点。"""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.marker = self.dir / 'ENFORCEMENT_OFF'
        self.use(patch.object(panai_safe, 'MARKER', self.marker))
        # 测试机上不该有 HA 策略文件,但判据不能依赖"恰好没有"。
        self.use(patch.object(panai_ha_state, 'get_backend', return_value=None))
        self.proc = self.use(patch.object(subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, COUNTERS, '')))
        self.popen = self.use(patch.object(subprocess, 'Popen', side_effect=AssertionError('Popen reached')))
        self.urlopen = self.use(patch.object(urllib.request, 'urlopen', side_effect=self.reply))
        self.reply_body = b'{}'
        cfg = {'roster': str(self.dir / 'roster.json'), 'nodes': [LOCAL, REMOTE], 'admin_key': 'fixture-key',
               'xray_bin': '/usr/local/bin/xray', 'xray_api': '127.0.0.1:10085', 'inbound_tag': 'vless-in',
               'node_ssh_key': 'fixture-key-path'}
        for module in (panai_admin, panai_conn, panai_alert):
            self.use(patch.object(module, 'CFG', dict(cfg)))

    def use(self, patcher):
        value = patcher.start();self.addCleanup(patcher.stop);return value

    def reply(self, *args, **kwargs):
        response = MagicMock();response.read.return_value = self.reply_body;response.status = 200
        response.__enter__.return_value = response
        return response

    def off(self):
        self.marker.touch()

    def commands(self):
        """真正交给 subprocess.run 的那段命令文本(本机是 bash -c 的参数,远端是 ssh 的末参)。"""
        return [item.args[0][-1] for item in self.proc.call_args_list]

    def saved(self, name):
        path = self.dir / name
        return json.loads(path.read_text(encoding='utf-8')) if path.exists() else None


class MarkerTests(Switch):
    def test_absent_marker_means_enforcing(self):
        self.assertFalse(panai_safe.off())

    def test_existing_marker_and_dangling_symlink_both_switch_enforcement_off(self):
        self.off();self.assertTrue(panai_safe.off())
        self.marker.unlink();self.assertFalse(panai_safe.off())
        self.marker.symlink_to(self.dir / 'missing-target')
        self.assertTrue(panai_safe.off(), '悬空符号链接也是"标记在"')

    def test_explicit_marker_argument_overrides_the_default(self):
        other = self.dir / 'other';other.touch()
        self.assertTrue(panai_safe.off(other));self.assertFalse(panai_safe.off())

    def test_production_marker_path_and_refusal_text(self):
        self.assertEqual(PRODUCTION_MARKER, Path('/etc/panai-panel/ENFORCEMENT_OFF'))
        with self.assertRaises(panai_safe.Refused) as caught:panai_safe.refuse('kick')
        self.assertEqual(str(caught.exception), 'kick: enforcement is off')
        self.assertTrue(issubclass(panai_safe.Refused, Exception))


class FirewallTests(Switch):
    ARGS = (['203.0.113.9'], [], ['203.0.113.10'], [], ['192.0.2.11'], [], ['203.0.113.11'], [])

    def test_off_reads_counters_without_building_or_sending_a_policy_script(self):
        self.off()
        with patch.object(panai_admin, 'firewall_script') as script:
            for target in (LOCAL, REMOTE):
                self.assertEqual(panai_admin.firewall_pass(target, *self.ARGS),
                                 {'198.51.100.8': {'up': 10, 'down': 32}}, '流量记账要照常')
        script.assert_not_called()
        self.assertEqual(self.commands(), [LIST, LIST])
        self.assertEqual(self.proc.call_args_list[0].args[0][:2], ['bash', '-c'])
        self.assertEqual(self.proc.call_args_list[1].args[0][0], 'ssh')

    def test_enforcing_sends_the_full_policy_script(self):
        panai_admin.firewall_pass(REMOTE, *self.ARGS)
        (command,) = self.commands()
        for expected in ('nft flush set inet panai_gate block4',
                         'nft add element inet panai_gate block4 { 203.0.113.9 }',
                         'nft add element inet panai_gate throttle4 { 203.0.113.10 }',
                         'nft add element inet panai_gate slow4 { 203.0.113.11 }',
                         'nft add element inet panai_gate node4 { 192.0.2.11 }'):
            self.assertIn(expected, command)

    def test_off_sync_all_never_writes_a_node_but_still_accounts_locally(self):
        (self.dir / 'ip-blocklist.json').write_text(json.dumps({'203.0.113.9': {'reason': 'fixture'}}))
        (self.dir / 'ip-throttle.json').write_text(json.dumps({'203.0.113.10': {'nodes': [], 'tier': 'soft'}}))
        self.off()
        with patch.object(panai_conn, 'recordable_ips', return_value={'198.51.100.8'}), \
             patch.object(panai_conn, 'private_active_ips', return_value=set()):
            traffic = panai_admin.sync_all()
        self.assertEqual(self.commands(), [LIST, LIST])
        for command in self.commands():
            for word in WRITE_WORDS:self.assertNotIn(word, command)
        self.assertEqual(traffic, {'198.51.100.8': {'up': 20, 'down': 64}})
        self.assertEqual(self.saved('ip-traffic.json'), traffic, '本机流量状态文件照写')
        self.assertEqual(self.saved('ip-traffic-total.json')['198.51.100.8']['up'], 20)

    def test_enforcing_sync_all_pushes_the_blocklist_to_every_node(self):
        (self.dir / 'ip-blocklist.json').write_text(json.dumps({'203.0.113.9': {'reason': 'fixture'}}))
        with patch.object(panai_conn, 'recordable_ips', return_value={'198.51.100.8'}), \
             patch.object(panai_conn, 'private_active_ips', return_value=set()):
            panai_admin.sync_all()
        self.assertEqual(len(self.commands()), 2)
        for command in self.commands():
            self.assertIn('nft add element inet panai_gate block4 { 203.0.113.9 }', command)


class AdminActionTests(Switch):
    def setUp(self):
        super().setUp()
        self.sync = self.use(patch.object(panai_admin, 'sync_all'))
        self.node_run = self.use(patch.object(panai_admin, '_run', return_value=(0, '')))

    def test_off_refuses_every_action_before_any_list_file_or_node_command(self):
        self.off()
        actions = [lambda: panai_admin.set_throttle('203.0.113.10', True, 'fixture'),
                   lambda: panai_admin.set_throttle('203.0.113.10', False),
                   lambda: panai_admin.set_account_throttle(UID, True, 'fixture'),
                   lambda: panai_admin.set_account_throttle(UID, False),
                   lambda: panai_admin.block_ip('203.0.113.9', 'fixture'),
                   lambda: panai_admin.unblock_ip('203.0.113.9'),
                   lambda: panai_admin.kick(UID)]
        for action in actions:
            with self.assertRaises(panai_safe.Refused):action()
        self.sync.assert_not_called();self.node_run.assert_not_called();self.proc.assert_not_called()
        self.assertEqual(sorted(p.name for p in self.dir.iterdir()), ['ENFORCEMENT_OFF'], '名单文件一个都不该出现')

    def test_enforcing_throttle_lists_are_written(self):
        self.assertTrue(panai_admin.set_throttle('203.0.113.10', True, 'fixture', ['USA-LAX-A1'], tier='hard'))
        self.assertEqual(self.saved('ip-throttle.json')['203.0.113.10']['tier'], 'hard')
        self.assertTrue(panai_admin.set_throttle('203.0.113.10', False))
        self.assertEqual(self.saved('ip-throttle.json'), {})
        self.assertTrue(panai_admin.set_account_throttle(UID, True, 'fixture'))
        self.assertIn(UID, self.saved('account-throttle.json'))
        self.assertTrue(panai_admin.set_account_throttle(UID, False))
        self.assertEqual(self.saved('account-throttle.json'), {})

    def test_enforcing_block_and_unblock_persist_then_sync(self):
        self.assertTrue(panai_admin.block_ip('203.0.113.9', 'fixture')['blocked'])
        self.assertIn('203.0.113.9', self.saved('ip-blocklist.json'));self.assertEqual(self.sync.call_count, 1)
        self.assertTrue(panai_admin.unblock_ip('203.0.113.9')['existed'])
        self.assertEqual(self.saved('ip-blocklist.json'), {});self.assertEqual(self.sync.call_count, 2)

    def test_enforcing_kick_removes_and_re_adds_the_user_on_the_node(self):
        panai_admin.CFG['nodes'] = [REMOTE]     # 只用远端节点:本机分支会往 /tmp 写临时文件
        self.assertEqual(panai_admin.kick(UID), {'ok': True, 'uuid': UID, 'nodes': 1})
        sent = [item.args[1] for item in self.node_run.call_args_list]
        self.assertEqual(len(sent), 2)
        self.assertIn('api rmu', sent[0]);self.assertIn('api adu', sent[1])


class BanTests(Switch):
    def roster(self):
        return {UID: {'name': '方案专用-001', 'enable': True}}

    def test_off_refuses_and_never_calls_the_panel_api(self):
        self.off();roster = self.roster()
        with self.assertRaises(panai_safe.Refused):panai_conn.ban_account(UID, roster, 'fixture')
        self.urlopen.assert_not_called();self.assertTrue(roster[UID]['enable'])

    def test_enforcing_patches_the_account_disabled(self):
        roster = self.roster()
        self.assertTrue(panai_conn.ban_account(UID, roster, 'fixture'))
        (request,) = [item.args[0] for item in self.urlopen.call_args_list]
        self.assertEqual(request.get_method(), 'PATCH')
        self.assertEqual(request.full_url, f'http://127.0.0.1:9009/admin/user/{UID}/')
        self.assertIs(json.loads(request.data)['enable'], False);self.assertFalse(roster[UID]['enable'])


class CollectorTests(Switch):
    """采集循环里的三段自动处置:并发超限封号、账号级限速重算、入网违规处置。"""

    def setUp(self):
        super().setUp()
        self.roster = {UID: {'name': '方案专用-001', 'enable': True, 'max_ips': 1}}
        self.online = {UID: {'ips': {'203.0.113.20': {'last': 1}, '203.0.113.21': {'last': 1}}}}
        over = [{'uuid': UID, 'name': '方案专用-001', 'max_ips': 1,
                 'ips': ['203.0.113.20', '203.0.113.21'], 'extra': ['203.0.113.21']}]
        self.violations = [
            {'uuid': UID, 'ip': '203.0.113.30', 'name': 'a', 'kind': '机房', 'disable': True},
            {'uuid': UID, 'ip': '203.0.113.31', 'name': 'b', 'kind': '机房', 'throttle': True},
            {'uuid': UID, 'ip': '203.0.113.32', 'name': 'c', 'kind': '机房', 'kick': True}]
        for target, name, value in [
                (panai_conn, '_collect_log_state', ({'h': 1}, {'events': []}, {}, {'g': 1})),
                (panai_conn, '_alert_sub_violations', 0), (panai_conn, 'online_ip_map', self.online),
                (panai_conn, '_load_roster', self.roster), (panai_admin, 'enforce_max_ips', over),
                (panai_admin, 'load_account_throttle', {UID: {'reason': '配额', 'nodes': [], 'tier': 'hard'}}),
                (panai_admin, 'load_throttle', {'203.0.113.40': {}}),
                (panai_alert, 'never_auto_disable', False), (panai_alert, 'ban_event', {'type': 'account_ban'}),
                (panai_alert, 'network_violations', self.violations), (panai_alert, 'network_events', ['event'])]:
            self.use(patch.object(target, name, return_value=value))
        self.sync = self.use(patch.object(panai_admin, 'sync_all'))
        self.tick = self.use(patch.object(panai_alert, 'tick'))
        self.dispatch = self.use(patch.object(panai_alert, 'dispatch'))

    def test_off_skips_all_three_enforcement_blocks_and_keeps_collecting(self):
        self.off()
        with patch.object(panai_conn, 'ban_account') as ban, patch.object(panai_admin, 'set_throttle') as throttle, \
             patch.object(panai_admin, 'kick') as kick, patch.object(panai_conn, '_disable_account') as disable:
            self.assertEqual(panai_conn.collect_once(), ({'h': 1}, {'g': 1}))
        ban.assert_not_called();throttle.assert_not_called();kick.assert_not_called();disable.assert_not_called()
        self.sync.assert_called_once();self.tick.assert_called_once()
        self.dispatch.assert_called_once_with(['event'])     # 入网违规仍然记录,只是不处置

    def test_enforcing_runs_all_three_enforcement_blocks(self):
        with patch.object(panai_conn, 'ban_account', return_value=True) as ban, \
             patch.object(panai_admin, 'set_throttle') as throttle, patch.object(panai_admin, 'kick') as kick, \
             patch.object(panai_conn, '_disable_account') as disable:
            self.assertEqual(panai_conn.collect_once(), ({'h': 1}, {'g': 1}))
        ban.assert_called_once();self.assertEqual(ban.call_args.args[0], UID)
        self.assertIn(call([{'type': 'account_ban'}]), self.dispatch.call_args_list, '封成了要发封号通知')
        touched = [item.args[:2] for item in throttle.call_args_list]
        self.assertIn(('203.0.113.20', True), touched, '账号级限速要按在线 IP 重算')
        self.assertIn(('203.0.113.40', False), touched, '理由消失的限速要解除')
        self.assertIn(('203.0.113.31', True), touched, '入网违规限速要落地')
        kick.assert_called_once_with(UID);disable.assert_called_once()

    def test_off_with_the_real_actions_neither_raises_nor_reaches_an_execution_point(self):
        """不 mock 处置函数:就算跳过逻辑被改坏,Refused 也不能打断采集、不能碰到执行点。"""
        self.off()
        with patch.object(panai_admin, '_run', return_value=(0, COUNTERS)) as node_run:
            self.assertEqual(panai_conn.collect_once(), ({'h': 1}, {'g': 1}))
        node_run.assert_not_called();self.proc.assert_not_called();self.urlopen.assert_not_called()
        self.assertEqual(sorted(p.name for p in self.dir.iterdir()), ['ENFORCEMENT_OFF'])


class NotificationTests(Switch):
    def setUp(self):
        super().setUp()
        panai_alert.CFG['alerts'] = {'feishu': {'app_id': 'fixture-app', 'app_secret': 'fixture', 'chat_id': 'oc_fixture'},
                                     'wecom_webhook': 'https://wecom.example.invalid/hook', 'cooldown_sec': 0}
        self.use(patch.dict(panai_alert._TOK, {'v': '', 'exp': 0.0, 'key': None}))
        self.event = panai_alert._ev('new_ip', UID, '方案专用-001', 'fixture', ['203.0.113.20'], 'fixture')

    def test_off_sends_nothing_and_still_writes_the_local_alert_log(self):
        self.off()
        with self.assertRaises(panai_safe.Refused):
            panai_alert._http_json('https://wecom.example.invalid/hook', {'msgtype': 'text'})
        self.assertFalse(panai_alert._send_wecom(self.event, 'https://wecom.example.invalid/hook', []))
        self.assertFalse(panai_alert._send_feishu(self.event, 'oc_fixture', []))
        self.assertFalse(panai_alert._send_feishu_dm(self.event, 'ou_fixture'))
        self.assertEqual(panai_alert.dispatch([dict(self.event)]), 1)
        self.urlopen.assert_not_called()
        (logged,) = self.saved('alert-log.json')
        self.assertEqual(logged['msg'], 'fixture');self.assertEqual(logged['channels'], [])

    def test_enforcing_posts_to_feishu_and_wecom(self):
        self.reply_body = json.dumps({'code': 0, 'errcode': 0, 'tenant_access_token': 'fixture-token',
                                      'expire': 7200}).encode()
        self.assertEqual(panai_alert._http_json('https://wecom.example.invalid/hook', {'a': 1})['errcode'], 0)
        self.assertEqual(self.urlopen.call_count, 1)
        self.assertEqual(panai_alert.dispatch([dict(self.event)]), 1)
        urls = [item.args[0].full_url for item in self.urlopen.call_args_list[1:]]
        self.assertTrue(any('/open-apis/im/v1/messages' in url for url in urls))
        self.assertIn('https://wecom.example.invalid/hook', urls)
        self.assertEqual(self.saved('alert-log.json')[0]['channels'], ['feishu', 'wecom'])


class NodeAccountTests(Switch):
    def setUp(self):
        super().setUp()
        self.nodes = [node('USA-LAX-A1', '192.0.2.11', local=True), node('NZL-AKL-A1', '192.0.2.12')]
        self.sub = self.dir / 'sub'
        self.xray = self.dir / 'xray.json';self.xray.write_text('{"old": true}')
        self.use(patch.object(api, 'CFG', dict(
            api.CFG, nodes=self.nodes, roster=str(self.dir / 'roster.json'), sub_dir=str(self.sub),
            sub_peers=['192.0.2.21'], sub_ssh_key='fixture-key-path', node_ssh_key='fixture-key-path',
            node_user_helper='/usr/local/bin/panai-node-user', xray_config=str(self.xray),
            roles={}, default_role='business')))
        self.meta = {'name': '方案专用-001', 'subid': 'u0123456789abcdef', 'role': 'business', 'enable': True}
        self.proc.return_value = subprocess.CompletedProcess([], 0, 'OK Added 1 user', '')

    def writers(self):
        inbound = {'inbounds': [{'tag': 'vless-in', 'settings': {'clients': []}}]}
        redirect = lambda value: Path(self.dir / Path(value).name) if str(value).startswith('/tmp/') else Path(value)
        return [('_sync_user_to_node', lambda: api._sync_user_to_node(UID, 'NZL-AKL-A1', 'add', self.meta), {}),
                ('_sync_user_to_nodes', lambda: api._sync_user_to_nodes(UID, 'add', self.meta), {}),
                ('_sync_user_to_nodes', lambda: api._sync_user_to_nodes(UID, 'del', self.meta), {}),
                ('xray_api_add', lambda: api.xray_api_add({'id': UID, 'email': 'a'}),
                 {'xray_load': Mock(return_value=inbound), 'Path': Mock(side_effect=redirect)}),
                ('xray_api_remove', lambda: api.xray_api_remove('a'), {}),
                ('persist_config', lambda: api.persist_config({'new': True}), {}),
                ('_sub_sync_to_peers', lambda: api._sub_sync_to_peers('u0123456789abcdef', 'content'), {}),
                ('_sub_sync_to_peers', lambda: api._sub_sync_to_peers('u0123456789abcdef', None), {}),
                ('write_sub', lambda: api.write_sub(UID, self.meta), {}),
                ('remove_sub', lambda: api.remove_sub('u0123456789abcdef'), {})]

    def test_off_refuses_every_node_account_and_subscription_writer(self):
        self.off()
        for name, action, patches in self.writers():
            with self.subTest(name), patch.multiple(api, **patches) if patches else contextlib.nullcontext():
                with self.assertRaises(panai_safe.Refused) as caught:action()
                self.assertEqual(str(caught.exception), name + ': enforcement is off')
        self.proc.assert_not_called()
        self.assertFalse(self.sub.exists(), '订阅目录不该被创建')
        self.assertEqual(self.xray.read_text(), '{"old": true}', 'Xray 配置文件不该被改')

    def test_enforcing_every_writer_reaches_its_execution_point(self):
        for name, action, patches in self.writers():
            with self.subTest(name), patch.multiple(api, **patches) if patches else contextlib.nullcontext():
                self.proc.reset_mock();action()
                self.assertGreaterEqual(self.proc.call_count, 1, name + ' 没有走到执行点')

    def test_enforcing_account_sync_targets_each_node_through_the_helper(self):
        self.assertEqual(api._sync_user_to_nodes(UID, 'add', self.meta), (2, 2))
        local, remote = [item.args[0] for item in self.proc.call_args_list]
        self.assertEqual(local[:3], ['/usr/local/bin/panai-node-user', 'add', UID])
        self.assertEqual(remote[0], 'ssh');self.assertIn('root@192.0.2.12', remote)

    def test_partial_node_failure_does_not_report_a_completed_disable_or_delete(self):
        api.save_roster({UID: self.meta})
        with patch.object(api, '_sync_user_to_nodes', return_value=(1,2)):
            with self.assertRaises(RuntimeError):
                api.update_user(UID, {'enable':False})
            with self.assertRaises(RuntimeError):
                api.del_user(UID)
        self.assertTrue(api.load_roster()[UID]['enable'])

    def test_manual_toggle_writes_only_after_all_replicas_confirm(self):
        self.marker.with_name('MANUAL_ONLY').touch(mode=0o600)
        api.save_roster({UID:self.meta})
        with patch('panai_guarded.dispatch') as send, patch.object(api,'to_api_user',return_value={}), panai_safe.manual_request():
            for enabled in (False,True):
                api.update_user(UID,{'enable':enabled})
                self.assertIs(api.load_roster()[UID]['enable'],enabled)
                self.assertFalse(self.marker.with_name('management-pending.json').exists())
            self.assertEqual(send.call_count,8)
            with self.assertRaises(ValueError):api.update_user(UID,{'enable':False,'role':'other'})
            self.proc.assert_not_called()

    def test_enforcing_subscription_is_written_locally_and_pushed_to_peers(self):
        api.write_sub(UID, self.meta)
        self.assertTrue((self.sub / 'u0123456789abcdef').is_file())
        pushed = [item.args[0] for item in self.proc.call_args_list]
        self.assertTrue(pushed and all('root@192.0.2.21' in argv for argv in pushed))
        self.proc.reset_mock();api.remove_sub('u0123456789abcdef')
        self.assertFalse((self.sub / 'u0123456789abcdef').exists())
        self.assertTrue(all('rm -f' in item.args[0][-1] for item in self.proc.call_args_list))
        self.assertEqual(self.proc.call_count, 2)

    def test_enforcing_persist_config_replaces_the_file_after_validation(self):
        api.persist_config({'new': True})
        self.assertEqual(json.loads(self.xray.read_text()), {'new': True})
        self.assertIn('-test', self.proc.call_args.args[0])


POSTS = ['/loc/report/', '/loc/auto/', f'/admin/loc_invite/{UID}/', f'/admin/loc_forget/{UID}/', '/admin/user/',
         '/admin/block_ip/', '/admin/unblock_ip/', f'/admin/kick/{UID}/', f'/admin/rotate_sub/{UID}/',
         '/admin/alert_test/', '/admin/bulk_register/', '/admin/alert_config/', '/deploy/kiwivm/']
WRITE_ROUTES = [('POST', path) for path in POSTS] + [('PATCH', f'/admin/user/{UID}/'), ('DELETE', f'/admin/user/{UID}/')]


class HttpTests(Switch):
    def setUp(self):
        super().setUp()
        self.admin = self.use(patch.object(api, 'panai_admin', Mock()))
        self.alert = self.use(patch.object(api, 'panai_alert', Mock()))
        self.alert.test_alert.return_value = {'queued': False}
        self.locfix = self.use(patch.object(api, 'panai_locfix', Mock()));self.locfix.MAX_BODY = 4096
        self.conn = self.use(patch.object(api, 'panai_conn', MagicMock()))
        self.conn._no_record_uuids.return_value = set()
        self.deploy = self.use(patch.object(api, 'deploy_core', Mock()))
        self.business = {name: self.use(patch.object(api, name)) for name in
                         ('add_user', 'update_user', 'del_user', 'rotate_sub', 'bulk_register')}
        self.role = self.use(patch.object(api._state, 'check_writer_role', return_value=None))
        self.use(patch.object(api, 'admin_records', return_value=[{'key': 'fixture-key', 'name': 'admin'}]))
        # 路由 → 该路由唯一会调到的业务函数
        self.handlers = {
            '/loc/report/': self.locfix.report, '/loc/auto/': self.locfix.report_auto,
            f'/admin/loc_invite/{UID}/': self.locfix.invite, f'/admin/loc_forget/{UID}/': self.locfix.forget,
            '/admin/user/': self.business['add_user'], '/admin/block_ip/': self.admin.block_ip,
            '/admin/unblock_ip/': self.admin.unblock_ip, f'/admin/kick/{UID}/': self.admin.kick,
            f'/admin/rotate_sub/{UID}/': self.business['rotate_sub'], '/admin/alert_test/': self.alert.test_alert,
            '/admin/bulk_register/': self.business['bulk_register'], '/admin/alert_config/': self.alert.set_settings,
            '/deploy/kiwivm/': self.deploy.start_deploy_job,
            ('PATCH', f'/admin/user/{UID}/'): self.business['update_user'],
            ('DELETE', f'/admin/user/{UID}/'): self.business['del_user']}

    def business_mocks(self):
        return list(self.handlers.values())

    def request(self, method, path, key='fixture-key', body=b'{"ip": "203.0.113.9", "uuid": "%s"}' % UID.encode()):
        handler = object.__new__(api.H)
        handler.path = path;handler.client_address = ('127.0.0.1', 1)
        handler.headers = {'Content-Length': str(len(body)), 'User-Agent': 'fixture'}
        if key:handler.headers['Hiddify-API-Key'] = key
        handler.rfile = io.BytesIO(body);handler.wfile = io.BytesIO()
        sent = []
        handler._send = lambda code, obj:sent.append((code, obj))
        handler._send_html = lambda code, html:sent.append((code, html))
        getattr(api.H, 'do_' + method)(handler)
        (answer,) = sent
        return answer

    def test_reports_never_include_raw_records(self):
        self.conn.traffic_report.return_value = {'daily': [{'date':'2026-10-01','up':1,'down':2}],
                                                 'top_ips':['sensitive'], 'per_user':['private']}
        code, result = self.request('GET','/admin/traffic_daily/')
        self.assertEqual(code, 200)
        self.assertEqual(list(result), ['daily'])
        self.assertEqual(result['daily'][0]['up'], 1)

    def test_job_view_filters_secrets_and_logs(self):
        self.deploy.get_job.return_value = dict(status="done", ok=True, vless="private", log="private")
        self.assertEqual(self.request("GET","/deploy/status/abcd/"),(200,{"status":"done","ok":True}))

    def test_deploy_rejects_existing_inventory(self):
        with patch.object(api, 'all_nodes', return_value=[{'code':'USA-TST-A1','address':'192.0.2.11','veid':77}]):
            for field, value in [('node_code','usa-tst-a1'), ('ip','192.0.2.11'),('veid','77')]:
                code, _ = self.request('POST','/deploy/kiwivm/',body=json.dumps({field:value}).encode())
                self.assertEqual(code,409)
            self.deploy.start_deploy_job.assert_not_called()

    def test_report_reader_can_only_read_summary_and_can_be_revoked(self):
        import hashlib
        from secrets import token_urlsafe
        token = 'view_' + token_urlsafe(32)
        digest = hashlib.sha256(token.encode()).hexdigest()
        body = json.dumps({'name':'reporter','digest':digest}).encode()
        superuser = {'key':'fixture-key','mode':'super_admin','can_add_admin':True}
        self.conn.traffic_report.return_value = {'daily': []}
        with patch.object(api, 'admin_records', return_value=[superuser]), \
             patch.dict(api.CFG, {'roster':str(self.dir/'roster.json')}):
            marker = self.dir/'MANUAL_ONLY'
            marker.touch()
            self.assertEqual(self.request('POST','/admin/report_readers/',body=body)[0],403)
            marker.unlink()
            code, result = self.request('POST','/admin/report_readers/',body=body)
            self.assertEqual(code,201)
            self.assertNotIn(digest,json.dumps(result))
            self.assertEqual(self.request('GET','/admin/traffic_daily/',token)[0],200)
            self.assertEqual(self.request('GET','/admin/me/',token)[1]['mode'],'report_reader')
            for path in ('/admin/user/', '/admin/admin_user/', '/nodes/traffic/', '/admin/traffic_report/'):
                self.assertEqual(self.request('GET',path,token)[0],403)
            self.assertEqual(self.request('POST','/admin/report_readers/',token,body)[0],403)
            self.assertEqual(self.request('POST','/admin/report_readers/',body=body)[0],400)
            path='/admin/report_readers/'+result['id']+'/'
            self.assertEqual(self.request('DELETE',path)[0],200)
            self.assertEqual(self.request('GET','/admin/me/',token)[0],401)

    def test_off_every_write_route_is_403_before_auth_role_check_or_business_code(self):
        self.off()
        for key in ('fixture-key', '', 'wrong-key'):
            for method, path in WRITE_ROUTES:
                with self.subTest(method=method, path=path, key=key):
                    self.assertEqual(self.request(method, path, key=key), (403, DENIED))
        for mock in self.business_mocks():mock.assert_not_called()
        self.role.assert_not_called()
        self.conn._no_record_uuids.assert_not_called()

    def test_off_unknown_write_paths_are_also_403_and_reads_still_work(self):
        self.off()
        for method in ('POST', 'PATCH', 'DELETE'):
            self.assertEqual(self.request(method, '/admin/not-a-route/'), (403, DENIED))
        with patch.object(api, 'list_users', return_value=['user']) as listing:
            self.assertEqual(self.request('GET', '/admin/user/'), (200, ['user']))
        listing.assert_called_once()
        self.assertEqual(self.request('GET', '/panel/info/')[0], 200)

    def test_enforcing_every_write_route_reaches_its_business_function(self):
        for method, path in WRITE_ROUTES:
            with self.subTest(method=method, path=path):
                target = self.handlers.get((method, path)) or self.handlers[path]
                target.reset_mock()
                code, _ = self.request(method, path)
                self.assertIn(code, (200, 202));target.assert_called_once()

    def test_enforcing_authentication_is_unchanged(self):
        self.assertEqual(self.request('POST', f'/admin/kick/{UID}/', key='wrong-key'), (401, {'detail': 'unauthorized'}))
        self.assertEqual(self.request('DELETE', f'/admin/user/{UID}/', key=''), (401, {'detail': 'unauthorized'}))
        self.admin.kick.assert_not_called();self.business['del_user'].assert_not_called()

    def test_session_permission_tracks_protection_without_relogin(self):
        for enabled in (True, False, True):
            if enabled:
                self.marker.unlink(missing_ok=True)
            else:
                self.off()
            code, me = self.request('GET', '/admin/me/')
            self.assertEqual(code, 200)
            self.assertNotIn('key', me)
            self.assertIs(me['can_write'], enabled)
            self.assertEqual(me['write_block'], None if enabled else 'protected')

    def test_read_only_admin_cannot_mutate_even_when_enforcement_enabled(self):
        with patch.object(api, 'admin_records', return_value=[{'key':'fixture-key','mode':'viewer'}]):
            self.assertFalse(self.request('GET','/admin/me/')[1]['can_write'])
            for method, path in WRITE_ROUTES:
                if path.startswith('/loc/'):
                    continue
                self.assertEqual(self.request(method, path)[0], 403)
            for target in self.business_mocks():
                target.assert_not_called()

    def test_manual_mode_is_scoped_and_automatic_actions_remain_disabled(self):
        (self.dir/'MANUAL_ONLY').touch(mode=0o600)
        self.assertTrue(panai_safe.off())
        self.assertTrue(self.request('GET','/admin/me/')[1]['manual_only'])
        for method, path in WRITE_ROUTES:
            with self.subTest(method=method,path=path):
                allowed = method=='PATCH' or path in ('/admin/block_ip/', '/admin/unblock_ip/')
                result = self.request(method,path)
                self.assertEqual(result[0],200 if allowed else 403)
                self.assertTrue(panai_safe.off())
        self.assertEqual(self.request('PATCH',f'/admin/user/{UID}/',key='wrong-key')[0],401)
        self.off()
        self.assertEqual(self.request('PATCH',f'/admin/user/{UID}/')[0],403)


class StartupTests(Switch):
    def start(self):
        self.admin = Mock();self.conn = Mock();self.server = Mock();locfix = Mock();locfix.purge_expired.return_value = 0
        with patch.object(api, 'admin_records', return_value=[{}]), \
             patch.object(api, 'all_nodes', return_value=[{'encryption': 'fixture'}]), \
             patch.object(api, 'panai_admin', self.admin), patch.object(api, 'panai_alert', Mock()), \
             patch.object(api, 'panai_conn', self.conn), patch.object(api, 'panai_locfix', locfix), \
             patch.object(api, 'ThreadingHTTPServer', return_value=self.server), \
             patch('panai_ha_gate.acquire_writer_lease', return_value=None), patch('builtins.print'):
            api.main()

    def test_off_skips_the_startup_sync_and_still_starts_the_collector(self):
        self.off();self.start()
        self.admin.init.assert_called_once();self.admin.sync_all.assert_not_called()
        self.conn.start_collector.assert_called_once();self.server.serve_forever.assert_called_once()

    def test_enforcing_startup_applies_the_local_policy_once(self):
        self.start()
        self.admin.sync_all.assert_called_once()
        self.conn.start_collector.assert_called_once();self.server.serve_forever.assert_called_once()


if __name__ == '__main__':
    unittest.main()
