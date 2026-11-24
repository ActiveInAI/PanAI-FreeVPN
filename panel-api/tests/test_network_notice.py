import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import panai_alert


class NetworkNoticeTests(unittest.TestCase):
    def setUp(self):
        old = panai_alert.CFG
        self.addCleanup(setattr, panai_alert, 'CFG', old)
        panai_alert.CFG = {'never_auto_disable_groups': ['总经理专用'],
                           'alerts': {'severity': {'network_violation': 'high'}}}

    def event(self, name='总经理专用-001', kind='非电信网络', **actions):
        violation = dict(uuid='test-account', name=name, ip='192.0.2.1',
                         geo={'isp': 'China Unicom', 'cc': 'CN'}, kind=kind,
                         level='violation', strikes=1, **actions)
        return panai_alert.network_events([violation], {}, {})[0]

    def dispatch(self, event):
        with mock.patch.object(panai_alert, '_load', side_effect=lambda name, default: default), \
             mock.patch.object(panai_alert, '_save') as save, \
             mock.patch.object(panai_alert._state, 'enabled', return_value=False), \
             mock.patch.object(panai_alert, '_push_event', return_value=[]) as push:
            self.assertEqual(panai_alert.dispatch([event]), 1)
            self.assertEqual(push.call_count, 1)
            logged = next(call.args[1] for call in save.call_args_list
                          if call.args[0] == 'alert-log.json')
            self.assertEqual(logged[0]['severity'], event['severity'])
        return event

    def test_unlimited_nontelecom_is_low_and_still_dispatched(self):
        event = self.dispatch(self.event())
        self.assertEqual(event['severity'], 'low')
        self.assertEqual(event['label'], '🌐 非电信网络登录提示')
        self.assertIn('全球网络均允许登录', event['msg'])

    def test_global_nontelecom_notice_is_low(self):
        self.assertEqual(self.dispatch(self.event(kind='出境登录'))['severity'], 'low')

    def test_limited_account_keeps_configured_risk(self):
        self.assertEqual(self.dispatch(self.event(name='开发专用-005'))['severity'], 'high')

    def test_cloud_and_proxy_keep_risk(self):
        for kind in ('机房接入', '第三方代理接入'):
            self.assertEqual(self.dispatch(self.event(kind=kind))['severity'], 'high')

    def test_enforcement_event_is_not_downgraded(self):
        self.assertEqual(self.dispatch(self.event(kick=True))['severity'], 'high')


if __name__ == '__main__':
    unittest.main()
