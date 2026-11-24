import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock

sys.path.insert(0,str(Path(__file__).parents[1]/'src'))
import tray_observation as o


class TrayObservationTests(unittest.TestCase):
    def test_service_and_tun_do_not_prove_that_the_exit_works(self):
        self.assertEqual(
            o.connection_status(True, "tun", True, True, True, None, None),
            ("warn", "出口待确认"),
        )
        self.assertEqual(
            o.connection_status(None, "tun", False, False, False, None, None),
            ("warn", "正在检测"),
        )

    def test_exit_needs_to_match_the_selected_route_for_a_green_badge(self):
        status = o.connection_status
        self.assertEqual(status(True, "tun", True, True, True, "IAD", "AKL"),
                         ("warn", "实测出口与选路不一致"))
        self.assertEqual(status(True, "tun", True, True, True, "IAD", "IAD"),
                         ("ok", "出口已验证"))
        self.assertEqual(status(True, "tun", False, True, True, "IAD", "IAD"),
                         ("warn", "TUN 路由未运行"))
        self.assertEqual(status(True, "proxy", False, True, False, "IAD", "IAD"),
                         ("warn", "本机代理端口不完整"))
        self.assertEqual(status(False, "tun", False, False, False, None, None),
                         ("bad", "Xray 服务未运行"))

    def test_balancer_requires_exact_tags_and_does_not_hide_an_unknown_override(self):
        nodes = {"USA-IAD-A1": "IAD-A1", "USA-IAD-A10": "IAD-A10"}
        stats = "  - Selecting Override:\n    1   USA-IAD-A10\n  - Selects:\n    1   USA-IAD-A1\n"
        self.assertEqual(o.balancer_route(stats, nodes), ("IAD-A10", "IAD-A1"))
        self.assertEqual(o.balancer_route(stats.replace("USA-IAD-A10", "other"), nodes), (None, None))
        self.assertEqual(o.balancer_route("  - Selects:\n    1   USA-IAD-A1\n", nodes), (None, "IAD-A1"))
        self.assertEqual(o.balancer_route(stats + "    2   USA-IAD-A10\n", nodes), (None, None))

    def test_uses_dedicated_proxy_and_validates_egress_not_tcp_port(self):
        run=Mock(return_value=subprocess.CompletedProcess([],0,'185.239.69.219',''))
        self.assertTrue(o.probe_node_exit({'socks':10818,'ip':'185.239.69.219'},run))
        argv=run.call_args.args[0]
        self.assertIn('--socks5-hostname',argv);self.assertIn('127.0.0.1:10818',argv)
        run.return_value=subprocess.CompletedProcess([],0,'93.179.112.188','')
        self.assertFalse(o.probe_node_exit({'socks':10818,'ip':'185.239.69.219'},run))

    def test_one_echo_site_failure_does_not_make_a_working_exit_red(self):
        run=Mock(side_effect=[subprocess.CompletedProcess([],28,'',''),subprocess.CompletedProcess([],0,'45.11.230.84','')])
        self.assertTrue(o.probe_node_exit({'socks':10858,'ip':'45.11.230.84'},run))
        self.assertEqual(run.call_count,2)
        self.assertIsNone(o.probe_node_exit({'ip':'45.11.230.84'},run))

    def test_runtime_identity_returns_only_matching_fingerprint(self):
        uid='11111111-1111-4111-8111-111111111111'
        def entry(tag,value):return {'tag':tag,'proxySettings':{'vnext':{'user':{'account':{'id':value}}}}}
        payload={'outbounds':[entry('A',uid),entry('B',uid)]}
        run=Mock(return_value=subprocess.CompletedProcess([],0,json.dumps(payload),''))
        self.assertEqual(o.runtime_identity_fp({'A':{},'B':{}},run),hashlib.sha256(uid.encode()).hexdigest())
        payload['outbounds'][1]=entry('B','22222222-2222-4222-8222-222222222222')
        run.return_value.stdout=json.dumps(payload)
        self.assertIsNone(o.runtime_identity_fp({'A':{},'B':{}},run))

    def test_identity_label_requires_current_fingerprint_and_private_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'identity.json';missing=Path(directory)/'missing'
            path.write_text(json.dumps({'name':'fixture-label','uuid_fp':'a'*64}));path.chmod(0o600)
            self.assertEqual(o.identity_name('a'*64,path,missing),'fixture-label')
            self.assertIsNone(o.identity_name('b'*64,path,missing))
            path.chmod(0o644);self.assertIsNone(o.identity_name('a'*64,path,missing))
            path.chmod(0o600);link=Path(directory)/'link';link.symlink_to(path)
            self.assertIsNone(o.identity_name('a'*64,link,missing))


if __name__=='__main__':unittest.main()
