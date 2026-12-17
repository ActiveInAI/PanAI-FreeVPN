import copy
import importlib.util
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

SRC = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(SRC))
import xray_routing as routing
import panai_nodes

spec = importlib.util.spec_from_file_location("vpn_mode_test", SRC / "vpn-mode.py")
mode = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mode)


class InternalRoutesTests(unittest.TestCase):
    def test_public_metadata_never_exports_node_authentication(self):
        cfg = {"inbounds": [{"tag": "socks-USA-IAD-A1", "port": 10858,
                            "settings": {"accounts": [{"user": "sensitive"}]}}],
               "outbounds": [{"tag": "USA-IAD-A1", "protocol": "vless",
                              "settings": {"vnext": [{"address": "192.0.2.1", "port": 443,
                                                       "users": [{"id": "sensitive"}]}]},
                              "streamSettings": {"privateKey": "sensitive"}}]}
        public = panai_nodes.public_config(cfg)
        self.assertNotIn("sensitive", str(public))
        self.assertEqual(public["outbounds"][0]["settings"]["vnext"][0],
                         {"address": "192.0.2.1", "port": 443})

    def config(self):
        return {"outbounds": [{"tag": "direct", "protocol": "freedom"}],
                "routing": {"rules": [
                    {"inboundTag": ["socks-auto", "http-auto"], "balancerTag": "auto"},
                    {"inboundTag": ["socks-node"], "outboundTag": "node"}]}}

    def test_private_and_internal_domains_precede_all_proxy_entries(self):
        cfg = self.config()
        routing.ensure_internal_routes(cfg)
        rules = cfg["routing"]["rules"]
        self.assertIn("geoip:private", rules[0]["ip"])
        self.assertEqual(rules[0]["outboundTag"], "direct")
        self.assertNotIn("inboundTag", rules[0])
        self.assertIn("domain:in.arch-gpt.com", rules[1]["domain"])
        self.assertEqual(rules[2]["balancerTag"], "auto")
        self.assertEqual(rules[3]["outboundTag"], "node")

    def test_idempotent_and_does_not_bypass_public_brand_domains(self):
        cfg = self.config()
        routing.ensure_internal_routes(cfg)
        before = copy.deepcopy(cfg)
        routing.ensure_internal_routes(cfg)
        self.assertEqual(cfg, before)
        self.assertNotIn("domain:arch-gpt.com", cfg["routing"]["rules"][1]["domain"])

    def test_missing_direct_outbound_fails_before_mutation(self):
        cfg = self.config()
        cfg["outbounds"] = []
        before = copy.deepcopy(cfg)
        with self.assertRaises(ValueError):
            routing.ensure_internal_routes(cfg)
        self.assertEqual(cfg, before)

    def test_internal_dns_has_scoped_office_resolver(self):
        cfg = self.config()
        routing.ensure_internal_routes(cfg)
        office = cfg["dns"]["servers"][0]
        self.assertEqual(office["address"], "192.168.1.1")
        self.assertEqual(office["domains"], ["domain:in.arch-gpt.com"])
        self.assertTrue(office["skipFallback"])
        self.assertEqual(cfg["outbounds"][0]["settings"]["domainStrategy"], "UseIPv4")

    def test_dual_stack_fails_closed_until_verified(self):
        with patch.object(mode, 'node_endpoint_ips', return_value=['192.0.2.1']):
            for name in ('tun','privacy'):
                cfg = mode.build_config(name)
                inbound = cfg['inbounds'][0]
                self.assertTrue(inbound['strict_route'])
                self.assertTrue(any(':' in ip for ip in inbound['address']))
                self.assertNotIn('route_exclude_address_set', inbound)
                self.assertEqual(cfg['route']['rules'][0]['action'], 'hijack-dns')
                self.assertEqual(cfg['route']['rules'][1], {'ip_version':6,'action':'reject'})
                mode.apply_dual_stack(cfg, ipv6_verified=True)
                self.assertEqual(cfg['route']['rules'][1]['outbound'], 'xray-socks')
                self.assertEqual(cfg['dns']['strategy'], 'prefer_ipv4')

    def test_tun_internal_dns_precedes_fakeip_and_public_rules(self):
        for value in ("tun", "privacy"):
            dns = mode.base_dns(value)
            self.assertEqual(dns["rules"][0]["domain_suffix"], ["in.arch-gpt.com"])
            self.assertEqual(dns["rules"][0]["server"], "office")
            self.assertEqual(dns["servers"][0]["server"], "192.168.1.1")
            self.assertNotIn("detour", dns["servers"][0])
        with patch.object(mode, "node_endpoint_ips", return_value=["192.0.2.1"]):
            cfg = mode.build_config("tun")
        rules = cfg["route"]["rules"]
        internal = next(r for r in rules if r.get("domain_suffix") == ["in.arch-gpt.com"] and r.get("action") == "route")
        self.assertEqual(internal["outbound"], "direct")
        resolve = next(r for r in rules if r.get("domain_suffix") == ["in.arch-gpt.com"] and r.get("action") == "resolve")
        self.assertEqual(resolve["server"], "office")
        self.assertLess(rules.index(resolve), rules.index(internal))


if __name__ == "__main__":
    unittest.main()
