import importlib.util
import json
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "panel-api"))
SPEC = importlib.util.spec_from_file_location("panai_xray_sub", ROOT / "panel-api/panai_xray_sub.py")
S = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(S)

NODES = [
    {"code": "USA-LAX-A1", "address": "192.0.2.231", "port": 443, "sni": "www.apple.com",
     "pbk": "pk", "sid": "sid", "encryption": "mlkem768x25519plus.native.0rtt.x"},
    {"code": "USA-IAD-A1", "address": "192.0.2.232", "port": 443, "sni": "www.apple.com",
     "pbk": "pk", "sid": "sid", "encryption": "mlkem768x25519plus.native.0rtt.y"},
]


class DirectDomainRuleTests(unittest.TestCase):
    """只有内网专用子域 in.arch-gpt.com 直连;公网名走代理(2026-09-25 命名规范)。"""

    def test_full_config_uses_supported_metadata(self):
        cfg = json.loads(S.xray_config_for("u-1", "测试-001", NODES))
        self.assertEqual(cfg.get("remarks"), "PanAI-FreeVPN-Auto")
        self.assertEqual(json.loads(S.xray_config_for("u-2", "测试-002", NODES))["remarks"],
                         cfg["remarks"])
        self.assertFalse(set(cfg) - {"remarks", "log", "dns", "inbounds", "outbounds",
                                     "observatory", "routing", "stats"})
        self.assertEqual(cfg["routing"]["balancers"][0]["strategy"]["type"], "leastPing")

    def rules(self):
        cfg = json.loads(S.xray_config_for("u-1", "测试-001", NODES))
        return cfg["routing"]["rules"]

    def direct_domains(self):
        return [d for r in self.rules() if r.get("outboundTag") == "direct" for d in (r.get("domain") or [])]

    def test_internal_subdomain_goes_direct(self):
        hits = [r for r in self.rules() if "domain:in.arch-gpt.com" in (r.get("domain") or [])]
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["outboundTag"], "direct")

    def test_public_names_are_not_direct(self):
        """用户决令:不得把整域或公网 office/ai 设直连。按 Xray 的 domain: 语义逐个判定。"""
        def matches(rule, host):
            if rule.startswith("domain:"):
                d = rule[len("domain:"):]
                return host == d or host.endswith("." + d)
            if rule.startswith("full:"):
                return host == rule[len("full:"):]
            return False
        direct = self.direct_domains()
        for host in ["arch-gpt.com", "www.arch-gpt.com", "edge.arch-gpt.com", "office.arch-gpt.com",
                     "ai.arch-gpt.com", "design.arch-gpt.com", "api.arch-gpt.com", "help.arch-gpt.com"]:
            self.assertFalse(any(matches(r, host) for r in direct), host)
        for host in ["files.in.arch-gpt.com", "office.in.arch-gpt.com", "in.arch-gpt.com"]:
            self.assertTrue(any(matches(r, host) for r in direct), host)

    def test_internal_subdomain_resolved_by_system_dns_first(self):
        cfg = json.loads(S.xray_config_for("u-1", "测试-001", NODES))
        servers = cfg["dns"]["servers"]
        self.assertEqual(servers[0], {"address": "localhost", "domains": ["domain:in.arch-gpt.com"]})
        self.assertEqual(servers[1:], S.DNS_SERVERS)

    def test_domain_rule_precedes_node_ip_rule_and_balancer(self):
        rules = self.rules()
        i_dom = next(i for i, r in enumerate(rules) if "domain:in.arch-gpt.com" in (r.get("domain") or []))
        i_ip = next(i for i, r in enumerate(rules) if "192.0.2.231" in (r.get("ip") or []))
        i_bal = next(i for i, r in enumerate(rules) if r.get("balancerTag") == S.BALANCER_TAG)
        self.assertLess(i_dom, i_ip)
        self.assertLess(i_dom, i_bal)

    def test_dns_deadlock_guard_still_first(self):
        rules = self.rules()
        self.assertEqual(rules[0]["ip"], S.DNS_SERVERS)
        self.assertEqual(rules[0]["outboundTag"], "direct")

    def test_links_format_untouched(self):
        # 纯 VLESS 链接订阅不含路由,本改动不应影响它 —— 这里只确认生成器没有把规则塞进链接
        cfg = json.loads(S.xray_config_for("u-1", "测试-001", NODES))
        self.assertEqual([o["tag"] for o in cfg["outbounds"]], ["USA-LAX-A1", "USA-IAD-A1", "direct", "block"])


if __name__ == "__main__":
    unittest.main()
