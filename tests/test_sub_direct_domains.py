import importlib.util
import json
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("panai_xray_sub", ROOT / "panel-api/panai_xray_sub.py")
S = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(S)

NODES = [
    {"code": "USA-LAX-A1", "address": "93.179.112.188", "port": 443, "sni": "www.apple.com",
     "pbk": "pk", "sid": "sid", "encryption": "mlkem768x25519plus.native.0rtt.x"},
    {"code": "USA-IAD-A1", "address": "45.11.230.84", "port": 443, "sni": "www.apple.com",
     "pbk": "pk", "sid": "sid", "encryption": "mlkem768x25519plus.native.0rtt.y"},
]


class DirectDomainRuleTests(unittest.TestCase):
    """arch-gpt.com 解析到 LAX-A1,节点间互相丢 443:出口在别的节点时必须直连才能打开官网。"""

    def rules(self):
        cfg = json.loads(S.xray_config_for("u-1", "测试-001", NODES))
        return cfg["routing"]["rules"]

    def test_arch_gpt_domain_goes_direct(self):
        hits = [r for r in self.rules() if "domain:arch-gpt.com" in (r.get("domain") or [])]
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["outboundTag"], "direct")

    def test_domain_rule_precedes_node_ip_rule_and_balancer(self):
        rules = self.rules()
        i_dom = next(i for i, r in enumerate(rules) if "domain:arch-gpt.com" in (r.get("domain") or []))
        i_ip = next(i for i, r in enumerate(rules) if "93.179.112.188" in (r.get("ip") or []))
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
