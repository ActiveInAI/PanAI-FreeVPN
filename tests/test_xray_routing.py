"""xray_routing 判据。测试数据取自 2026-09-12 本机活配置的真实形状。"""
import copy, json, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import xray_routing as R

# 本机活配置的真实形状:rule[0] 无条件把 auto 钉到 A2,balancer 永远轮不到
LIVE = {
    "outbounds": [{"tag": t} for t in
                  ["USA-LAX-A2", "USA-LAX-A1", "NLD-AMS-A1", "NZL-AKL-A1", "direct", "block"]],
    "routing": {
        "balancers": [{"tag": "auto", "selector": ["USA-LAX-A1", "USA-LAX-A2"]}],
        "rules": [
            {"inboundTag": ["socks-auto", "http-auto"], "outboundTag": "USA-LAX-A2"},
            {"inboundTag": ["socks-USA-LAX-A2", "http-USA-LAX-A2"], "outboundTag": "USA-LAX-A2"},
            {"inboundTag": ["socks-auto", "http-auto"], "ip": ["geoip:private"],
             "outboundTag": "USA-LAX-A2"},
            {"inboundTag": ["socks-auto", "http-auto"], "domain": ["domain:localhost"],
             "outboundTag": "USA-LAX-A2"},
            {"ip": ["geoip:private"], "outboundTag": "direct"},
            {"domain": ["geosite:geolocation-!cn"], "balancerTag": "auto"},
        ],
    },
}
HEALTHY = copy.deepcopy(LIVE)
HEALTHY["routing"]["rules"][0] = {"inboundTag": ["socks-auto", "http-auto"],
                                  "balancerTag": "auto"}


class AutoRouteTests(unittest.TestCase):
    def test_unconditional_pin_wins_over_balancer(self):
        """首条命中即生效:钉住之后 balancer 永远收不到这股流量。"""
        self.assertEqual(R.auto_inbound_route(LIVE), ("outbound", "USA-LAX-A2"))
        self.assertEqual(R.auto_pinned_to(LIVE), "USA-LAX-A2")

    def test_healthy_config_reports_balancer(self):
        self.assertEqual(R.auto_inbound_route(HEALTHY), ("balancer", "auto"))
        self.assertEqual(R.auto_pinned_to(HEALTHY), "")

    def test_narrow_rules_do_not_count_as_pin(self):
        """带 ip/domain 的规则只管一小撮,不能代表"总体走谁"。
        把它当成钉子会让健康配置被误报成钉住。"""
        only_narrow = copy.deepcopy(HEALTHY)
        only_narrow["routing"]["rules"].pop(0)
        self.assertEqual(R.auto_pinned_to(only_narrow), "")


class RestoreTests(unittest.TestCase):
    def test_restore_breaks_the_deadlock(self):
        """被钉住之后必须能回到 balancer —— 这是"钉住"的唯一出口。"""
        cfg = copy.deepcopy(LIVE)
        self.assertTrue(R.restore_auto_balancer(cfg, "auto"))
        self.assertEqual(R.auto_inbound_route(cfg), ("balancer", "auto"))

    def test_restore_refuses_without_balancer(self):
        """没有 balancer 就别假装能恢复 —— 改了只会把流量送进黑洞。"""
        cfg = copy.deepcopy(LIVE)
        cfg["routing"]["balancers"] = []
        self.assertFalse(R.restore_auto_balancer(cfg, "auto"))
        self.assertEqual(R.auto_pinned_to(cfg), "USA-LAX-A2", "失败时不该改动配置")

    def test_restore_leaves_narrow_and_direct_rules_alone(self):
        cfg = copy.deepcopy(LIVE)
        R.restore_auto_balancer(cfg, "auto")
        self.assertEqual(cfg["routing"]["rules"][4]["outboundTag"], "direct",
                         "direct 规则永不改写")
        self.assertIsNone(cfg["routing"]["rules"][2].get("balancerTag"),
                          "带 ip 条件的窄规则不该被改成 balancer")


class DirectRepairTests(unittest.TestCase):
    def test_private_traffic_must_not_be_tunnelled(self):
        """geoip:private / localhost 被指到节点上 = 局域网流量进隧道。

        按**条件**判而不是按当前值判:原实现只跳过"已经是 direct"的规则,
        于是一旦被改坏就永久改坏,每次切换还跟着改。
        """
        cfg = copy.deepcopy(LIVE)
        self.assertTrue(R.must_stay_direct(cfg["routing"]["rules"][2]))
        self.assertTrue(R.must_stay_direct(cfg["routing"]["rules"][3]))
        self.assertEqual(R.repair_direct_rules(cfg), 2)
        self.assertEqual(cfg["routing"]["rules"][2]["outboundTag"], "direct")
        self.assertEqual(cfg["routing"]["rules"][3]["outboundTag"], "direct")

    def test_repair_is_idempotent(self):
        cfg = copy.deepcopy(LIVE)
        R.repair_direct_rules(cfg)
        self.assertEqual(R.repair_direct_rules(cfg), 0, "修好的不该再被算一次")

    def test_repair_does_not_touch_normal_proxy_rules(self):
        """**负向**:别把普通代理规则也拉成直连,那等于关掉 VPN。"""
        cfg = copy.deepcopy(LIVE)
        R.repair_direct_rules(cfg)
        self.assertEqual(cfg["routing"]["rules"][0]["outboundTag"], "USA-LAX-A2")
        self.assertEqual(cfg["routing"]["rules"][1]["outboundTag"], "USA-LAX-A2")
        self.assertEqual(cfg["routing"]["rules"][5].get("balancerTag"), "auto")


if __name__ == "__main__":
    unittest.main(verbosity=2)
