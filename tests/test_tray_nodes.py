"""节点清单推导(panai_nodes)+ 托盘确实在委托它。

2026-09-17 加 USA-IAD-A1 时暴露的:同一台机器上并存三份写死的清单 ——
tray.py 内置三台、tray.py 的 OUTBOUND_TO_NODE 四台、vpn-diagnose.py 内置两台
(IP 还是 RFC 5737 文档地址)。面板、订阅、内核、nft 里新节点都好好的,
唯独这三处都没有它。
"""
import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
import panai_nodes  # noqa: E402


def client_config(entries, extra_outbounds=()):
    """按真实结构造一份 xray-client 配置。entries: [(code, ip, socks, http)]"""
    inbounds = [{"tag": "socks-auto", "port": 10808, "protocol": "socks"},
                {"tag": "http-auto", "port": 10809, "protocol": "http"}]
    outbounds = []
    for code, ip, socks, http in entries:
        if socks:
            inbounds.append({"tag": f"socks-{code}", "port": socks, "protocol": "socks"})
        if http:
            inbounds.append({"tag": f"http-{code}", "port": http, "protocol": "http"})
        outbounds.append({"tag": code.upper(), "protocol": "vless",
                          "settings": {"vnext": [{"address": ip, "port": 443}]}})
    outbounds.extend(extra_outbounds)
    outbounds += [{"tag": "direct", "protocol": "freedom"},
                  {"tag": "block", "protocol": "blackhole"}]
    return {"inbounds": inbounds, "outbounds": outbounds}


def write(obj):
    fd, path = tempfile.mkstemp(suffix=".json")
    Path(path).write_text(json.dumps(obj, ensure_ascii=False), encoding="utf-8")
    return Path(path)


class DeriveFromClientConfig(unittest.TestCase):
    def test_every_vless_outbound_with_a_socks_port_becomes_a_node(self):
        p = write(client_config([("USA-LAX-A1", "93.179.112.188", 10828, 10829),
                                 ("NLD-AMS-A1", "185.239.69.219", 10818, 10819)]))
        got = panai_nodes.nodes_from_client_config(p)
        self.assertEqual(sorted(got), ["NLD-AMS-A1", "USA-LAX-A1"])
        self.assertEqual(got["USA-LAX-A1"]["socks"], 10828)
        self.assertEqual(got["USA-LAX-A1"]["http"], 10829)
        self.assertEqual(got["USA-LAX-A1"]["ip"], "93.179.112.188")
        self.assertEqual(got["USA-LAX-A1"]["outbound"], "USA-LAX-A1")

    def test_both_tag_cases_coexist_as_in_the_real_config(self):
        """真实配置里两种写法同时存在,必须两种都认。

        register-node.py 生成 socks-usa-iad-a1(小写),早先手工写的是
        socks-USA-LAX-A1(大写)。大小写敏感匹配会让其中**一半**取不到端口、
        整台从清单消失,而配置里明明有它们。

        第一版这条只造了小写一种 —— 把匹配改成敏感之后它照样通过(查找侧仍在
        .lower(),小写自然对得上)。只覆盖了不会出事的那个方向,等于没覆盖。
        """
        cfg = client_config([("USA-LAX-A1", "93.179.112.188", 10828, 10829),
                             ("usa-iad-a1", "45.11.230.84", 10858, 10859)])
        got = panai_nodes.nodes_from_client_config(write(cfg))
        self.assertEqual(sorted(got), ["USA-IAD-A1", "USA-LAX-A1"])
        self.assertEqual(got["USA-IAD-A1"]["socks"], 10858)
        self.assertEqual(got["USA-LAX-A1"]["socks"], 10828)

    def test_outbound_without_dedicated_socks_is_skipped(self):
        """没有专用口就驱动不了,不该摆一个点了没反应的条目。"""
        cfg = client_config([("USA-LAX-A1", "93.179.112.188", 10828, 10829)],
                            extra_outbounds=[{"tag": "NZL-AKL-A1", "protocol": "vless",
                                              "settings": {"vnext": [{"address": "194.5.147.41"}]}}])
        self.assertEqual(sorted(panai_nodes.nodes_from_client_config(write(cfg))),
                         ["USA-LAX-A1"])

    def test_non_node_outbounds_are_ignored(self):
        got = panai_nodes.nodes_from_client_config(
            write(client_config([("USA-LAX-A1", "93.179.112.188", 10828, 10829)])))
        self.assertEqual(sorted(got), ["USA-LAX-A1"])

    def test_legacy_abbreviated_tag_is_ignored(self):
        """proxy-la 这类旧缩写命名早已迁移,不该再被当成节点。"""
        cfg = client_config([("USA-LAX-A1", "93.179.112.188", 10828, 10829)],
                            extra_outbounds=[{"tag": "proxy-la", "protocol": "vless",
                                              "settings": {"vnext": [{"address": "1.2.3.4"}]}}])
        cfg["inbounds"].append({"tag": "socks-proxy-la", "port": 10888, "protocol": "socks"})
        self.assertEqual(sorted(panai_nodes.nodes_from_client_config(write(cfg))),
                         ["USA-LAX-A1"])

    def test_unreadable_config_is_reported_not_swallowed(self):
        """文件曾被设成 600 root-only(2026-08 那次「托盘一直显示旧账号」)。

        判据必须落在「有没有吼出来」,不能只验返回空 —— 静默吞掉异常同样返回空,
        两者返回值一模一样而含义相反:一个是"没有节点",一个是"读不到"。
        第一版只断言 == {},把 except 改成静默 nodes = {} 之后测试照绿。
        """
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            got = panai_nodes.load_nodes(config_path="/nonexistent/xray-client.json")
        self.assertEqual(got, {}, "读不到时不能回落到写死的旧名单")
        self.assertIn("读取", err.getvalue(), "读取失败必须写到 stderr,不能静默")
        self.assertIn("xray-client", err.getvalue(), "报错要指明是哪个文件")

    def test_registry_can_only_override_cosmetics(self):
        """nodes.json 降级为纯显示覆盖:能改名字,不能凭空造出一台节点。"""
        cfg = write(client_config([("USA-LAX-A1", "93.179.112.188", 10828, 10829)]))
        reg = write({"nodes": {"USA-LAX-A1": {"label": "自定义名", "note": "备注"},
                               "JPN-NRT-A1": {"label": "凭空捏造", "ip": "1.2.3.4",
                                              "socks": 10868}}})
        got = panai_nodes.load_nodes(registry_path=reg, config_path=cfg)
        self.assertEqual(sorted(got), ["USA-LAX-A1"], "覆盖档不得新增节点")
        self.assertEqual(got["USA-LAX-A1"]["label"], "自定义名")
        self.assertEqual(got["USA-LAX-A1"]["note"], "备注")
        self.assertEqual(got["USA-LAX-A1"]["ip"], "93.179.112.188",
                         "覆盖档里的 ip 不得生效")


class Labels(unittest.TestCase):
    def test_known_city_gets_chinese_label(self):
        self.assertEqual(panai_nodes.label_for_code("USA-IAD-A1"), "美国 阿什本")
        self.assertEqual(panai_nodes.label_for_code("NZL-AKL-A1"), "新西兰 奥克兰")

    def test_unknown_city_falls_back_to_the_code_not_blank(self):
        """认不出就显示代码本身。回落成空串会让菜单出现一个没有名字的条目。"""
        self.assertEqual(panai_nodes.label_for_code("JPN-NRT-A1"), "JPN-NRT-A1")

    def test_country_is_two_letter_to_match_geoip(self):
        """ip-api 回报的是两位码。原来的回落取 code 前三位,得到 USA/NZL,
        与两位码永远不相等 —— 归属地核对会对每一台都报不符。"""
        self.assertEqual(panai_nodes.country_for_code("USA-IAD-A1"), "US")
        self.assertEqual(panai_nodes.country_for_code("NZL-AKL-A1"), "NZ")

    def test_unknown_country_is_none_not_a_three_letter_code(self):
        self.assertIsNone(panai_nodes.country_for_code("XXX-YYY-A1"))


class NoDuplicateImplementations(unittest.TestCase):
    """三份写死的清单是这次改动要根除的东西,判据必须钉住"只剩一处"。"""

    @staticmethod
    def code_of(rel):
        src = (ROOT / rel).read_text(encoding="utf-8")
        # 剥掉注释再看:这几个文件到处都在讲这些机器,匹配注释等于没查
        return "\n".join(l.split("#", 1)[0] for l in src.splitlines())

    def test_tray_has_no_hardcoded_nodes(self):
        code = self.code_of("src/tray.py")
        for ip in ("104.194.83.102", "185.239.69.219", "194.5.147.41", "45.11.230.84"):
            self.assertNotIn(ip, code, f"tray.py 仍写死节点 IP {ip}")
        self.assertEqual(code.count("93.179.112.188"), 1,
                         "面板地址只该在 PANEL_HOST 常量里出现一次")

    def test_diagnose_has_no_hardcoded_nodes(self):
        code = self.code_of("src/vpn-diagnose.py")
        for ip in ("93.179.112.188", "104.194.83.102", "185.239.69.219",
                   "194.5.147.41", "45.11.230.84",
                   "203.0.113.10", "198.51.100.20"):   # 后两个是脱敏用的假 IP
            self.assertNotIn(ip, code, f"vpn-diagnose.py 仍写死节点 IP {ip}")

    def test_both_delegate_to_the_shared_module(self):
        """不是"看起来像",而是真的调它。各自抄一份正是问题的来源。"""
        for rel in ("src/tray.py", "src/vpn-diagnose.py"):
            code = self.code_of(rel)
            self.assertIn("panai_nodes", code, f"{rel} 必须用共用推导实现")
            self.assertNotIn("def nodes_from_client_config", code,
                             f"{rel} 不得再抄一份推导实现")


if __name__ == "__main__":
    sys.exit(unittest.main())
