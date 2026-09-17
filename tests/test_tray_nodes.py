"""托盘节点清单:从本机 xray-client 配置推导。

2026-09-17 加 USA-IAD-A1 时暴露的问题 —— 清单原本是「tray.py 里写死三台 +
nodes.json 覆盖档」,每加一台要手工补两处,漏补的那台在托盘里根本不存在,
而面板、订阅、内核里它都好好的。
"""
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_tray_head():
    """只执行 tray.py 里 class 之前的部分,避开 gi/GTK 依赖。"""
    src = (ROOT / "src" / "tray.py").read_text(encoding="utf-8")
    head = src.split("\nclass ", 1)[0]
    # 无桌面环境下 gi 不可用,只摘掉 gi 本身。
    # 注意首行是 `import gi, os, signal, ... warnings, ...` —— 整行删掉会把
    # 同一行的其它导入一起带走,报的却是 "name 'warnings' is not defined",
    # 看起来像 tray.py 缺导入。只替换 "gi, " 这一段。
    out = []
    for line in head.splitlines():
        if line.startswith("import gi,"):
            line = line.replace("import gi,", "import", 1)
        elif line.strip().startswith(("gi.require_version", "from gi.repository")):
            continue
        out.append(line)
    head = "\n".join(out)
    ns = {"__file__": str(ROOT / "src" / "tray.py"), "__name__": "trayhead"}
    exec(compile(head, "tray-head", "exec"), ns)
    return ns


TRAY = load_tray_head()


def client_config(entries, extra_inbounds=(), extra_outbounds=()):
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
    inbounds.extend(extra_inbounds)
    outbounds.extend(extra_outbounds)
    outbounds += [{"tag": "direct", "protocol": "freedom"},
                  {"tag": "block", "protocol": "blackhole"}]
    return {"inbounds": inbounds, "outbounds": outbounds}


def write(cfg):
    fd, path = tempfile.mkstemp(suffix=".json")
    Path(path).write_text(json.dumps(cfg, ensure_ascii=False), encoding="utf-8")
    return Path(path)


class DeriveFromClientConfig(unittest.TestCase):
    def test_every_vless_outbound_with_a_socks_port_becomes_a_node(self):
        p = write(client_config([("USA-LAX-A1", "93.179.112.188", 10828, 10829),
                                 ("NLD-AMS-A1", "185.239.69.219", 10818, 10819)]))
        got = TRAY["nodes_from_client_config"](p)
        self.assertEqual(sorted(got), ["NLD-AMS-A1", "USA-LAX-A1"])
        self.assertEqual(got["USA-LAX-A1"]["socks"], 10828)
        self.assertEqual(got["USA-LAX-A1"]["http"], 10829)
        self.assertEqual(got["USA-LAX-A1"]["ip"], "93.179.112.188")

    def test_both_tag_cases_coexist_as_in_the_real_config(self):
        """真实配置里两种写法同时存在,必须两种都认。

        register-node.py 生成 socks-usa-iad-a1(小写),早先手工写的是
        socks-USA-LAX-A1(大写)。大小写敏感匹配会让其中**一半**节点取不到端口、
        整台从菜单消失,而配置里明明有它们。

        第一版这条测试只造了小写那一种 —— 于是把匹配改成大小写敏感之后它照样
        通过(查找侧仍在 .lower(),小写自然对得上)。判据只覆盖一个方向,
        等于没覆盖那个会出事的方向。
        """
        cfg = client_config([("USA-LAX-A1", "93.179.112.188", 10828, 10829),
                             ("usa-iad-a1", "45.11.230.84", 10858, 10859)])
        got = TRAY["nodes_from_client_config"](write(cfg))
        self.assertEqual(sorted(got), ["USA-IAD-A1", "USA-LAX-A1"],
                         "大写与小写 tag 必须同时认出")
        self.assertEqual(got["USA-IAD-A1"]["socks"], 10858)
        self.assertEqual(got["USA-LAX-A1"]["socks"], 10828)

    def test_outbound_without_dedicated_socks_is_skipped(self):
        """没有专用口就驱动不了,不该在菜单里摆一个点了没反应的条目。"""
        cfg = client_config([("USA-LAX-A1", "93.179.112.188", 10828, 10829)])
        cfg["outbounds"].insert(0, {"tag": "NZL-AKL-A1", "protocol": "vless",
                                    "settings": {"vnext": [{"address": "194.5.147.41"}]}})
        got = TRAY["nodes_from_client_config"](write(cfg))
        self.assertEqual(sorted(got), ["USA-LAX-A1"])

    def test_non_node_outbounds_are_ignored(self):
        p = write(client_config([("USA-LAX-A1", "93.179.112.188", 10828, 10829)]))
        got = TRAY["nodes_from_client_config"](p)
        self.assertNotIn("DIRECT", got)
        self.assertNotIn("BLOCK", got)

    def test_bad_node_code_is_ignored(self):
        cfg = client_config([("USA-LAX-A1", "93.179.112.188", 10828, 10829)])
        cfg["inbounds"].append({"tag": "socks-proxy-la", "port": 10888, "protocol": "socks"})
        cfg["outbounds"].insert(0, {"tag": "proxy-la", "protocol": "vless",
                                    "settings": {"vnext": [{"address": "1.2.3.4"}]}})
        got = TRAY["nodes_from_client_config"](write(cfg))
        self.assertEqual(sorted(got), ["USA-LAX-A1"])

    def test_unreadable_config_is_reported_not_swallowed(self):
        """文件曾被设成 600 root-only(2026-08 那次「托盘一直显示旧账号」)。

        判据必须落在「有没有吼出来」,不能只验返回空 —— 静默吞掉异常同样返回空,
        两者在返回值上一模一样,而含义相反:一个是"没有节点",一个是"读不到"。
        第一版只断言 == {},把 except 改成静默 `nodes = {}` 之后测试照绿。
        """
        import contextlib
        import io
        orig = TRAY["CLIENT_CONFIG"]
        TRAY["CLIENT_CONFIG"] = Path("/nonexistent/xray-client.json")
        err = io.StringIO()
        try:
            with contextlib.redirect_stderr(err):
                got = TRAY["load_nodes"]()
        finally:
            TRAY["CLIENT_CONFIG"] = orig
        self.assertEqual(got, {}, "读不到时不能回落到写死的旧名单")
        self.assertIn("读取", err.getvalue(), "读取失败必须写到 stderr,不能静默")
        self.assertIn("xray-client", err.getvalue(), "报错要指明是哪个文件")

    def test_no_hardcoded_node_list_remains(self):
        """锁住"不再写死节点" —— 这才是这次改动要守的东西。

        两点讲究:
        · 判据剥掉注释再看。文件里到处都在讲这几台机器,匹配注释等于没查。
        · 面板宿主机 PANEL_HOST 是**另一个概念**,允许出现一次(常量定义处)。
          第一版判据把它也一并禁掉,于是"引用面板"被当成"写死节点清单" ——
          判据比目标宽,红的不是要查的那件事。
        """
        src = (ROOT / "src" / "tray.py").read_text(encoding="utf-8")
        code_only = "\n".join(l.split("#", 1)[0] for l in src.splitlines())
        for ip in ("104.194.83.102", "185.239.69.219", "194.5.147.41", "45.11.230.84"):
            self.assertNotIn(ip, code_only, f"代码里仍写死了节点 IP {ip}")
        self.assertEqual(code_only.count("93.179.112.188"), 1,
                         "面板地址只该在 PANEL_HOST 常量里出现一次")
        self.assertIn('PANEL_HOST = "93.179.112.188"', code_only)


class LabelFallback(unittest.TestCase):
    def test_known_city_gets_chinese_label(self):
        self.assertEqual(TRAY["label_for_code"]("USA-IAD-A1"), "美国 阿什本")
        self.assertEqual(TRAY["label_for_code"]("NZL-AKL-A1"), "新西兰 奥克兰")

    def test_unknown_city_falls_back_to_the_code_not_blank(self):
        """认不出的城市显示代码本身。回落成空字符串会让菜单出现一个没有名字的条目。"""
        self.assertEqual(TRAY["label_for_code"]("JPN-NRT-A1"), "JPN-NRT-A1")


if __name__ == "__main__":
    sys.exit(unittest.main())
