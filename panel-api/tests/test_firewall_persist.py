"""nft 防护的"结构那一半"必须能脱离面板独立恢复。

2026-09-24 审计发现的结构性风险:整套 nft 设施(表/链/集合 + 节点互访隔离)
只活在内核里,重建全靠面板每轮 sync_all 经 SSH 推过来。两个后果:
  ① 节点重启后有一段裸奔窗口(一个采集周期,默认 25 秒),期间节点互访 443 不被拦;
  ② 面板跑在 LAX 上 —— LAX 整机挂掉时,另外三台重启就没人补。

修法是把这一半抽成 structure_script,既给面板用,也渲染成节点本地的
开机恢复脚本(panai-firewall-restore.service)。判据因此有两类:
  · **边界**:结构脚本里**不能**含黑名单/限速的元素操作 —— 那些变化频繁,
    用本地快照恢复会把过期的封禁重新装回去;
  · **同源**:firewall_pass 必须复用同一个函数,不能是另抄一份
    (抄一份的话,改坏生产而测试照绿 —— 本项目栽过)。
"""
import importlib.util
import pathlib
import sys
import unittest
import unittest.mock

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "panel-api"))     # panai_admin 依赖同目录的 node_policy
SPEC = importlib.util.spec_from_file_location("panai_admin", ROOT / "panel-api/panai_admin.py")
ADM = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ADM)

NODE4 = ("93.179.112.188", "194.5.147.41")
PLAIN = {"code": "NZL-AKL-A1", "address": "194.5.147.41"}
WEB = {"code": "USA-LAX-A1", "address": "93.179.112.188", "web_host": True}


def joined(node, node4=NODE4, node6=()):
    return "\n".join(ADM.structure_script(node, node4, node6))


class StructureScriptTests(unittest.TestCase):
    def test_builds_the_table_when_missing(self):
        s = joined(PLAIN)
        self.assertIn("nft list table inet panai_gate >/dev/null 2>&1 || nft -f -", s)
        self.assertIn("chain throttle_in", s)
        self.assertIn("chain throttle_out", s)

    def test_populates_node_isolation_set(self):
        s = joined(PLAIN)
        self.assertIn("nft flush set inet panai_gate node4", s)
        self.assertIn("nft add element inet panai_gate node4 "
                      "{ 93.179.112.188, 194.5.147.41 }", s)

    def test_web_host_drops_the_kernel_node_rules(self):
        """web_host 由 nginx stream 层按来源:SNI 执行同一策略,内核那两条要删掉。"""
        self.assertIn("nft delete rule inet panai_gate node_in handle", joined(WEB))

    def test_plain_node_keeps_the_kernel_node_rules(self):
        self.assertNotIn("delete rule inet panai_gate node_in", joined(PLAIN))

    def test_carries_no_blocklist_or_throttle_elements(self):
        """边界:这份会被当成本地快照在开机时重放,**不能**带封禁/限速名单。

        带上就意味着:一台机器重启后把几小时前的封禁原样装回去,
        而那些账号可能早就解封了 —— 没有任何人会收到通知。
        """
        s = joined(PLAIN)
        for forbidden in ("add element inet panai_gate block4",
                          "add element inet panai_gate block6",
                          "add element inet panai_gate throttle4",
                          "add element inet panai_gate throttle6",
                          "add element inet panai_gate slow4",
                          "add element inet panai_gate slow6"):
            self.assertNotIn(forbidden, s, f"结构脚本里混进了易变名单:{forbidden}")

    def test_never_flushes_the_whole_ruleset(self):
        """节点上还跑着 docker(NLD 有 headscale/caddy),flush ruleset 会打掉容器网络。"""
        self.assertNotIn("flush ruleset", joined(PLAIN))
        self.assertNotIn("flush ruleset", joined(WEB))


class SingleImplementationTests(unittest.TestCase):
    """firewall_pass 必须复用 structure_script,而不是各写一份。

    ⚠ firewall_pass **不是纯函数**:它把脚本 _run 到节点上并返回流量字典。
    直接调它就是在改生产 —— 2026-09-24 我就这么干了一次,用测试里的假名单
    (1.2.3.4 之类)把四台的 node4 冲成 2 个元素,NLD 与 IAD 一度不在
    节点互访拦截名单里,靠面板下一轮 sync_all(25 秒)才补回来。
    所以这里必须 mock 掉 _run,并用 {"local": True} 走本机分支。
    纯函数 structure_script 不受此限,上面那组可以直接调。
    """

    def capture(self, node):
        """拿到 firewall_pass 真正下发的那段脚本,不执行任何东西。"""
        cmds = []
        old = getattr(ADM, "CFG", {})
        self.addCleanup(setattr, ADM, "CFG", old)
        ADM.CFG = {}
        with unittest.mock.patch.object(
                ADM, "_run",
                side_effect=lambda n, c, timeout=15: cmds.append(c) or (0, "")):
            ADM.firewall_pass(dict(node, local=True), ("1.2.3.4",), (),
                              ("5.6.7.8",), (), NODE4, (), ("9.9.9.9",), ())
        self.assertTrue(cmds, "_run 没被调用 —— 说明没拦住,可能打到真节点了")
        return cmds[0]

    def test_firewall_pass_starts_with_the_same_structure(self):
        for node in (PLAIN, WEB):
            with self.subTest(node=node["code"]):
                st = "\n".join(ADM.structure_script(dict(node, local=True), NODE4, ()))
                self.assertTrue(self.capture(node).startswith(st),
                                "firewall_pass 不再复用 structure_script —— "
                                "两份实现会各自漂移")

    def test_firewall_pass_still_carries_the_volatile_lists(self):
        """抽离结构之后,面板下发的那一半不能跟着丢。"""
        s = self.capture(PLAIN)
        self.assertIn("nft add element inet panai_gate block4 { 1.2.3.4 }", s)
        self.assertIn("nft add element inet panai_gate throttle4 { 5.6.7.8 }", s)
        self.assertIn("nft add element inet panai_gate slow4 { 9.9.9.9 }", s)


class RenderedRestoreScriptTests(unittest.TestCase):
    """scripts/deploy-firewall-persist.py 渲染出的节点脚本。"""

    def setUp(self):
        spec = importlib.util.spec_from_file_location(
            "dfp", ROOT / "scripts/deploy-firewall-persist.py")
        self.m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.m)

    def test_verifies_itself_instead_of_trusting_exit_codes(self):
        """脚本里每条 nft 都带 2>/dev/null —— 不自己验一次,失败会被吞成成功。"""
        s = self.m.render(ADM, PLAIN, NODE4, ())
        self.assertIn("nft list table inet panai_gate >/dev/null 2>&1 || "
                      "{ echo 'panai_gate 未建成' >&2; exit 1; }", s)
        self.assertIn("throttle_in 缺失", s)

    def test_is_a_runnable_script(self):
        s = self.m.render(ADM, PLAIN, NODE4, ())
        self.assertTrue(s.startswith("#!/bin/bash\n"))
        self.assertIn("set -u", s)

    def test_renders_the_same_body_as_the_panel_sends(self):
        s = self.m.render(ADM, PLAIN, NODE4, ())
        self.assertIn("\n".join(ADM.structure_script(PLAIN, NODE4, ())), s)


if __name__ == "__main__":
    unittest.main()
