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

    def test_unpacks_the_run_tuple(self):
        """panai_admin._run 返回的是 (returncode, stdout) 元组,不是字符串。

        名字看不出来。我第一版把它当字符串直接 .strip(),一跑就 AttributeError ——
        而且是在面板机上对着四台节点跑的时候才会炸。判据落在真实返回形状上。
        """
        class FakeAdm:
            def _run(self, node, cmd, timeout=22):
                return 0, "  deadbeef \n"
        self.assertEqual(self.m.out(FakeAdm(), PLAIN, "x"), (0, "deadbeef"))

    def test_propagates_the_exit_code(self):
        """脚本里每条 nft 都带 2>/dev/null,只看输出会把失败当成功。"""
        class Failing:
            def _run(self, node, cmd, timeout=22):
                return 1, "panai_gate 未建成"
        rc, msg = self.m.out(Failing(), PLAIN, "x")
        self.assertEqual(rc, 1)
        self.assertIn("未建成", msg)

    def test_no_bare_run_calls_outside_the_helper(self):
        src = (ROOT / "scripts/deploy-firewall-persist.py").read_text(encoding="utf-8")
        body = src.split("def out(", 1)[1].split("def render(", 1)[1]   # out() 之后的部分
        self.assertNotIn("_run(", body,
                         "又有地方绕过 out() 直接调 _run —— 元组会再被当成字符串")

    def test_renders_the_same_body_as_the_panel_sends(self):
        s = self.m.render(ADM, PLAIN, NODE4, ())
        self.assertIn("\n".join(ADM.structure_script(PLAIN, NODE4, ())), s)


class DeployMainTests(unittest.TestCase):
    """main() 的判据。

    这一层非补不可:变异测试里"把退出码换成 ok = True"能在只测 out()/render()
    的情况下**活下来** —— 而"取工具的成功信号、不取那件事真的发生了"正是
    本项目的招牌失效式。判据必须落在"恢复脚本跑失败时 main 返回非零"上。
    """

    def setUp(self):
        import json as _json
        import os as _os
        import tempfile
        spec = importlib.util.spec_from_file_location(
            "dfp_main", ROOT / "scripts/deploy-firewall-persist.py")
        self.m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.m)
        self.td = tempfile.TemporaryDirectory(prefix="dfp-")
        self.addCleanup(self.td.cleanup)
        cfg = pathlib.Path(self.td.name) / "config.json"
        cfg.write_text(_json.dumps({"nodes": []}), encoding="utf-8")
        old = _os.environ.get("PANAI_PANEL_CONFIG")
        _os.environ["PANAI_PANEL_CONFIG"] = str(cfg)
        self.addCleanup(lambda: _os.environ.__setitem__("PANAI_PANEL_CONFIG", old)
                        if old else _os.environ.pop("PANAI_PANEL_CONFIG", None))

    def fake_adm(self, run):
        """冒充 panai_admin。structure_script 用真的,别复刻。"""
        mod = type(sys)("panai_admin")
        mod.init = lambda cfg: None
        mod._nodes = lambda: [PLAIN]
        mod._split = ADM._split
        mod.valid_ip = ADM.valid_ip
        mod.structure_script = ADM.structure_script
        mod._run = run
        return mod

    def run_main(self, run, argv):
        old_mod = sys.modules.get("panai_admin")
        sys.modules["panai_admin"] = self.fake_adm(run)
        old_argv = sys.argv
        sys.argv = ["deploy-firewall-persist.py"] + argv
        try:
            return self.m.main()
        finally:
            sys.argv = old_argv
            if old_mod is not None:
                sys.modules["panai_admin"] = old_mod
            else:
                sys.modules.pop("panai_admin", None)

    def digest(self):
        import hashlib
        return hashlib.sha256(
            self.m.render(ADM, PLAIN, ("194.5.147.41",), ()).encode()).hexdigest()

    def runner(self, *, run_rc=0, post_digest=None, enabled="enabled"):
        """构造一个只在**一个**维度上出问题的假节点。

        判据必须逐条隔离。第一版我让 sha256sum 恒返回错摘要,于是"退出码被忽略"
        这个变异照样能让测试变红 —— 红在内容不一致上,主判据根本没被求值。
        这里:装前的 sha256sum 必须不匹配(否则 main 会跳过安装、根本不跑脚本),
        装后的那次才是被测的那个值。
        """
        want = self.digest()
        calls = {"sha": 0}

        def run(node, cmd, timeout=22):
            if "sha256sum" in cmd:
                calls["sha"] += 1
                if calls["sha"] == 1:
                    return 0, "f" * 64                       # 装前:不一致 → 触发安装
                return 0, (want if post_digest is None else post_digest)
            if "is-enabled" in cmd:
                return 0, enabled
            if cmd.startswith("bash /usr/local/sbin/panai-firewall-restore"):
                return run_rc, ("panai_gate 未建成" if run_rc else "")
            return 0, ""
        return run

    def test_restore_script_failing_makes_main_fail(self):
        """只有"脚本跑失败"这一个条件不满足 —— main 仍必须非零。

        其余维度全部设成正常,所以这条只可能红在退出码上。
        """
        self.assertNotEqual(self.run_main(self.runner(run_rc=1), []), 0)

    def test_content_mismatch_makes_main_fail(self):
        """只有"装完内容对不上"这一个条件不满足。

        装完的东西和该装的不一样,却因为命令都返回 0 而报成功 ——
        这正是"工具成功 ≠ 改动落进产物"。
        """
        self.assertNotEqual(
            self.run_main(self.runner(post_digest="a" * 64), []), 0)

    def test_unit_not_enabled_makes_main_fail(self):
        """只有"单元没启用"这一个条件不满足 —— 不自启等于重启后白装。"""
        self.assertNotEqual(self.run_main(self.runner(enabled="disabled"), []), 0)

    def test_everything_ok_makes_main_succeed(self):
        """反向:三条都正常时必须返回 0,否则判据是个永远红的摆设。"""
        self.assertEqual(self.run_main(self.runner(), []), 0)

    def test_old_panel_module_gives_an_actionable_message(self):
        """面板上的 panai_admin 还是旧版时,要说人话而不是抛 AttributeError。

        2026-09-24 实测:部署脚本依赖 structure_script(当天才加的),
        而面板上跑的是旧版 —— 用户拿到的是一串 traceback,看不出该先部署面板。
        """
        old_mod = sys.modules.get("panai_admin")
        fake = self.fake_adm(lambda node, cmd, timeout=22: (0, ""))
        del fake.structure_script                     # 冒充旧版
        sys.modules["panai_admin"] = fake
        old_argv, sys.argv = sys.argv, ["x"]
        try:
            self.assertEqual(self.m.main(), 2)
        finally:
            sys.argv = old_argv
            if old_mod is not None:
                sys.modules["panai_admin"] = old_mod
            else:
                sys.modules.pop("panai_admin", None)

    def test_real_heredoc_write_matches_the_rendered_digest(self):
        """真走一遍 heredoc 写盘:装到磁盘上的字节必须与渲染结果逐字节相同。

        前面几条把 sha256sum 的返回值假造成期望值,于是"写盘时多加一个换行"
        这种缺陷在测试里永远是绿的 —— 2026-09-24 就是这样上线后四台全报
        "内容不一致"。这里用 {"local": True} 让 _run 真的在本机执行 cat <<EOF,
        systemctl/nft 换成 true 桩,只验写盘这一段。
        """
        import os as _os, tempfile, hashlib
        td = tempfile.TemporaryDirectory(prefix="fwwrite-"); self.addCleanup(td.cleanup)
        sd, ud = _os.path.join(td.name, "restore"), _os.path.join(td.name, "unit")
        bindir = _os.path.join(td.name, "bin"); _os.makedirs(bindir)
        # 只桩 systemctl 与 nft。**不能桩 bash** —— _run 本身就是 bash -c,
        # 桩掉它整段 heredoc 都不会执行(第一版就这么把自己骗了)。
        for stub in ("systemctl", "nft"):
            pth = _os.path.join(bindir, stub)
            body = "#!/bin/sh\n"
            if stub == "systemctl":
                body += 'case "$*" in *is-enabled*) echo enabled;; esac\nexit 0\n'
            else:
                body += "exit 0\n"
            with open(pth, "w") as fh: fh.write(body)
            _os.chmod(pth, 0o755)
        env = {"PANAI_FW_SCRIPT_DST": sd, "PANAI_FW_UNIT_DST": ud,
               "PATH": bindir + ":" + _os.environ["PATH"]}
        saved = {k: _os.environ.get(k) for k in env}
        _os.environ.update(env)
        self.addCleanup(lambda: [_os.environ.__setitem__(k, v) if v is not None
                                 else _os.environ.pop(k, None) for k, v in saved.items()])
        # 重新加载模块,让 SCRIPT_DST/UNIT_DST 读到覆盖值
        spec = importlib.util.spec_from_file_location(
            "dfp_write", ROOT / "scripts/deploy-firewall-persist.py")
        m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
        real_run = ADM._run
        fake = self.fake_adm(lambda node, cmd, timeout=22: real_run(dict(node, local=True), cmd, timeout))
        fake.CFG = {}
        old_mod = sys.modules.get("panai_admin"); sys.modules["panai_admin"] = fake
        old_argv, sys.argv = sys.argv, ["x"]
        try:
            rc = m.main()
        finally:
            sys.argv = old_argv
            if old_mod is not None: sys.modules["panai_admin"] = old_mod
            else: sys.modules.pop("panai_admin", None)
        want = m.render(ADM, PLAIN, ("194.5.147.41",), ())
        got = open(sd, encoding="utf-8").read()
        self.assertEqual(got, want, f"写盘多/少了 {len(got) - len(want)} 字节")
        self.assertEqual(rc, 0)
        self.assertTrue(open(ud, encoding="utf-8").read().endswith("\n"))

    def test_empty_node_list_aborts(self):
        """节点清单为空时下发,会把四台的 node4 清空 —— 必须中止,不是照发。"""
        mod_run = lambda node, cmd, timeout=22: (0, "")
        old_mod = sys.modules.get("panai_admin")
        fake = self.fake_adm(mod_run)
        fake._nodes = lambda: []
        sys.modules["panai_admin"] = fake
        old_argv, sys.argv = sys.argv, ["x"]
        try:
            self.assertEqual(self.m.main(), 2)
        finally:
            sys.argv = old_argv
            if old_mod is not None:
                sys.modules["panai_admin"] = old_mod
            else:
                sys.modules.pop("panai_admin", None)


if __name__ == "__main__":
    unittest.main()
