"""自检必须能在 spark02 以外的机器上跑。

2026-09-24 的决令:笔记本(192.168.1.102,WSL2,用户 arch-gpt--notebook001)要具备
与 spark02 同等的运维能力。可 scripts/selftest.py 把 HOME 写死成 /home/insome ——
在笔记本上四个节点**全红**:`-i /home/insome/.ssh/id_ed25519` 读不到,
`UserKnownHostsFile` 也指向不存在的路径,连 host key 校验都一并失败。
现场看到的是 "not accessible: No such file or directory" + "Host key verification
failed",像是四台节点同时出了问题,实际上是判据自己跑错了机器。

判据落在"**真 import 之后** HOME 等于当前用户的家目录"上:
  · 不是"源码里有没有 expanduser" —— 注释里有、写在无效分支里,都照样满足
  · 也不是 ast.parse 说语法通过 —— 刚踩过:改完少一个 `import os`,
    语法完全合法,一执行就 NameError。只有真执行一遍才算数。
"""
import importlib.util
import os
import pathlib
import unittest
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parents[1]
SELFTEST = ROOT / "scripts/selftest.py"


@unittest.skipUnless(SELFTEST.exists(), f"{SELFTEST} 不存在")
class SelftestPortabilityTests(unittest.TestCase):
    def load(self):
        spec = importlib.util.spec_from_file_location("selftest_mod", SELFTEST)
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)        # 真执行:缺 import 之类的问题在这里暴露
        return m

    def test_module_actually_executes(self):
        """先证明它 import 得动 —— 语法通过不等于跑得起来。"""
        self.assertTrue(hasattr(self.load(), "HOME"))

    def test_home_follows_current_user(self):
        self.assertEqual(self.load().HOME, os.path.expanduser("~"))

    def test_server_release_and_client_minimum_are_independent(self):
        module = self.load()
        self.assertEqual(module.TARGET_XRAY, "26.11.9")
        self.assertEqual(module.PQ_MIN_CLIENT, (26, 3, 27))
        for path in ("docs/DEPLOYMENT.md", "THIRD-PARTY-NOTICES.md", "THIRD_PARTY_NOTICES.md"):
            with self.subTest(path=path):
                self.assertIn(f"/releases/tag/v{module.TARGET_XRAY}", (ROOT / path).read_text())

    def test_ops_guide_only_reports_versions_observed_across_the_fleet(self):
        spec = importlib.util.spec_from_file_location("ops_doc", ROOT / "scripts/gen-ops-doc.py")
        guide = importlib.util.module_from_spec(spec)
        with patch.dict("sys.modules", {"qrcode": object()}):
            spec.loader.exec_module(guide)
        nodes = [{"code": "a"}, {"code": "b"}]
        servers = {"a": {"xray": "1.2.3"}, "b": {"xray": "1.2.3"}}
        self.assertEqual(guide.xray_version_summary(nodes, servers), "1.2.3")
        servers["b"]["xray"] = "1.2.4"
        self.assertEqual(guide.xray_version_summary(nodes, servers), "版本不一致（1.2.3、1.2.4）")
        del servers["b"]
        self.assertEqual(guide.xray_version_summary(nodes, servers), "未核验")
        self.assertEqual(guide.xray_version_summary([], {}), "未核验")

    def test_home_is_not_a_hardcoded_operator_path(self):
        """换个用户跑也必须指向那个用户的家目录,而不是某台机器上的固定路径。"""
        m = self.load()
        self.assertFalse(m.HOME.startswith("/home/insome") and
                         os.path.expanduser("~") != "/home/insome",
                         "HOME 没跟着当前用户走")

    def test_source_carries_no_operator_home_literal(self):
        src = SELFTEST.read_text(encoding="utf-8")
        code = "\n".join(line.split("#")[0] for line in src.splitlines())  # 先剥注释
        self.assertNotIn('"/home/insome"', code,
                         "自检里仍写死了某台机器的家目录,换台机器就全红")
        self.assertNotIn("'/home/insome'", code)


if __name__ == "__main__":
    unittest.main()
