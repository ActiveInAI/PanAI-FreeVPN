import importlib.util
import json
import pathlib
import tempfile
import unittest
from unittest.mock import patch


ROOT = pathlib.Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "quota_failover", ROOT / "server/standby/quota-failover.py"
)
FAILOVER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(FAILOVER)

CHAIN = ["USA-LAX-A1", "USA-IAD-A1"]


class PersistentPinTests(unittest.TestCase):
    def test_healthy_pin_survives_and_is_eligible_for_restore(self):
        with patch.object(FAILOVER, "clear_pin") as clear:
            got = FAILOVER.validate_pin("USA-IAD-A1", CHAIN, {"USA-IAD-A1": True})
        self.assertEqual(got, ("USA-IAD-A1", True))
        clear.assert_not_called()

    def test_pin_for_retired_node_is_released(self):
        with patch.object(FAILOVER, "clear_pin") as clear:
            got = FAILOVER.validate_pin("USA-LAX-A2", CHAIN, {"USA-LAX-A2": True})
        self.assertEqual(got, (None, False))
        clear.assert_called_once()
        self.assertIn("不在当前节点链条", clear.call_args.args[0])

    def test_no_pin(self):
        self.assertEqual(FAILOVER.validate_pin(None, CHAIN, {}), (None, False))

    def test_single_probe_failure_keeps_pin_but_blocks_restore(self):
        """2026-09-23 12:08:ipify 一次抖动就清掉了用户钉的 IAD。阈值 3 时一次失败只保留不补回。"""
        with patch.object(FAILOVER, "clear_pin") as clear, patch.object(FAILOVER, "log"):
            got = FAILOVER.validate_pin("USA-IAD-A1", CHAIN, {"USA-IAD-A1": False},
                                        fails={}, max_fail=3)
        self.assertEqual(got, ("USA-IAD-A1", False))
        clear.assert_not_called()

    def test_pin_released_when_consecutive_failures_reach_threshold(self):
        with patch.object(FAILOVER, "clear_pin") as clear, patch.object(FAILOVER, "log"):
            got = FAILOVER.validate_pin("USA-IAD-A1", CHAIN, {"USA-IAD-A1": False},
                                        fails={"USA-IAD-A1": 2}, max_fail=3)
        self.assertEqual(got, (None, False))
        clear.assert_called_once()
        self.assertIn("连续 3 次", clear.call_args.args[0])

    def test_failure_just_below_threshold_still_keeps_pin(self):
        with patch.object(FAILOVER, "clear_pin") as clear, patch.object(FAILOVER, "log"):
            got = FAILOVER.validate_pin("USA-IAD-A1", CHAIN, {"USA-IAD-A1": False},
                                        fails={"USA-IAD-A1": 1}, max_fail=3)
        self.assertEqual(got, ("USA-IAD-A1", False))
        clear.assert_not_called()

    def test_default_threshold_is_one_for_backward_compatibility(self):
        with patch.object(FAILOVER, "clear_pin") as clear, patch.object(FAILOVER, "log"):
            got = FAILOVER.validate_pin("USA-IAD-A1", CHAIN, {"USA-IAD-A1": False})
        self.assertEqual(got, (None, False))
        clear.assert_called_once()


class PinFileTests(unittest.TestCase):
    """上面那些用例全都 patch 掉了 clear_pin,验的是"有没有调它"。

    可是钉住是靠文件存在与否表达的:clear_pin 只写日志、不落盘,上面七条照样全绿,
    而守护下一轮又会把同一个死节点补回来 —— 每分钟切两次、飞书刷两条。
    判据必须落在"文件真的没了"上,所以这一组不 mock,用真实临时文件跑。
    """

    def setUp(self):
        self.td = tempfile.TemporaryDirectory(prefix="pin-")
        self.addCleanup(self.td.cleanup)
        self.pin = pathlib.Path(self.td.name) / "pinned-node.json"
        ctx = patch.object(FAILOVER, "PIN_PATH", str(self.pin))
        ctx.start()
        self.addCleanup(ctx.stop)

    def write(self, code):
        self.pin.write_text(json.dumps({"node": code}), encoding="utf-8")

    def test_clear_pin_actually_removes_the_file(self):
        self.write("USA-IAD-A1")
        with patch.object(FAILOVER, "log"):
            self.assertTrue(FAILOVER.clear_pin("测试"))
        self.assertFalse(self.pin.exists(), "clear_pin 返回 True 但文件还在")

    def test_clear_pin_is_idempotent(self):
        with patch.object(FAILOVER, "log"):
            self.assertTrue(FAILOVER.clear_pin("本来就没有"))

    def test_read_pin_roundtrip(self):
        self.write("NZL-AKL-A1")
        self.assertEqual(FAILOVER.read_pin(), "NZL-AKL-A1")

    def test_pin_file_gone_after_threshold_reached(self):
        """端到端:达到阈值后,磁盘上那份钉住必须真的消失。"""
        self.write("USA-IAD-A1")
        with patch.object(FAILOVER, "log"):
            got = FAILOVER.validate_pin("USA-IAD-A1", CHAIN, {"USA-IAD-A1": False},
                                        fails={"USA-IAD-A1": 2}, max_fail=3)
        self.assertEqual(got, (None, False))
        self.assertFalse(self.pin.exists())
        self.assertIsNone(FAILOVER.read_pin())

    def test_pin_file_survives_a_single_blip(self):
        """反向:一次抖动之后文件必须还在,否则就是 09-23 那次回归。"""
        self.write("USA-IAD-A1")
        with patch.object(FAILOVER, "log"):
            got = FAILOVER.validate_pin("USA-IAD-A1", CHAIN, {"USA-IAD-A1": False},
                                        fails={}, max_fail=3)
        self.assertEqual(got, ("USA-IAD-A1", False))
        self.assertEqual(FAILOVER.read_pin(), "USA-IAD-A1")


class DescribeUnitTests(unittest.TestCase):
    def test_labels_follow_vendor_consoles_both_gb(self):
        """搬瓦工按 1024 进制、Kuroit 按十进制,但两家控制台都标 GB —— 标签与控制台一致。"""
        kiwi = {"used_gib": 91.2, "plan_gib": 2000, "pct": 4.56, "suspended": False, "unit": "GB"}
        vn = {"used_gib": 113.4, "plan_gib": 5120, "pct": 2.21, "suspended": False, "unit": "GB"}
        self.assertEqual(FAILOVER.describe("USA-LAX-A1", kiwi, True), "USA-LAX-A1:91/2000 GB · 4.6% · 出口通")
        self.assertEqual(FAILOVER.describe("USA-IAD-A1", vn, False), "USA-IAD-A1:113/5120 GB · 2.2% · 出口不通")

    def test_legacy_quota_without_unit_defaults_to_gb(self):
        q = {"used_gib": 1, "plan_gib": 10, "pct": 10.0, "suspended": False}
        self.assertIn("1/10 GB", FAILOVER.describe("X", q, True))

    def test_kiwivm_usage_carries_unit(self):
        payload = {"plan_monthly_data": 2000 * FAILOVER.GIB, "data_counter": 100 * FAILOVER.GIB,
                   "monthly_data_multiplier": 1, "suspended": False}

        class R:
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def read(self): import json; return json.dumps(payload).encode()
        with patch.object(FAILOVER.urllib.request, "urlopen", return_value=R()), \
             patch.object(FAILOVER.json, "load", return_value=payload):
            got = FAILOVER.kiwivm_usage({"veid": "1", "api_key": "k"})
        self.assertEqual(got["unit"], "GB")
        self.assertAlmostEqual(got["plan_gib"], 2000)     # 2000×1024³ 字节 → 与控制台"2000 GB"一致


if __name__ == "__main__":
    unittest.main()
