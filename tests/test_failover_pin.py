import importlib.util
import pathlib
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
