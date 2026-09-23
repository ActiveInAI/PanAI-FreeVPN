import importlib.util
import json
import pathlib
import time
import unittest
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("quota_failover", ROOT / "server/standby/quota-failover.py")
F = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(F)


def _t(y, m, d):
    return time.struct_time((y, m, d, 12, 0, 0, 0, 1, -1))


def _day(y, m, d, gb):
    return {"date": {"year": y, "month": m, "day": d}, "rx": int(gb * 1e9 / 2), "tx": int(gb * 1e9 / 2)}


class CycleStartTests(unittest.TestCase):
    def test_after_cycle_day_in_same_month(self):
        self.assertEqual(F.cycle_start(16, _t(2026, 9, 23)), (2026, 9, 16))

    def test_on_cycle_day_starts_today(self):
        self.assertEqual(F.cycle_start(16, _t(2026, 9, 16)), (2026, 9, 16))

    def test_before_cycle_day_uses_previous_month(self):
        self.assertEqual(F.cycle_start(3, _t(2026, 9, 2)), (2026, 8, 3))

    def test_january_rolls_back_a_year(self):
        self.assertEqual(F.cycle_start(16, _t(2026, 1, 5)), (2025, 12, 16))

    def test_cycle_day_beyond_month_length_clamps(self):
        self.assertEqual(F.cycle_start(31, _t(2026, 3, 5)), (2026, 2, 28))


class VnstatCycleTests(unittest.TestCase):
    NODE = {"provider": "kuroit", "vnstat": {"host": "45.11.230.84", "iface": "ens3",
                                             "quota_gb": 5120, "ssh_key": "/k", "cycle_day": 16}}

    def _run(self, node, payload, today=_t(2026, 9, 23)):
        calls = []

        def fake_run(cmd, **kw):
            calls.append(cmd)
            return type("R", (), {"stdout": json.dumps(payload), "returncode": 0})()
        with patch.object(F.subprocess, "run", side_effect=fake_run), \
             patch.object(F, "_today", return_value=today), patch.object(F, "log"):
            return F.vnstat_usage(node), calls[0]

    def test_sums_only_days_in_current_cycle(self):
        payload = {"interfaces": [{"traffic": {"day": [
            _day(2026, 9, 10, 100), _day(2026, 9, 15, 100),   # 上一计费期,不算
            _day(2026, 9, 16, 30), _day(2026, 9, 22, 40), _day(2026, 9, 23, 43)]}}]}
        got, cmd = self._run(self.NODE, payload)
        self.assertIn("vnstat -i ens3 --json d", cmd[-1])
        self.assertAlmostEqual(got["used_gib"], 113.0, places=6)
        self.assertAlmostEqual(got["pct"], 113.0 / 5120 * 100, places=6)
        self.assertEqual(got["plan_gib"], 5120)

    def test_early_month_reads_back_into_previous_month(self):
        # 9 月 2 日、结算日 3 号:计费期 8-03 起,8 月的天也要算进去 —— 旧口径只看 9 月会几乎归零
        node = {"vnstat": dict(self.NODE["vnstat"], cycle_day=3)}
        payload = {"interfaces": [{"traffic": {"day": [
            _day(2026, 8, 2, 500), _day(2026, 8, 3, 100), _day(2026, 8, 20, 100),
            _day(2026, 9, 1, 10), _day(2026, 9, 2, 5)]}}]}
        got, _ = self._run(node, payload, today=_t(2026, 9, 2))
        self.assertAlmostEqual(got["used_gib"], 215.0, places=6)

    def test_baseline_applies_only_to_matching_cycle_period(self):
        payload = {"interfaces": [{"traffic": {"day": [_day(2026, 9, 20, 10)]}}]}
        node = {"vnstat": dict(self.NODE["vnstat"], baseline_gb=50, baseline_period="2026-09-16")}
        got, _ = self._run(node, payload)
        self.assertAlmostEqual(got["used_gib"], 60.0, places=6)
        node = {"vnstat": dict(self.NODE["vnstat"], baseline_gb=50, baseline_period="2026-08-16")}
        got, _ = self._run(node, payload)
        self.assertAlmostEqual(got["used_gib"], 10.0, places=6)

    def test_without_cycle_day_keeps_calendar_month_reading(self):
        node = {"vnstat": {"host": "h", "iface": "ens3", "quota_gb": 3072, "ssh_key": "/k"}}
        payload = {"interfaces": [{"traffic": {"month": [
            {"date": {"year": 2026, "month": 8}, "rx": int(1e9), "tx": int(1e9)},
            {"date": {"year": 2026, "month": 9}, "rx": int(2e9), "tx": int(1e9)}]}}]}
        got, cmd = self._run(node, payload)
        self.assertIn("--json m", cmd[-1])
        self.assertAlmostEqual(got["used_gib"], 3.0, places=6)

    def test_missing_host_or_quota_is_unknown(self):
        self.assertIsNone(F.vnstat_usage({"vnstat": {"iface": "ens3", "cycle_day": 16}}))


if __name__ == "__main__":
    unittest.main()
