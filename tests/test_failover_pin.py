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


class PersistentPinTests(unittest.TestCase):
    def test_unreachable_pin_is_released_before_runtime_restore(self):
        """失效 pin 不能先被补回，否则守护每分钟都会把它切回来。"""
        with patch.object(FAILOVER, "clear_pin") as clear:
            got = FAILOVER.validate_pin(
                "USA-IAD-A1",
                ["USA-LAX-A1", "USA-IAD-A1"],
                {"USA-IAD-A1": False},
            )
        self.assertIsNone(got)
        clear.assert_called_once()
        self.assertIn("出口探测失败", clear.call_args.args[0])

    def test_healthy_pin_survives_and_is_eligible_for_restore(self):
        with patch.object(FAILOVER, "clear_pin") as clear:
            got = FAILOVER.validate_pin(
                "USA-IAD-A1",
                ["USA-LAX-A1", "USA-IAD-A1"],
                {"USA-IAD-A1": True},
            )
        self.assertEqual(got, "USA-IAD-A1")
        clear.assert_not_called()

    def test_pin_for_retired_node_is_released(self):
        with patch.object(FAILOVER, "clear_pin") as clear:
            got = FAILOVER.validate_pin(
                "USA-LAX-A2",
                ["USA-LAX-A1", "USA-IAD-A1"],
                {"USA-IAD-A1": True},
            )
        self.assertIsNone(got)
        clear.assert_called_once()
        self.assertIn("不在当前节点链条", clear.call_args.args[0])


if __name__ == "__main__":
    unittest.main()
