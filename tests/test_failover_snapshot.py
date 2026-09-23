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

LINES = ["USA-LAX-A1:98/2000 GB · 4.9% · 出口通", "USA-IAD-A1:115/5120 GB · 2.3% · 出口通"]


def _t(h, day=23):
    return time.struct_time((2026, 9, day, h, 10, 0, 2, 266, -1))


class DailySnapshotTests(unittest.TestCase):
    def _run(self, cfg, state, now, pinned=None):
        with patch.object(F, "feishu") as fs, patch.object(F, "log"), patch.object(F, "DRY_RUN", False):
            sent = F.maybe_daily_snapshot(cfg, state, {"app_id": "x"}, LINES, "USA-IAD-A1", pinned, now=now)
        return sent, fs

    def test_sends_once_after_hour_and_records_date(self):
        state = {}
        sent, fs = self._run({}, state, _t(9), pinned="USA-IAD-A1")
        self.assertTrue(sent)
        self.assertEqual(state["last_snapshot_date"], "2026-09-23")
        text = fs.call_args.args[1]
        self.assertIn("每日巡检快照 2026-09-23", text)
        for line in LINES:
            self.assertIn(line, text)
        self.assertIn("当前出口 USA-IAD-A1（托盘钉住,守护尊重）", text)

    def test_not_before_hour(self):
        sent, fs = self._run({}, {}, _t(8))
        self.assertFalse(sent)
        fs.assert_not_called()

    def test_not_twice_same_day_but_again_next_day(self):
        state = {"last_snapshot_date": "2026-09-23"}
        sent, fs = self._run({}, state, _t(15))
        self.assertFalse(sent); fs.assert_not_called()
        sent, fs = self._run({}, state, _t(9, day=24))
        self.assertTrue(sent)
        self.assertEqual(state["last_snapshot_date"], "2026-09-24")

    def test_custom_hour_and_disable(self):
        sent, _ = self._run({"daily_snapshot": {"hour": 20}}, {}, _t(19))
        self.assertFalse(sent)
        sent, _ = self._run({"daily_snapshot": {"hour": 20}}, {}, _t(20))
        self.assertTrue(sent)
        sent, fs = self._run({"daily_snapshot": False}, {}, _t(12))
        self.assertFalse(sent); fs.assert_not_called()
        sent, fs = self._run({"daily_snapshot": {"enabled": False}}, {}, _t(12))
        self.assertFalse(sent); fs.assert_not_called()

    def test_unpinned_exit_has_no_pin_note(self):
        sent, fs = self._run({}, {}, _t(9), pinned=None)
        self.assertTrue(sent)
        self.assertNotIn("托盘钉住", fs.call_args.args[1])

    def test_dry_run_sends_nothing_and_records_nothing(self):
        state = {}
        with patch.object(F, "feishu") as fs, patch.object(F, "log"), patch.object(F, "DRY_RUN", True):
            sent = F.maybe_daily_snapshot({}, state, {"app_id": "x"}, LINES, "USA-IAD-A1", now=_t(9))
        self.assertFalse(sent); fs.assert_not_called(); self.assertEqual(state, {})


class HostLabelTests(unittest.TestCase):
    def _send(self, conf):
        seen = {}

        class Resp:
            def read(self): return b"{}"

        def fake_urlopen(req, timeout=0):
            body = json.loads(req.data.decode())
            if "receive_id" in body:
                seen["text"] = json.loads(body["content"])["text"]
                return Resp()
            class Tok:
                def read(self): return b'{"tenant_access_token": "t"}'
            return Tok()
        with patch.object(F.urllib.request, "urlopen", side_effect=fake_urlopen):
            F.feishu(conf, "🔵 出口回归 USA-LAX-A1")
        return seen.get("text")

    def test_label_prefixes_message(self):
        conf = {"app_id": "a", "app_secret": "s", "chat_id": "oc_x", "host_label": "[笔记本]"}
        self.assertEqual(self._send(conf), "[笔记本] 🔵 出口回归 USA-LAX-A1")

    def test_no_label_keeps_message(self):
        conf = {"app_id": "a", "app_secret": "s", "chat_id": "oc_x"}
        self.assertEqual(self._send(conf), "🔵 出口回归 USA-LAX-A1")

    def test_switch_script_is_env_configurable(self):
        self.assertEqual(F.SWITCH_SCRIPT, "/home/insome/.local/share/panai-freevpn/switch-node.py")
        with patch.dict(F.os.environ, {"FAILOVER_SWITCH_SCRIPT": "/tmp/x.py"}):
            SPEC.loader.exec_module(F)
            self.assertEqual(F.SWITCH_SCRIPT, "/tmp/x.py")
        SPEC.loader.exec_module(F)


if __name__ == "__main__":
    unittest.main()
