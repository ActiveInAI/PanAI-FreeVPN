import importlib.util
import pathlib
import sys
import unittest
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "panel-api"))
SPEC = importlib.util.spec_from_file_location("panai_conn", ROOT / "panel-api/panai_conn.py")
C = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(C)
import panai_alert  # noqa: E402  (panel-api 已加入 sys.path)


class SubLeakMessageTests(unittest.TestCase):
    """sub_leak 告警正文必须以账号名开头(2026-09-23 那条只有境外 IP,收件人不知道是谁)。"""

    def _run(self, name="开发专用-006"):
        binding = {"u1": {"violations": [{
            "ts": 100, "ip": "43.202.90.214", "cc": "KR", "app": "Streisand",
            "reasons": [{"level": "high", "text": "异地拉取:KR(基线 CN/SG)"}]}]}}
        audit = {"last_alert_scan": 0}
        sent = []
        with patch.object(C, "_load_roster", return_value={"u1": {"name": name}}), \
             patch.object(C, "_save"), \
             patch.object(panai_alert, "_own_node_ips", return_value=set()), \
             patch.object(panai_alert, "dispatch", side_effect=lambda evs: sent.extend(evs) or len(evs)):
            n = C._alert_sub_violations(binding, audit)
        return n, sent

    def test_message_starts_with_account_name(self):
        n, sent = self._run()
        self.assertEqual(n, 1)
        self.assertEqual(sent[0]["type"], "sub_leak")
        self.assertEqual(sent[0]["name"], "开发专用-006")
        self.assertTrue(sent[0]["msg"].startswith("账号「开发专用-006」订阅疑似外泄:异地拉取:KR(基线 CN/SG);来源 43.202.90.214"),
                        sent[0]["msg"])

    def test_unknown_account_falls_back_to_uuid_prefix(self):
        binding = {"deadbeef-0000": {"violations": [{
            "ts": 100, "ip": "1.2.3.4", "cc": "KR", "app": "x",
            "reasons": [{"level": "high", "text": "t"}]}]}}
        sent = []
        with patch.object(C, "_load_roster", return_value={}), patch.object(C, "_save"), \
             patch.object(panai_alert, "_own_node_ips", return_value=set()), \
             patch.object(panai_alert, "dispatch", side_effect=lambda evs: sent.extend(evs) or len(evs)):
            C._alert_sub_violations(binding, {"last_alert_scan": 0})
        self.assertTrue(sent[0]["msg"].startswith("账号「deadbeef」"))


if __name__ == "__main__":
    unittest.main()
