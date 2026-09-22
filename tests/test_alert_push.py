import importlib.util
import json
import pathlib
import tempfile
import unittest
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("panai_alert", ROOT / "panel-api/panai_alert.py")
A = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(A)


def _event(**kw):
    e = {"type": "network_violation", "uuid": "u1", "name": "开发专用-002", "msg": "m",
         "ips": [], "key": "k", "ts": 0, "severity": "high", "label": "非授权网络登录",
         "at": ["ou_admin"], "dm": ["ou_admin"]}
    e.update(kw)
    return e


class PushDedupTests(unittest.TestCase):
    """路由主群与 dm 指向同一个私聊时,同一条告警不能发两遍(2026-09-22 16:11:06 实测重复)。"""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        d = pathlib.Path(self.tmp.name)
        (d / "roster.json").write_text("{}", encoding="utf-8")
        A.init({"roster": str(d / "roster.json"),
                "alerts": {"feishu": {"app_id": "x", "app_secret": "y", "chat_id": "oc_p2p_admin"}}})
        self.dir = d

    def test_without_cache_route_and_dm_both_sent(self):
        with patch.object(A, "_send_feishu", return_value=True) as grp, \
             patch.object(A, "_send_feishu_dm", return_value=True) as dm:
            ch = A._push_event(_event())
        self.assertEqual(ch, ["feishu", "feishu-dm"])
        grp.assert_called_once()
        dm.assert_called_once_with(unittest.mock.ANY, "ou_admin")

    def test_dm_skipped_when_route_already_hit_that_private_chat(self):
        (self.dir / A.P2P_CACHE).write_text(json.dumps({"ou_admin": "oc_p2p_admin"}), encoding="utf-8")
        with patch.object(A, "_send_feishu", return_value=True), \
             patch.object(A, "_send_feishu_dm", return_value=True) as dm:
            ch = A._push_event(_event())
        self.assertEqual(ch, ["feishu", "feishu-dm-dedup"])
        dm.assert_not_called()

    def test_dm_still_sent_when_route_is_a_real_group(self):
        (self.dir / A.P2P_CACHE).write_text(json.dumps({"ou_admin": "oc_other_p2p"}), encoding="utf-8")
        with patch.object(A, "_send_feishu", return_value=True), \
             patch.object(A, "_send_feishu_dm", return_value=True) as dm:
            ch = A._push_event(_event())
        self.assertEqual(ch, ["feishu", "feishu-dm"])
        dm.assert_called_once()

    def test_dm_send_learns_private_chat_id_from_receipt(self):
        with patch.object(A, "_feishu_token", return_value="tok"), \
             patch.object(A, "_http_json", return_value={"code": 0, "data": {"chat_id": "oc_learned"}}):
            ok = A._send_feishu_dm(_event(), "ou_admin")
        self.assertTrue(ok)
        cache = json.loads((self.dir / A.P2P_CACHE).read_text(encoding="utf-8"))
        self.assertEqual(cache, {"ou_admin": "oc_learned"})

    def test_failed_dm_learns_nothing(self):
        with patch.object(A, "_feishu_token", return_value="tok"), \
             patch.object(A, "_http_json", return_value={"code": 99, "data": {"chat_id": "oc_x"}}):
            ok = A._send_feishu_dm(_event(), "ou_admin")
        self.assertFalse(ok)
        self.assertFalse((self.dir / A.P2P_CACHE).exists())


class SelfTestSampleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        d = pathlib.Path(self.tmp.name)
        (d / "roster.json").write_text(json.dumps({"u9": {"name": "开发专用-002"}}), encoding="utf-8")
        (d / "sub-audit.json").write_text(json.dumps({"events": [
            {"uuid": "u9", "ts": 1790051971, "app": "V2RayTun", "os": "Windows",
             "app_version": None, "os_version": None}]}), encoding="utf-8")
        A.init({"roster": str(d / "roster.json"), "alerts": {}})

    def test_sample_line_uses_real_renderer_without_version_note(self):
        line = A._sample_device_line()
        self.assertIn("账号「开发专用-002」", line)
        self.assertIn("V2RayTun · Windows(", line)
        self.assertNotIn("不上报系统版本", line)

    def test_sample_line_is_empty_without_audit(self):
        (pathlib.Path(self.tmp.name) / "sub-audit.json").unlink()
        self.assertEqual(A._sample_device_line(), "")


if __name__ == "__main__":
    unittest.main()
