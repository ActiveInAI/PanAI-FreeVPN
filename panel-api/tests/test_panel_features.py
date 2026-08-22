import copy
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from urllib.parse import parse_qs, urlparse


ROOT = Path(__file__).resolve().parents[2]
PANEL_API = ROOT / "panel-api"
sys.path.insert(0, str(PANEL_API))

import panai_admin  # noqa: E402
import panai_alert  # noqa: E402
import panai_conn  # noqa: E402


def load_panel_api():
    spec = importlib.util.spec_from_file_location(
        "panai_panel_api_under_test", PANEL_API / "panai-panel-api.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


panel_api = load_panel_api()


def node(code, address):
    return {
        "code": code,
        "label": code,
        "address": address,
        "port": 443,
        "sni": "example.com",
        "pbk": "public-key-placeholder",
        "sid": "0123456789abcdef",
        "fp": "chrome",
        "encryption": "mlkem768x25519plus.native.0rtt.placeholder",
        "local": code == "NLD-AMS-A1",
    }


class PanelApiTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        base = Path(self.tmp.name)
        self.original_cfg = panel_api.CFG
        self.original_flow = panel_api.CLIENT_FLOW
        self.addCleanup(setattr, panel_api, "CFG", self.original_cfg)
        self.addCleanup(setattr, panel_api, "CLIENT_FLOW", self.original_flow)
        panel_api.CLIENT_FLOW = "xtls-rprx-vision"
        panel_api.CFG = {
            "roster": str(base / "state" / "roster.json"),
            "sub_dir": str(base / "subs"),
            "sub_base": "https://sub.example.invalid",
            "sub_peers": [],
            "nodes": [
                node("NLD-AMS-A1", "192.0.2.10"),
                node("USA-LAX-A1", "192.0.2.11"),
                node("NZL-AKL-A1", "192.0.2.12"),
            ],
            "roles": {
                "limited": ["NLD-AMS-A1"],
                "business": ["USA-LAX-A1", "NLD-AMS-A1", "NZL-AKL-A1"],
            },
            "default_role": "business",
        }

    def test_vless_link_includes_flow_and_role_is_strict_allowlist(self):
        allowed = panel_api.ordered_nodes_for_role("limited")
        self.assertEqual([item["code"] for item in allowed], ["NLD-AMS-A1"])
        link = panel_api.vless_link_for(
            "00000000-0000-4000-8000-000000000001", "device", allowed[0])
        query = parse_qs(urlparse(link).query)
        self.assertEqual(query["flow"], ["xtls-rprx-vision"])
        self.assertEqual(query["encryption"], [allowed[0]["encryption"]])

    def test_xray_config_has_real_least_ping_contract(self):
        cfg = panel_api.xray_client_config(
            "00000000-0000-4000-8000-000000000001",
            {"role": "business", "name": "device"},
        )
        proxies = [item for item in cfg["outbounds"] if item["tag"].startswith("proxy-")]
        self.assertEqual(len(proxies), 3)
        self.assertEqual(proxies[0]["settings"]["flow"], "xtls-rprx-vision")
        self.assertEqual(cfg["routing"]["balancers"][0]["strategy"]["type"], "leastPing")
        self.assertEqual(cfg["observatory"]["subjectSelector"], ["proxy-"])

    def test_write_and_rotate_subscription_manage_both_formats(self):
        uid = "00000000-0000-4000-8000-000000000001"
        old = "u0000000000000001"
        meta = {"name": "device", "role": "business", "subid": old, "enable": True}
        panel_api.save_roster({uid: meta})
        report = panel_api.write_sub(uid, meta)
        self.assertEqual(report, {"targets": 1, "failures": []})
        self.assertTrue((Path(panel_api.CFG["sub_dir"]) / old).is_file())
        self.assertTrue((Path(panel_api.CFG["sub_dir"]) / f"{old}.json").is_file())

        result = panel_api.rotate_sub(uid)
        self.assertTrue(result["sync"]["old_revoked"])
        self.assertFalse((Path(panel_api.CFG["sub_dir"]) / old).exists())
        self.assertFalse((Path(panel_api.CFG["sub_dir"]) / f"{old}.json").exists())
        self.assertTrue((Path(panel_api.CFG["sub_dir"]) / result["subid"]).is_file())
        roster = panel_api.load_roster()
        self.assertEqual(roster[uid]["subid"], result["subid"])

    def test_invalid_max_ips_has_no_node_side_effect(self):
        calls = []
        with mock.patch.object(panel_api, "_sync_user_to_nodes",
                               side_effect=lambda uid, op: calls.append((uid, op)) or 3):
            with self.assertRaisesRegex(ValueError, "max_ips"):
                panel_api.add_user({"name": "device", "max_ips": "not-a-number"})
        self.assertEqual(calls, [])


class ConnectionAuditTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.original_cfg = panai_conn.CFG
        self.addCleanup(setattr, panai_conn, "CFG", self.original_cfg)
        panai_conn.CFG = {"roster": str(Path(self.tmp.name) / "roster.json")}

    def test_nginx_ingest_records_json_audit_without_polluting_blocked_history(self):
        uid = "00000000-0000-4000-8000-000000000001"
        mapping = {"uabcd": {uid}}
        history, audit = {}, []
        ok = ('198.51.100.8 - - [21/Aug/2026:12:00:00 +0800] '
              '"GET /uabcd.json HTTP/1.1" 200 123 "-" "v2rayN/7.21.3"')
        blocked = ('198.51.100.9 - - [21/Aug/2026:12:01:00 +0800] '
                   '"GET /uabcd HTTP/1.1" 404 0 "-" "Mozilla/5.0"')
        added, blocked_added = panai_conn._ingest_nginx(
            ok + "\n" + blocked, mapping, history, "NLD-AMS-A1", audit)
        self.assertEqual((added, blocked_added), (2, 1))
        self.assertEqual(audit[0]["fmt"], "xray-config")
        self.assertEqual(set(history[uid]["ips"]), {"198.51.100.8"})

    def test_bindings_flag_country_change_and_non_client(self):
        uid = "00000000-0000-4000-8000-000000000001"
        Path(panai_conn.CFG["roster"]).write_text(
            json.dumps({uid: {"name": "device", "owner": "owner"}}), encoding="utf-8")
        panai_conn._save("geo-cache.json", {
            "198.51.100.8": {"cc": "NL", "country": "Netherlands", "city": "Amsterdam"},
            "198.51.100.9": {"cc": "US", "country": "United States", "city": "Los Angeles"},
        })
        panai_conn._save("sub-audit.json", {"total": 3, "blocked_total": 1, "events": [
            {"ts": 1, "sub": "hidden", "uuid": uid, "ip": "198.51.100.8",
             "ua": "v2rayN", "app": "v2rayN", "os": "Windows", "kind": "client",
             "node": "NL", "status": 200, "fmt": "vless-links", "blocked": False},
            {"ts": 2, "sub": "hidden", "uuid": uid, "ip": "198.51.100.9",
             "ua": "v2rayN", "app": "v2rayN", "os": "Windows", "kind": "client",
             "node": "US", "status": 200, "fmt": "vless-links", "blocked": False},
            {"ts": 3, "sub": "hidden", "uuid": uid, "ip": "198.51.100.9",
             "ua": "browser", "app": "browser", "os": None, "kind": "browser",
             "node": "US", "status": 404, "fmt": "vless-links", "blocked": True},
        ]})
        bindings = panai_conn.sub_bindings_view()["bindings"]
        self.assertEqual(bindings[0]["worst"], "high")
        self.assertEqual(bindings[0]["violation_count"], 2)
        view = panai_conn.sub_audit_view()
        self.assertEqual(view["total"], 3)
        self.assertTrue(view["events"][0]["violations"])


class AdminAndAlertTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def test_kick_client_preserves_flow(self):
        path = Path(self.tmp.name) / "xray.json"
        uid = "00000000-0000-4000-8000-000000000001"
        path.write_text(json.dumps({"inbounds": [{"tag": "vless-in", "settings": {
            "clients": [{"id": uid, "email": uid, "level": 0, "flow": "xtls-rprx-vision"}]
        }}]}), encoding="utf-8")
        old = panai_admin.CFG
        self.addCleanup(setattr, panai_admin, "CFG", old)
        panai_admin.CFG = {"xray_config": str(path), "inbound_tag": "vless-in"}
        self.assertEqual(panai_admin._client_for_kick(uid)["flow"], "xtls-rprx-vision")

    def test_geo_message_only_claims_block_when_block_actually_happened(self):
        uid = "00000000-0000-4000-8000-000000000001"
        ip = "198.51.100.8"
        old = panai_alert.CFG
        self.addCleanup(setattr, panai_alert, "CFG", old)
        panai_alert.CFG = {"roster": str(Path(self.tmp.name) / "roster.json")}
        online = {uid: {"ips": {ip: {"last": 1}}}}
        roster = {uid: {"name": "device", "allow_cities": ["Amsterdam"],
                        "allow_enforce": True}}
        events = panai_alert.detect(online, {}, {ip: {}}, roster, auto_blocked=[])
        geo_events = [event for event in events if event["type"] == "geo_anomaly"]
        self.assertIn("仅告警未封", geo_events[0]["msg"])
        events = panai_alert.detect(online, {}, {ip: {}}, roster, auto_blocked=[ip])
        geo_events = [event for event in events if event["type"] == "geo_anomaly"]
        self.assertIn("已封禁", geo_events[0]["msg"])

    def test_per_type_cooldown_keeps_defaults(self):
        old = panai_alert.CFG
        self.addCleanup(setattr, panai_alert, "CFG", old)
        panai_alert.CFG = {
            "roster": str(Path(self.tmp.name) / "roster.json"),
            "alerts": {"cooldown_by_type": {"new_ip": 10}},
        }
        cfg = panai_alert._acfg()
        self.assertEqual(cfg["cooldown_by_type"]["new_ip"], 10)
        self.assertEqual(cfg["cooldown_by_type"]["geo_anomaly"], 3600)


class StaticSafetyTests(unittest.TestCase):
    def test_owner_group_rendering_uses_map_and_safe_action_ids(self):
        source = (PANEL_API / "dashboard" / "conn.html").read_text(encoding="utf-8")
        self.assertIn("const groups=new Map()", source)
        self.assertIn("stopOwnerById", source)
        self.assertNotIn("stopOwner('${esc(k)}')", source)


if __name__ == "__main__":
    unittest.main()
