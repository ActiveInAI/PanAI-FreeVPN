import copy
import datetime
import importlib.util
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import threading
import unittest
import warnings
from contextlib import ExitStack
from pathlib import Path
from unittest import mock
from urllib.parse import parse_qs, urlparse


ROOT = Path(__file__).resolve().parents[2]
PANEL_API = ROOT / "panel-api"
sys.path.insert(0, str(PANEL_API))

import panai_admin  # noqa: E402
import panai_alert  # noqa: E402
import panai_conn
import panai_geo  # noqa: E402
import panai_ha_state  # noqa: E402
import panai_identity  # noqa: E402
import panai_locfix  # noqa: E402
import panai_node_quota  # noqa: E402


def load_panel_api():
    spec = importlib.util.spec_from_file_location(
        "panai_panel_api_under_test", PANEL_API / "panai-panel-api.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    # Importing the panel normally loads the host configuration and reconciles HA.
    with (tempfile.TemporaryDirectory() as tmp,
          mock.patch.dict(os.environ, PANAI_PANEL_CONFIG=str(Path(tmp) / "config.json")),
          mock.patch.object(panai_ha_state, "POLICY", Path(tmp) / "ha-state-policy.json")):
        spec.loader.exec_module(module)
    return module


panel_api = load_panel_api()


def load_vpn_mode():
    spec = importlib.util.spec_from_file_location(
        "vpn_mode_under_test", ROOT / "src" / "vpn-mode.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


vpn_mode = load_vpn_mode()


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
        "local": code == "USA-IAD-A1",
    }


class PanelApiTests(unittest.TestCase):
    def test_quality_is_ready_without_visiting_kernel_first(self):
        handler = mock.Mock()
        handler._admin.return_value = {"mode": "admin"}
        handler._path.return_value = "/admin/network_quality/"
        with mock.patch.object(panel_api, "panai_kernel") as kernel:
            panel_api.H.do_GET.__wrapped__(handler)
            self.assertEqual(kernel.mock_calls[:2], [
                mock.call.init(panel_api.CFG), mock.call.quality_view()])
            handler._send.assert_called_once_with(200, kernel.quality_view.return_value)

    def test_kiwi_period_and_directional_usage(self):
        reset = int(datetime.datetime(2027, 1, 20, tzinfo=datetime.timezone.utc).timestamp())
        begin = reset - 31 * 86400
        provider = mock.Mock()
        provider._call.return_value = {"data": [
            {"timestamp": t, "network_in_bytes": 10**9, "network_out_bytes": 2 * 10**9}
            for t in (begin - 300, begin + 300, begin + 600, begin + 900)]}
        result = panel_api._kiwi_cycle(provider, reset, begin + 910)
        self.assertEqual(result["cycle_start"], "2026-12-20")
        self.assertEqual(result["next_cycle"], "2027-01-20")
        self.assertEqual((result["rx_gb"], result["tx_gb"]), (3, 6))
        provider._call.assert_called_once_with("getRawUsageStats")
        self.assertNotIn("rx_gb", panel_api._kiwi_cycle(provider, reset, begin + 9000))

    def test_kiwi_optional_detail_failure(self):
        provider = mock.Mock()
        provider._call.side_effect = RuntimeError("private detail")
        self.assertEqual(panel_api._kiwi_cycle(provider, None, 0), {})
        provider._call.assert_not_called()
        reset = int(datetime.datetime(2028, 3, 31, tzinfo=datetime.timezone.utc).timestamp())
        result = panel_api._kiwi_cycle(provider, reset, reset - 60)
        self.assertEqual(result, {"cycle_start": "2028-02-29", "next_cycle": "2028-03-31"})
        self.assertEqual(panel_api._kiwi_cycle(provider, reset, reset + 1), {})

    def test_node_traffic_probes_run_in_parallel_and_preserve_order(self):
        nodes=[{'code':str(i),'address':'192.0.2.'+str(i+1)} for i in range(4)]
        barrier=threading.Barrier(4)
        def probe(n):
            barrier.wait(timeout=2)
            return {'used_gb':1,'quota_gb':10,'remaining_gb':9}
        with mock.patch.object(panel_api,'_TRAFFIC_CACHE',{'ts':0,'data':[]}), \
                mock.patch.object(panel_api,'all_nodes',return_value=nodes), \
                mock.patch.object(panel_api,'_vnstat_traffic',side_effect=probe):
            rows=panel_api.node_traffic()
        self.assertEqual([r['code'] for r in rows],['0','1','2','3'])
        self.assertTrue(all(r['source']=='vnstat' for r in rows))

    def test_empty_online_snapshot_is_cached_without_fleet_queries(self):
        with mock.patch.object(panai_conn,'_ONLINE',{'ts':time.time(),'data':{}}), \
                mock.patch.object(panai_conn,'_online_ips_one_node') as fleet:
            for _ in range(20):self.assertEqual(panai_conn.online_ip_map(),{})
        fleet.assert_not_called()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        base = Path(self.tmp.name)
        self.original_cfg = panel_api.CFG
        self.addCleanup(setattr, panel_api, "CFG", self.original_cfg)
        panel_api.CFG = {
            "roster": str(base / "state" / "roster.json"),
            "sub_dir": str(base / "subs"),
            "sub_base": "https://sub.example.invalid",
            "state_dir": str(base / "state"),
            "sub_peers": [],
            "nodes": [
                node("USA-IAD-A1", "192.0.2.10"),
                node("USA-LAX-A1", "192.0.2.11"),
                node("NZL-AKL-A1", "192.0.2.12"),
            ],
            "roles": {
                "limited": ["USA-IAD-A1"],
                "business": ["USA-LAX-A1", "USA-IAD-A1", "NZL-AKL-A1"],
            },
            "default_role": "business",
        }

    def test_vless_link_carries_reality_params_and_no_vision_flow(self):
        """链接必须带 REALITY + 后量子 encryption,且**不带** flow。

        原测试断言 flow=xtls-rprx-vision。用户 2026-08-21 决定「暂不推」
        XTLS Vision,链接里不再有 flow —— 这条断言反过来守:哪天有人把
        Vision 悄悄加回来,这里会红。
        """
        allowed = panel_api.ordered_nodes_for_role("business")
        link = panel_api.vless_link_for(
            "00000000-0000-4000-8000-000000000001", "device", allowed[0])
        query = parse_qs(urlparse(link).query)
        self.assertNotIn("flow", query, "XTLS Vision 暂不推,链接里不该出现 flow")
        self.assertEqual(query["encryption"], [allowed[0]["encryption"]])
        self.assertEqual(query["security"], ["reality"])
        for key in ("sni", "pbk", "sid", "fp"):
            self.assertTrue(query.get(key), f"REALITY 参数缺 {key}")

    def test_role_decides_order_not_admission(self):
        """角色只决定节点**顺序**,不再是准入白名单。

        原测试断言 role=limited 只拿到一个节点。现行策略是"四个出口对所有
        账号开放",准入与发布由 roster_scope / 账号白名单决定,roles 退化成
        排序提示 —— 把它继续当白名单读,会得出"某些账号连不上某节点"的错误结论。
        """
        first = panel_api.ordered_nodes_for_role("limited")
        self.assertEqual(first[0]["code"], "USA-IAD-A1", "角色的首节点应排第一")
        self.assertEqual(len(first), 3, "角色不再裁剪节点集合")
        biz = panel_api.ordered_nodes_for_role("business")
        self.assertEqual(biz[0]["code"], "USA-LAX-A1")
        self.assertEqual({n["code"] for n in biz}, {n["code"] for n in first})

    def test_xray_config_has_real_least_ping_contract(self):
        """完整配置订阅必须真的含 observatory + leastPing,而不只是多列几个出口。"""
        import panai_xray_sub
        ordered = panel_api.ordered_nodes_for_role("business")
        cfg = json.loads(panai_xray_sub.xray_config_for(
            "00000000-0000-4000-8000-000000000001", "device", ordered))
        codes = [n["code"] for n in ordered]
        outs = [x for x in cfg["outbounds"] if x["tag"] in codes]
        self.assertEqual(len(outs), 3)
        self.assertNotIn("flow", outs[0]["settings"]["vnext"][0]["users"][0],
                         "XTLS Vision 暂不推,出口不该带 flow")
        bal = cfg["routing"]["balancers"][0]
        self.assertEqual(bal["strategy"]["type"], "leastPing")
        # 节点码之间没有公共前缀,所以选择器必须逐个列出 ——
        # 写成前缀匹配会在改节点码那天静默漏掉一个出口。
        self.assertEqual(sorted(cfg["observatory"]["subjectSelector"]), sorted(codes))
        self.assertEqual(sorted(bal["selector"]), sorted(codes))
        node_ips = sorted(n["address"] for n in ordered)
        self.assertIn({"type": "field", "ip": node_ips, "outboundTag": "direct"},
                      cfg["routing"]["rules"],
                      "节点端点必须直连，不能被当前节点再次代理")

    def test_write_and_rotate_subscription_manage_both_formats(self):
        """换发必须两种格式一起管:漏掉 .json 会留下一个仍然可用的旧凭据。"""
        uid = "00000000-0000-4000-8000-000000000001"
        old = "u0000000000000001"
        meta = {"name": "device", "role": "business", "subid": old, "enable": True}
        panel_api.save_roster({uid: meta})
        panel_api.write_sub(uid, meta)
        self.assertTrue((Path(panel_api.CFG["sub_dir"]) / old).is_file())
        self.assertTrue((Path(panel_api.CFG["sub_dir"]) / f"{old}.json").is_file())

        result = panel_api.rotate_sub(uid)
        self.assertTrue(result["sync"]["old_revoked"])
        self.assertFalse((Path(panel_api.CFG["sub_dir"]) / old).exists())
        self.assertFalse((Path(panel_api.CFG["sub_dir"]) / f"{old}.json").exists())
        self.assertTrue((Path(panel_api.CFG["sub_dir"]) / result["subid"]).is_file())
        self.assertEqual(panel_api.load_roster()[uid]["subid"], result["subid"])

    def test_invalid_max_ips_has_no_node_side_effect(self):
        """非法输入必须在下发节点**之前**失败,且报错要说清是哪个字段。

        先建号再失败会留下"节点上有、名册里没有"的幽灵账号。
        """
        calls = []
        with mock.patch.object(panel_api, "_sync_user_to_nodes",
                               side_effect=lambda uid, op, meta=None:
                               calls.append((uid, op)) or (3, 3)):
            with self.assertRaisesRegex(ValueError, "max_ips"):
                panel_api.add_user({"name": "device", "max_ips": "not-a-number"})
        self.assertEqual(calls, [])


class ConnectionAuditTests(unittest.TestCase):
    def test_shared_private_active_source_avoids_ip_quota_throttle(self):
        limits = {"198.51.100.10": {"tier": "soft"},
                  "198.51.100.11": {"tier": "soft"}}
        with mock.patch.object(panai_conn, "private_active_ips", return_value={"198.51.100.10"}), \
                mock.patch.object(panai_conn, "recordable_ips", return_value=set()), \
                mock.patch.object(panai_admin, "load_throttle", return_value=limits), \
                mock.patch.object(panai_admin, "load_blocklist", return_value={}), \
                mock.patch.object(panai_admin, "_nodes", return_value=[{"code": "node", "address": "192.0.2.1"}]), \
                mock.patch.object(panai_admin, "firewall_pass", return_value={}) as firewall, \
                mock.patch.object(panai_admin, "_save"), \
                mock.patch.object(panai_admin, "_accumulate"):
            panai_admin.sync_all()
        self.assertEqual(firewall.call_args.args[3], ["198.51.100.11"])
        self.assertIn("198.51.100.10", limits, "account policy must remain stored")

    def test_tencent_cloud_display_keeps_classification_and_cached_source(self):
        value = {"isp_short": "TENCENT-NET-AP Shenzhen Tencent Computer Systems Company Limited",
                 "net_type": "datacenter", "net_label": "云主机/主机商"}
        result = panai_conn._geo_display({"test-source": value})["test-source"]
        self.assertEqual(result["isp_short"], "腾讯云")
        self.assertEqual(result["net_type"], "datacenter")
        self.assertTrue(value["isp_short"].startswith("TENCENT-NET-AP"))

    def test_ip_meter_requires_known_public_owner_without_deleting_shared_history(self):
        roster = {"private": {"name": "首席专用-001"}, "public": {"name": "ordinary"}}
        history = {"private": {"ips": {"private-only": {}, "shared": {}}},
                   "public": {"ips": {"shared": {}, "public-only": {}}},
                   "unknown": {"ips": {"unknown-ip": {}}}}
        cfg = {"no_traffic_record_groups": ["首席专用"]}
        with mock.patch.object(panai_conn, "CFG", cfg), \
                mock.patch.object(panai_conn, "_load_roster", return_value=roster), \
                mock.patch.object(panai_conn, "_load", return_value=history), \
                mock.patch.object(panai_conn, "_PUBLIC_ACCOUNT_IPS", set()):
            self.assertEqual(panai_conn.recordable_ips(), {"shared", "public-only"})
        self.assertIn("shared", history["public"]["ips"])

    def test_private_accounts_are_filtered_before_ingest_and_panel_listing(self):
        roster = {"private": {"name": "首席专用-001"}, "ordinary": {"name": "ordinary"}}
        cfg = {"no_traffic_record_groups": ["首席专用"], "panel_hidden_groups": ["首席专用"]}
        history, audit = {}, {"events": []}
        with mock.patch.object(panai_conn, "CFG", cfg), \
                mock.patch.object(panai_conn, "_load_roster", return_value=roster):
            panai_conn._ingest_xray('2026/10/07 12:00:00 from 198.51.100.8:443 accepted tcp:example.com:443 email: private', 'node', history)
            panai_conn._ingest_nginx('198.51.100.8 - - [07/Oct/2026:12:00:00 +0800] "GET /uprivate HTTP/1.1" 200 1 "-" "v2rayN"',
                                    {"uprivate": {"private"}}, history, audit=audit)
        self.assertEqual(history, {})
        self.assertEqual(audit["events"], [])
        with mock.patch.object(panel_api, "CFG", cfg), \
                mock.patch.object(panel_api, "load_roster", return_value=roster), \
                mock.patch.object(panel_api, "xray_load", return_value={}), \
                mock.patch.object(panel_api, "xray_clients", return_value=[{"id": u} for u in roster]), \
                mock.patch.object(panel_api, "online_map", return_value={}), \
                mock.patch.object(panel_api, "to_api_user", side_effect=lambda uid, meta, online=None: {"uuid": uid}):
            self.assertEqual(panel_api.list_users(), [{"uuid": "ordinary"}])

    def test_private_account_events_never_dispatch_or_persist(self):
        event = {"uuid": "private", "name": "首席专用-001", "type": "new_ip", "key": "fixture"}
        with mock.patch.object(panai_alert, "CFG", {"no_traffic_record_groups": ["首席专用"]}), \
                mock.patch.object(panai_alert, "_load", side_effect=lambda name, default: default), \
                mock.patch.object(panai_alert, "_save") as save, \
                mock.patch.object(panai_alert, "_push_event") as push:
            self.assertEqual(panai_alert.dispatch([event]), 0)
        push.assert_not_called()
        self.assertTrue(all('private' not in json.dumps(c.args[1]) for c in save.call_args_list))

    def test_panel_statistics_exclusion_preserves_management_account(self):
        for name in ("CTO专用-001", "全栈专用-001", "架构专用-001"):
            meta = {"name": name, "enable": True}
            user = panel_api.to_api_user("test-user", meta)
            self.assertTrue(user["exclude_from_panel_statistics"])
            self.assertTrue(user["enable"])
        self.assertFalse(panai_conn.excluded_from_panel_statistics({"name": "总经理专用-001"}))
        self.assertFalse(panai_conn.excluded_from_panel_statistics({"name": "CTO专用-001-copy"}))

    def test_traffic_statistics_excludes_only_exclusive_account_ips(self):
        stores = {
            "ip-traffic-total.json": {"exclusive": {"up": 10}, "shared": {"up": 20},
                                      "unknown": {"up": 30}},
            "ip-traffic-daily.json": {"2026-10-07": {"exclusive": {"up": 10},
                                      "shared": {"up": 20}, "unknown": {"up": 30}}},
            "conn-history.json": {"skip": {"ips": {"exclusive": {}, "shared": {}}},
                                  "keep": {"ips": {"shared": {}}}},
        }
        roster = {"skip": {"name": "CTO专用-001"}, "keep": {"name": "ordinary"}}
        with mock.patch.object(panai_conn, "_load", side_effect=lambda name, default:
                               stores.get(name, default)), \
                mock.patch.object(panai_conn, "_load_roster", return_value=roster), \
                mock.patch.object(panai_conn, "_server_users", return_value=roster):
            report = panai_conn.traffic_report()
        self.assertEqual([u["uuid"] for u in report["per_user"]], ["keep"])
        self.assertEqual({x["ip"] for x in report["top_ips"]}, {"shared", "unknown"})
        self.assertEqual(report["grand"]["up"], 50)
        self.assertEqual(report["daily"][0]["up"], 50)

    def test_connection_statistics_omit_excluded_accounts(self):
        roster = {"skip": {"name": "架构专用-001", "role": "", "comment": ""},
                  "keep": {"name": "ordinary", "role": "", "comment": ""}}
        with mock.patch.object(panai_conn, "_load", side_effect=lambda name, default: default), \
                mock.patch.object(panai_conn, "_load_roster", return_value=roster), \
                mock.patch.object(panai_conn, "_server_users", return_value=roster), \
                mock.patch.object(panai_conn, "online_ip_map", return_value={}):
            result = panai_conn.connections_view()
        self.assertEqual([u["uuid"] for u in result["users"]], ["keep"])


    def test_cached_subscription_is_not_blocked_or_a_new_download(self):
        uid = "test-user"
        history, audit = {}, {"events": []}
        lines = '\n'.join(
            f'198.51.100.8 - - [21/Aug/2026:12:00:00 +0800] '
            f'"GET /uabcd HTTP/1.1" {status} 0 "-" "v2rayN/7.21.3"'
            for status in (304, 403, 404, 500))
        panai_conn._ingest_nginx(lines, {"uabcd": {uid}}, history, audit=audit)
        self.assertFalse(audit["events"][0]["blocked"])
        self.assertTrue(audit["events"][0]["cache_not_modified"])
        self.assertTrue(all(e["blocked"] for e in audit["events"][1:]))
        self.assertEqual(history, {})

    def test_historical_304_is_normalized_without_rewriting_audit(self):
        original = {"events": [{"status": 304, "blocked": True},
                               {"status": 404, "blocked": True}]}
        with mock.patch.object(panai_conn, "_load", side_effect=lambda name, default:
                               original if name == "sub-audit.json" else {}), \
                mock.patch.object(panel_api, "load_roster", return_value={}):
            result = panel_api.sub_audit()
        self.assertEqual(result["blocked_total"], 1)
        cached = next(e for e in result["events"] if e["status"] == 304)
        self.assertFalse(cached["blocked"])
        self.assertTrue(original["events"][0]["blocked"])

    def test_partial_success_is_not_blocked_or_a_complete_download(self):
        history, audit = {}, {"events": []}
        line = ('198.51.100.8 - - [21/Aug/2026:12:00:00 +0800] '
                '"GET /uabcd HTTP/1.1" 206 12 "-" "v2rayN/7.21.3"')
        panai_conn._ingest_nginx(line, {"uabcd": {"ordinary"}}, history, audit=audit)
        self.assertFalse(audit["events"][0]["blocked"])
        self.assertEqual(history, {})
        original = {"events": [{"status": 206, "blocked": True},
                               {"status": 404, "blocked": True}]}
        with mock.patch.object(panai_conn, "_load", side_effect=lambda name, default:
                               original if name == "sub-audit.json" else {}), \
                mock.patch.object(panel_api, "load_roster", return_value={}):
            result = panel_api.sub_audit()
        self.assertEqual(result["blocked_total"], 1)
        self.assertFalse(next(e for e in result["events"] if e["status"] == 206)["blocked"])
        self.assertTrue(original["events"][0]["blocked"])

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.original_cfg = panai_conn.CFG
        self.addCleanup(setattr, panai_conn, "CFG", self.original_cfg)
        panai_conn.CFG = {"roster": str(Path(self.tmp.name) / "roster.json")}

    def test_nginx_ingest_records_json_audit_without_polluting_blocked_history(self):
        """被白名单挡下的 404 不能进连接历史 —— 它没连上,记成"来过"就是假数据。"""
        uid = "00000000-0000-4000-8000-000000000001"
        mapping = {"uabcd": {uid}}
        history, audit = {}, {"events": []}
        ok = ('198.51.100.8 - - [21/Aug/2026:12:00:00 +0800] '
              '"GET /uabcd.json HTTP/1.1" 200 123 "-" "v2rayN/7.21.3"')
        blocked = ('198.51.100.9 - - [21/Aug/2026:12:01:00 +0800] '
                   '"GET /uabcd HTTP/1.1" 404 0 "-" "Mozilla/5.0"')
        panai_conn._ingest_nginx(ok + "\n" + blocked, mapping, history,
                                 "USA-IAD-A1", audit)
        self.assertEqual(audit["events"][0]["fmt"], "xray-config")
        self.assertEqual(set(history[uid]["ips"]), {"198.51.100.8"},
                         "404 的来源 IP 不该出现在连接历史里")

    def test_bindings_flag_country_change_and_non_client(self):
        """首用绑定要能认出换国家与非客户端取阅,并给出违规计数。"""
        uid = "00000000-0000-4000-8000-000000000001"
        Path(panai_conn.CFG["roster"]).write_text(
            json.dumps({uid: {"name": "device", "owner": "owner"}}), encoding="utf-8")
        panai_conn._save("sub-binding.json", {uid: {
            "first_ts": 1, "countries": {"NL": 1, "US": 2}, "apps": {"v2rayN": 2},
            # 级别在每条违规的 reasons 里,不在违规本身 —— 一条违规可以
            # 同时命中多个原因,严重度取其中最高的那个。
            "violations": [
                {"ts": 2, "reasons": [{"level": "high", "why": "国家变化 NL→US"}]},
                {"ts": 3, "reasons": [{"level": "high", "why": "非客户端取阅"}]},
            ],
        }})
        old_cfg = panel_api.CFG
        self.addCleanup(setattr, panel_api, "CFG", old_cfg)
        panel_api.CFG = {"roster": panai_conn.CFG["roster"]}
        b = panel_api.sub_bindings()["bindings"][0]
        self.assertEqual(b["worst"], "high")
        self.assertEqual(b["violation_count"], 2)

    def test_own_node_subscription_pull_is_audited_but_not_treated_as_leak(self):
        """经自有 VPN 出口更新订阅不能污染画像或触发 sub_leak。"""
        uid = "00000000-0000-4000-8000-000000000001"
        own_ip = "198.51.100.20"
        foreign_ip = "203.0.113.7"
        panai_conn.CFG["nodes"] = [{"code": "NZL-AKL-A1", "address": own_ip}]
        binding = {uid: {
            "first_ts": 1, "countries": {"CN": 1, "US": 1},
            "apps": {"v2rayN": 1}, "violations": [],
        }}
        history, audit = {}, {"events": []}
        own = (f'{own_ip} - - [29/Aug/2026:10:50:31 +0800] '
               '"GET /uabcd HTTP/1.1" 200 123 "-" "v2rayN/7.21.3"')
        foreign = (f'{foreign_ip} - - [29/Aug/2026:10:51:31 +0800] '
                   '"GET /uabcd HTTP/1.1" 200 123 "-" "v2rayN/7.21.3"')
        panai_conn._ingest_nginx(
            own + "\n" + foreign, {"uabcd": {uid}}, history, "NZL-AKL-A1",
            audit, binding, {own_ip: {"cc": "NZ"}, foreign_ip: {"cc": "NZ"}})

        self.assertTrue(audit["events"][0]["own_node"])
        self.assertEqual(audit["events"][0]["violations"], [])
        self.assertNotIn(own_ip, history.get(uid, {}).get("ips", {}))
        self.assertIn(foreign_ip, history[uid]["ips"])
        self.assertEqual(len(binding[uid]["violations"]), 1,
                         "外部同国来源仍须照常触发订阅外泄检测")

    def test_historical_own_node_violation_never_dispatches_sub_leak(self):
        """升级前留下的自有节点违规也不能在升级后再次告警。"""
        uid = "00000000-0000-4000-8000-000000000001"
        own_ip = "198.51.100.20"
        panai_conn.CFG["nodes"] = [{"code": "NZL-AKL-A1", "address": own_ip}]
        binding = {uid: {"violations": [{
            "ts": 100, "ip": own_ip, "cc": "NZ", "app": "v2rayN",
            "reasons": [{"level": "high", "text": "异地拉取:NZ"}],
        }]}}
        audit = {"events": []}

        with mock.patch.object(panai_alert, "dispatch") as dispatch:
            self.assertEqual(panai_conn._alert_sub_violations(binding, audit), 0)
        dispatch.assert_not_called()
        self.assertEqual(panai_conn._load("sub-audit.json", {})["last_alert_scan"], 100)

    def test_external_sub_leak_cursor_persists_across_reload(self):
        """真实外部违规只派发一次，重载审计状态后也不应重新扫描。"""
        uid = "00000000-0000-4000-8000-000000000001"
        foreign_ip = "203.0.113.7"
        binding = {uid: {"violations": [{
            "ts": 100, "ip": foreign_ip, "cc": "NL", "app": "v2rayN",
            "reasons": [{"level": "high", "text": "异地拉取:NL"}],
        }]}}
        audit = {"events": []}

        with mock.patch.object(panai_alert, "dispatch", return_value=1) as dispatch:
            self.assertEqual(panai_conn._alert_sub_violations(binding, audit), 1)
        self.assertEqual(dispatch.call_args.args[0][0]["ips"], [foreign_ip])
        reloaded = panai_conn._load("sub-audit.json", {})
        self.assertEqual(reloaded["last_alert_scan"], 100)
        with mock.patch.object(panai_alert, "dispatch") as dispatch:
            self.assertEqual(panai_conn._alert_sub_violations(binding, reloaded), 0)
        dispatch.assert_not_called()


class AdminAndAlertTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def test_kick_re_adds_user_so_it_is_disconnect_not_ban(self):
        """踢下线 = 断开当前连接,不是封号:删完必须立刻加回,否则人就连不上了。

        原测试断言 kick 保留 flow 字段(Vision 时代)。现在没有 flow,
        但"断开≠封号"这条契约比 flow 更要紧 —— 加回那一步漏了,
        一次踢下线就变成了永久封禁。
        """
        cmds = []
        old = panai_admin.CFG
        self.addCleanup(setattr, panai_admin, "CFG", old)
        panai_admin.CFG = {"xray_bin": "/usr/local/bin/xray", "xray_api": "127.0.0.1:10085",
                           "inbound_tag": "vless-in",
                           "nodes": [{"code": "USA-IAD-A1", "address": "192.0.2.10",
                                      "local": True}]}
        uid = "00000000-0000-4000-8000-000000000001"
        with mock.patch.object(panai_admin, "_run",
                               side_effect=lambda n, c, timeout=15: cmds.append(c)):
            panai_admin.kick(uid)
        joined = " || ".join(cmds)
        self.assertIn("rmu", joined, "应先移除以断开连接")
        self.assertIn("adu", joined, "必须立刻加回 —— 只删不加等于封号")
        self.assertLess(joined.index("rmu"), joined.index("adu"), "顺序必须是先删后加")

    def test_firewall_blocks_connections_from_our_other_nodes(self):
        """节点入口先丢弃节点来源，不能等到识别到账号后才封整个账号。"""
        cmds = []
        old = panai_admin.CFG
        self.addCleanup(setattr, panai_admin, "CFG", old)
        panai_admin.CFG = {"roster": str(Path(self.tmp.name) / "roster.json")}
        with mock.patch.object(panai_admin, "_run",
                               side_effect=lambda n, c, timeout=15: cmds.append(c) or (0, "")):
            panai_admin.firewall_pass({"local": True}, [], [],
                                      node4=["192.0.2.10", "192.0.2.11"])
        rules = cmds[0]
        self.assertIn("tcp dport 443 ip saddr @node4 drop", rules)
        self.assertIn("nft add element inet panai_gate node4 { 192.0.2.10, 192.0.2.11 }", rules)
        self.assertNotIn("nft delete rule inet panai_gate node_in handle", rules)

    def test_web_host_node_removes_node_in_drop_after_setup(self):
        """网站宿主节点(LAX 托管 arch-gpt.com):内核不再丢兄弟 443,由 stream 层按 SNI 拦。
        删除段必须在 _SETUP 之后(_SETUP 会在链缺失时重建规则),且只针对 web_host 节点。"""
        cmds = []
        old = panai_admin.CFG
        self.addCleanup(setattr, panai_admin, "CFG", old)
        panai_admin.CFG = {"roster": str(Path(self.tmp.name) / "roster.json")}
        with mock.patch.object(panai_admin, "_run",
                               side_effect=lambda n, c, timeout=15: cmds.append(c) or (0, "")):
            panai_admin.firewall_pass({"local": True, "web_host": True}, [], [],
                                      node4=["192.0.2.10"])
        script = cmds[0]
        self.assertIn("nft delete rule inet panai_gate node_in handle", script)
        self.assertIn("saddr @node[46]", script)
        self.assertLess(script.index("tcp dport 443 ip saddr @node4 drop"),
                        script.index("nft delete rule inet panai_gate node_in handle"))
        # 集合成员照常刷新:其它节点仍靠 node4 判断来源
        self.assertIn("nft add element inet panai_gate node4 { 192.0.2.10 }", script)

    def test_overlay_merge_keeps_siblings_in_nested_alert_config(self):
        """覆盖层按嵌套合并,不能整体替换。

        面板只写一个 action,若整体覆盖就会把 patterns 与 require 一起冲掉 ——
        策略范围被清空,而界面上看不出任何异常。这是本项目栽过的"双事实源"
        同一族问题,守在这里。
        """
        old = panai_alert.CFG
        self.addCleanup(setattr, panai_alert, "CFG", old)
        panai_alert.CFG = {
            "roster": str(Path(self.tmp.name) / "roster.json"),
            "alerts": {"network_watch": {"patterns": ["开发专用-"],
                                         "require": {"region": "Guangdong"},
                                         "action": "alert", "strikes": 3}},
        }
        with mock.patch.object(panai_alert, "_load",
                               return_value={"network_watch": {"action": "throttle"}}):
            cfg = panai_alert._acfg()
        nw = cfg["network_watch"]
        self.assertEqual(nw["action"], "throttle", "覆盖层应能改 action")
        self.assertEqual(nw["patterns"], ["开发专用-"], "patterns 不该被冲掉")
        self.assertEqual(nw["require"], {"region": "Guangdong"}, "require 不该被冲掉")
        self.assertEqual(nw["strikes"], 3)

    def test_alert_type_defaults_survive_partial_override(self):
        """只关一种告警,不能把其余类型的开关一并抹掉。"""
        old = panai_alert.CFG
        self.addCleanup(setattr, panai_alert, "CFG", old)
        panai_alert.CFG = {"roster": str(Path(self.tmp.name) / "roster.json"),
                           "alerts": {"types": {"new_ip": False}}}
        with mock.patch.object(panai_alert, "_load", return_value={}):
            cfg = panai_alert._acfg()
        self.assertFalse(cfg["types"]["new_ip"])
        self.assertTrue(cfg["types"]["network_violation"], "其余类型应保持默认开启")
        self.assertEqual(cfg["severity"]["network_violation"], "high")


class ClientRoutingTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.cfg = self.root / "config.json"
        self.pin = self.root / "pinned-node.json"
        stack.enter_context(mock.patch.object(sys, "path", [str(ROOT / "src"), *sys.path]))
        import panai_nodes
        import xray_routing

        self.routing = xray_routing
        stack.enter_context(mock.patch.object(panai_nodes, "CLIENT_CONFIG", self.cfg))
        stack.enter_context(mock.patch.object(vpn_mode, "NODE_REGISTRY_PATH", self.root / "nodes.json"))
        # Never let a routing test launch the installed Xray, even if the caller changes.
        for obj, method in ((subprocess, "Popen"), (socket.socket, "connect")):
            guard = stack.enter_context(mock.patch.object(obj, method, side_effect=AssertionError(method)))
            self.addCleanup(guard.assert_not_called)
        self.run = stack.enter_context(mock.patch.object(subprocess, "run", autospec=True))
        self.run.side_effect = AssertionError("unexpected command")

    def test_tun_bypasses_registered_node_endpoints(self):
        """同时验证客户端节点和旧登记表中的端点，避免节点流量被送回隧道。"""
        self.cfg.write_text(json.dumps({
            "inbounds": [{"tag": "socks-USA-LAX-A1", "port": 18080}],
            "outbounds": [{"tag": "USA-LAX-A1", "protocol": "vless",
                           "settings": {"vnext": [{"address": "192.0.2.8"}]}}],
        }), encoding="utf-8")
        vpn_mode.NODE_REGISTRY_PATH.write_text(json.dumps({"nodes": {
            "NZL-AKL-A1": {"ip": "203.0.113.14"},
            "IPV6": {"address": "2001:db8::14"},
            "INVALID-A1": {"ip": "not-an-ip"},
        }}), encoding="utf-8")
        expected = {"192.0.2.8/32", "203.0.113.14/32", "2001:db8::14/128"}
        for mode in ("tun", "privacy"):
            with self.subTest(mode=mode):
                cfg = vpn_mode.build_config(mode)
                tun = next(i for i in cfg["inbounds"] if i["type"] == "tun")
                excluded = set(tun["route_exclude_address"])
                direct = set()
                for rule in cfg["route"]["rules"]:
                    if rule.get("action") == "sniff" or rule.get("outbound") == "xray-socks":
                        break
                    if rule.get("action") == "route" and rule.get("outbound") == "direct":
                        direct.update(rule.get("ip_cidr", []))
                for routes in (excluded, direct):
                    self.assertLessEqual(expected, routes)
                    self.assertFalse(any("not-an-ip" in cidr for cidr in routes))

    def test_tun_refuses_empty_node_inventory(self):
        self.cfg.write_text("{}", encoding="utf-8")
        with self.assertRaises(SystemExit):
            vpn_mode.build_config("tun")

    def _route(self, rules):
        return self.routing.auto_inbound_route({"routing": {"rules": rules}})

    def test_auto_pinned_to_outbound_wins_over_balancer(self):
        """本次故障的真实形状:第一条无条件规则说了算,balancer 不算数。"""
        self.assertEqual(
            self._route([
                {"inboundTag": ["socks-auto", "http-auto"],
                 "outboundTag": "USA-LAX-A2"},
                {"balancerTag": "auto"},
            ]),
            ("outbound", "USA-LAX-A2"))

    def test_auto_routed_to_balancer_defers_to_balancer(self):
        """流量确实交给 balancer 时,才轮到它的 override 说话。"""
        self.assertEqual(
            self._route([{"inboundTag": ["socks-auto"], "balancerTag": "auto"}]),
            ("balancer", "auto"))

    def test_conditional_rule_does_not_speak_for_all_traffic(self):
        """带 ip / domain 条件的规则只管它命中的那一小撮,
        不能拿来回答"新连接总体走谁"。
        """
        for cond in ({"ip": ["1.2.3.4"]}, {"domain": ["example.com"]},
                     {"protocol": ["bittorrent"]}, {"port": "443"}):
            rules = [dict({"inboundTag": ["socks-auto"],
                           "outboundTag": "USA-LAX-A2"}, **cond),
                     {"inboundTag": ["socks-auto"], "balancerTag": "auto"}]
            self.assertEqual(self._route(rules), ("balancer", "auto"),
                             f"条件 {cond} 的规则被误当成了总体走向")

    def test_first_match_wins(self):
        self.assertEqual(
            self._route([{"inboundTag": ["socks-auto"], "outboundTag": "NZL-AKL-A1"},
                         {"inboundTag": ["socks-auto"], "outboundTag": "USA-LAX-A2"}]),
            ("outbound", "NZL-AKL-A1"))

    def test_no_auto_rule_means_cannot_tell(self):
        self.assertEqual(
            self._route([{"inboundTag": ["socks-USA-LAX-A1"],
                          "outboundTag": "USA-LAX-A1"}]),
            (None, None))

    def _tray(self, route):
        """Import the real tray against a fixture inventory, without starting GTK or workers."""
        self.cfg.write_text(json.dumps({"routing": {"rules": [
            {"inboundTag": ["socks-auto", "http-auto"], **route}
        ]}}), encoding="utf-8")
        nodes = {"USA-LAX-A1": {"ip": "192.0.2.8"}, "NZL-AKL-A1": {"ip": "203.0.113.14"}}
        gi = mock.MagicMock()
        spec = importlib.util.spec_from_file_location("tray_under_test", ROOT / "src" / "tray.py")
        tray = importlib.util.module_from_spec(spec)
        with (mock.patch.dict(sys.modules, {"gi": gi, "gi.repository": gi.repository}),
              mock.patch("panai_nodes.load_nodes", return_value=nodes),
              warnings.catch_warnings()):
            spec.loader.exec_module(tray)
        tray.PIN_PATH = self.pin
        self.assertEqual(tray.CLIENT_CONFIG, self.cfg)
        self.tray = tray
        with (mock.patch.object(tray.ArchITokenVPNTray, "install_theme"),
              mock.patch.object(tray.ArchITokenVPNTray, "ensure_webrtc_server"),
              mock.patch.object(tray.ArchITokenVPNTray, "status_pixbuf"),
              mock.patch.object(tray.threading, "Thread")):
            return tray.ArchITokenVPNTray()

    def test_tray_reports_contradiction_between_node_and_egress(self):
        """选中的节点和实测出口不同，状态标签和菜单都要告警。"""
        app = self._tray({"outboundTag": "USA-LAX-A1"})
        app.check_service = mock.Mock(return_value=True)
        app.get_mode_status = mock.Mock(return_value={"mode": "tun", "tun_active": True})
        app.get_active_ports = mock.Mock(return_value=(18080, 18081))
        app.check_port = mock.Mock(return_value=True)
        app.get_proxy_ip = mock.Mock(return_value=self.tray.NODES["NZL-AKL-A1"]["ip"])
        app.list_identities = mock.Mock(return_value={})
        app.append_status_item = mock.Mock()
        app.append_item = mock.Mock()
        app.append_submenu = mock.Mock()
        self.tray.GLib.idle_add.side_effect = lambda callback, *args: callback(*args)
        with (mock.patch.object(self.tray, "refresh_node_globals"),
              mock.patch.object(self.tray, "runtime_identity_fp", return_value=None),
              mock.patch.object(self.tray, "probe_node_exit", return_value=True)):
            app.update_status()

        self.assertEqual((app.active_node, app.observed_node), ("USA-LAX-A1", "NZL-AKL-A1"))
        self.assertEqual(app.connection_level, "warn")
        self.assertIn("不一致", app.connection_text)
        self.assertIn(app.connection_text, app.indicator.set_label.call_args.args[0])
        app.append_status_item.assert_any_call("warn", app.connection_text, sensitive=False)
        labels = [c.args[0] for c in app.append_item.call_args_list]
        self.assertTrue(any("当前选路" in text and "USA-LAX-A1" in text for text in labels))
        self.assertTrue(any("实测出口" in text and "NZL-AKL-A1" in text for text in labels))
        self.run.assert_not_called()

    def _refused(self, code):
        app = self._tray({"outboundTag": "NZL-AKL-A1"})
        self.pin.write_text("untouched", encoding="utf-8")
        ok, message = app.hot_switch(code)
        self.assertIs(ok, False)
        self.assertIn("NZL-AKL-A1", message)
        self.run.assert_not_called()
        self.assertEqual(self.pin.read_text(encoding="utf-8"), "untouched")

    def test_hot_switch_refuses_when_balancer_is_bypassed(self):
        self._refused("USA-LAX-A1")

    def test_hot_switch_auto_also_refuses_when_bypassed(self):
        self._refused("AUTO")

    def _switch(self, code, report):
        app = self._tray({"balancerTag": "auto"})
        self.run.side_effect = [subprocess.CompletedProcess([], 0, ""),
                                subprocess.CompletedProcess([], 0, report)]
        ok, _ = app.hot_switch(code)
        arg = "-r" if code == "AUTO" else code
        self.assertEqual(self.run.call_args_list, [
            mock.call(["/usr/local/bin/xray", "api", "bo", "-s=127.0.0.1:10855", "-b=auto", arg],
                      capture_output=True, text=True, timeout=10),
            mock.call("/usr/local/bin/xray api bi -s=127.0.0.1:10855 auto", shell=True,
                      capture_output=True, text=True, timeout=8),
        ])
        return ok

    def test_hot_switch_still_works_when_balancer_governs(self):
        ok = self._switch("USA-LAX-A1", "- Selecting Override:\n  1 USA-LAX-A1")
        self.assertIs(ok, True)
        self.assertEqual(json.loads(self.pin.read_bytes()), {"node": "USA-LAX-A1"})

    def test_hot_switch_auto_sends_remove_when_governing(self):
        self.pin.write_text("old pin", encoding="utf-8")
        ok = self._switch("AUTO", "- Selects:\n  1 NZL-AKL-A1")
        self.assertIs(ok, True)
        self.assertFalse(self.pin.exists())

    def test_hot_switch_requires_matching_readback_before_persisting(self):
        for code, report in (("USA-LAX-A1", "- Selecting Override:\n  1 NZL-AKL-A1"),
                             ("AUTO", "- Selecting Override:\n  1 USA-LAX-A1"),
                             ("AUTO", "")):
            with self.subTest(code=code, report=report):
                self.pin.write_text("old pin", encoding="utf-8")
                self.run.reset_mock()
                self.assertIsNone(self._switch(code, report))
                self.assertEqual(self.pin.read_text(encoding="utf-8"), "old pin")

    def test_hot_switch_command_failure_preserves_pin(self):
        app = self._tray({"balancerTag": "auto"})
        self.pin.write_text("old pin", encoding="utf-8")
        for outcome, expected in ((subprocess.CompletedProcess([], 1), False),
                                  (subprocess.TimeoutExpired("xray", 10), None)):
            with self.subTest(outcome=type(outcome).__name__):
                self.run.reset_mock()
                self.run.side_effect = [outcome]
                self.assertIs(app.hot_switch("AUTO")[0], expected)
                self.run.assert_called_once()
                self.assertEqual(self.pin.read_text(encoding="utf-8"), "old pin")


class StaticSafetyTests(unittest.TestCase):
    def test_owner_group_rendering_uses_map_and_safe_action_ids(self):
        source = (PANEL_API / "dashboard" / "conn.html").read_text(encoding="utf-8")
        self.assertIn("const groups=new Map()", source)
        self.assertIn("stopOwnerById", source)
        self.assertNotIn("stopOwner('${esc(k)}')", source)



class ThrottleTierTests(unittest.TestCase):
    """双档限速。这一族测试全部由 2026-09-07 的一次负向测试逼出来:
    flush chain 会留下 meter,第二次重建必然报 "meter overlaps an existing set",
    错误被吞掉后链里只剩一半规则 —— 下载方向静默不限速。
    """

    def test_template_carries_both_rates_and_no_legacy_rate(self):
        s = panai_admin._SETUP
        self.assertIn("1 mbytes/second", s)
        self.assertIn("10 kbytes/second", s)
        self.assertNotIn("100 kbytes/second", s.replace("# ", ""),
                         "旧速率不该出现在会被执行的语句里")
        for name in ("throttle4", "throttle6", "slow4", "slow6"):
            self.assertIn(name, s, f"缺集合 {name}")

    def test_rebuild_deletes_chain_instead_of_flushing(self):
        """flush 留下 meter → 再建必失败。必须 delete chain。"""
        s = panai_admin._SETUP
        self.assertNotIn("flush chain", s,
                         "flush chain 会留下 meter,第二次重建会报 overlaps")
        self.assertIn("delete chain", s)

    def test_rebuild_is_content_guarded_not_existence_guarded(self):
        """判据必须看速率本身。只看"链在不在"的话,速率改了也永远不会被纠正。"""
        s = panai_admin._SETUP
        self.assertIn("meter thr_.*over 1 mbytes/second", s)
        self.assertIn("meter slw_.*over 10 kbytes/second", s)

    def test_legacy_rules_in_other_chains_are_purged(self):
        """历史上限速规则手工加在 block_in / acct_out,不删掉就会盖过新规则。"""
        s = panai_admin._SETUP
        self.assertIn("block_in acct_in acct_out", s)
        self.assertIn("delete rule", s)

    def test_firewall_pass_sends_both_tier_sets(self):
        cmds = []
        old = panai_admin.CFG
        self.addCleanup(setattr, panai_admin, "CFG", old)
        with tempfile.TemporaryDirectory() as tmp:
            panai_admin.CFG = {"roster": str(Path(tmp) / "roster.json")}
            with mock.patch.object(panai_admin, "_run",
                                   side_effect=lambda n, c, timeout=15:
                                   cmds.append(c) or (0, "")):
                panai_admin.firewall_pass({"local": True}, [], [],
                                          thr4=["192.0.2.1"], slow4=["192.0.2.2"])
        rules = cmds[0]
        self.assertIn("nft add element inet panai_gate throttle4 { 192.0.2.1 }", rules)
        self.assertIn("nft add element inet panai_gate slow4 { 192.0.2.2 }", rules)
        self.assertIn("nft flush set inet panai_gate slow4", rules)

    def test_tier_round_trips_through_throttle_store(self):
        old = panai_admin.CFG
        self.addCleanup(setattr, panai_admin, "CFG", old)
        with tempfile.TemporaryDirectory() as tmp:
            panai_admin.CFG = {"roster": str(Path(tmp) / "roster.json")}
            panai_admin.set_throttle("192.0.2.9", True, "总量用尽",
                                     nodes=["A"], tier="hard")
            self.assertEqual(panai_admin.load_throttle()["192.0.2.9"]["tier"], "hard")
            # 档次变化必须被认成"有变更",否则处置会停在旧档上
            self.assertTrue(panai_admin.set_throttle("192.0.2.9", True, "降级",
                                                     nodes=["A"], tier="soft"))
            self.assertFalse(panai_admin.set_throttle("192.0.2.9", True, "降级",
                                                      nodes=["A"], tier="soft"))

    def test_missing_tier_defaults_to_soft_not_hard(self):
        """升级不该把既有处置悄悄加重:没有 tier 字段的历史记录一律当 soft。"""
        old = panai_admin.CFG
        self.addCleanup(setattr, panai_admin, "CFG", old)
        with tempfile.TemporaryDirectory() as tmp:
            panai_admin.CFG = {"roster": str(Path(tmp) / "roster.json")}
            panai_admin._save("ip-throttle.json",
                              {"192.0.2.8": {"nodes": [], "reason": "旧记录"}})
            self.assertEqual(
                (panai_admin.load_throttle()["192.0.2.8"].get("tier") or "soft"), "soft")


class MaxIpsBanTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.old = panai_admin.CFG
        self.addCleanup(setattr, panai_admin, "CFG", self.old)
        panai_admin.CFG = {"roster": str(Path(self.tmp.name) / "roster.json")}

    def _online(self, ips, age=0):
        now = int(__import__("time").time())
        return {"ips": {ip: {"last": now - age} for ip in ips}}

    def test_returns_candidates_and_writes_no_blocklist(self):
        """处置改成封号后,这个函数只判定。它若还写黑名单,就是既封号又封 IP。"""
        uid = "00000000-0000-4000-8000-000000000001"
        roster = {uid: {"name": "开发专用-007", "max_ips": 5, "enable": True}}
        online = {uid: self._online([f"198.51.100.{i}" for i in range(7)])}
        out = panai_admin.enforce_max_ips(online, {}, roster)
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["name"], "开发专用-007")
        self.assertEqual(len(out[0]["ips"]), 7)
        self.assertEqual(out[0]["max_ips"], 5)
        self.assertEqual(panai_admin.load_blocklist(), {},
                         "并发超限不该再写 IP 黑名单")

    def test_stale_ips_beyond_active_window_do_not_count(self):
        """宽带重拨会在 online 里留下旧 IP。不过滤就会把刚接入的人误判成超限 ——
        2026-09-07 真的误封过一次。"""
        uid = "00000000-0000-4000-8000-000000000001"
        roster = {uid: {"name": "开发专用-007", "max_ips": 2, "enable": True}}
        online = {uid: {"ips": {}}}
        online[uid]["ips"].update(self._online(["198.51.100.1", "198.51.100.2"])["ips"])
        online[uid]["ips"].update(
            self._online(["198.51.100.3", "198.51.100.4"],
                         age=panai_admin.ACTIVE_WINDOW + 60)["ips"])
        self.assertEqual(panai_admin.enforce_max_ips(online, {}, roster), [],
                         "超窗口的陈旧 IP 不该计入并发")

    def test_already_disabled_account_is_not_re_banned(self):
        """已封的号每轮再封一次,会把 comment 越写越长、通知反复轰炸。"""
        uid = "00000000-0000-4000-8000-000000000001"
        roster = {uid: {"name": "开发专用-007", "max_ips": 1, "enable": False}}
        online = {uid: self._online(["198.51.100.1", "198.51.100.2"])}
        self.assertEqual(panai_admin.enforce_max_ips(online, {}, roster), [])

    def test_unlimited_group_is_never_auto_banned(self):
        old = panai_alert.CFG
        self.addCleanup(setattr, panai_alert, "CFG", old)
        panai_alert.CFG = {"roster": str(Path(self.tmp.name) / "roster.json"),
                           "never_auto_disable_groups": ["服务器专用", "管理专用"]}
        self.assertTrue(panai_alert.never_auto_disable("服务器专用-002"))
        self.assertFalse(panai_alert.never_auto_disable("开发专用-007"))

    def test_ban_message_carries_unban_steps_and_no_credential(self):
        old = panai_alert.CFG
        self.addCleanup(setattr, panai_alert, "CFG", old)
        panai_alert.CFG = {"roster": str(Path(self.tmp.name) / "roster.json"),
                           "alerts": {"ban_notify": {"chat_ids": ["oc_x"],
                                                     "dm": ["ou_y"]}}}
        uid = "00000000-0000-4000-8000-000000000001"
        e = panai_alert.ban_event(uid, "开发专用-007", "并发超限", "　来源 IP:1.2.3.4\n",
                                  ["1.2.3.4"])
        self.assertEqual(e["type"], "account_ban")
        self.assertEqual(panai_alert._severity("account_ban"), "high")
        self.assertEqual(e["chat_ids"], ["oc_x"])
        self.assertEqual(e["dm"], ["ou_y"])
        self.assertIn("启用账号", e["msg"])
        self.assertIn("用户管理", e["msg"])
        self.assertIn("设备与连接", e["msg"])
        self.assertIn("适用节点", e["msg"])
        self.assertNotIn(uid, e["msg"])
        self.assertNotIn("Hiddify-API-Key", e["msg"])
        self.assertNotIn("curl ", e["msg"])


class NetworkPolicyTests(unittest.TestCase):
    """所有账号允许全球网络登录,非深圳电信只提示不处置(用户 2026-09-07 定)。"""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.old = panai_alert.CFG
        self.addCleanup(setattr, panai_alert, "CFG", self.old)
        panai_alert.CFG = {
            "roster": str(Path(self.tmp.name) / "roster.json"),
            "alerts": {"network_watch": {
                "patterns": ["开发专用-"],
                "require": {"cc": "CN", "region": "Guangdong",
                            "isp_keywords": ["chinanet"]},
            }},
        }

    def _violations(self):
        uid = "00000000-0000-4000-8000-000000000001"
        online = {uid: {"ips": {"203.0.113.5": {}}}}
        geo = {"203.0.113.5": {"cc": "US", "country": "United States",
                               "isp": "Some Cloud", "as": "AS64500"}}
        roster = {uid: {"name": "开发专用-007"}}
        return panai_alert.network_violations(online, geo, roster)

    def test_foreign_login_alerts_but_never_throttles_or_kicks(self):
        vio = self._violations()
        self.assertEqual(len(vio), 1)
        self.assertFalse(vio[0]["throttle"], "全球登录均允许,不得限速")
        self.assertFalse(vio[0]["kick"], "全球登录均允许,不得断线")
        msg = panai_alert.network_events(vio, {}, {})[0]["msg"]
        self.assertIn("仅提示不处置", msg)

    def test_throttle_requires_explicit_action_switch(self):
        """想恢复处置必须显式改 action —— 而不是像旧代码那样由 kind 写死决定。"""
        panai_alert.CFG["alerts"]["network_watch"]["action"] = "throttle"
        self.assertTrue(self._violations()[0]["throttle"])


class QuotaPolicyTests(unittest.TestCase):
    CFG = {
        "nodes": [{"code": "N1"}, {"code": "N2"}, {"code": "N3"}],
        "quota_policy": {"patterns": ["开发专用-"],
                         "node_throttle_gb": 10, "total_gb": 300},
    }

    def _store(self, uid, per_node):
        return {"nodes": {c: {uid: {"used": int(g * 10 ** 9)}}
                          for c, g in per_node.items()}}

    def _plan(self, per_node, cur=None, cfg=None):
        uid = "u1"
        roster = {uid: {"name": "开发专用-002"}}
        return panai_node_quota.plan(cfg or self.CFG, roster,
                                     self._store(uid, per_node), cur or {})

    def test_per_node_threshold_throttles_only_that_node(self):
        out = self._plan({"N1": 12, "N2": 3, "N3": 0})
        self.assertEqual(out[0]["over"], ["N1"])
        self.assertEqual(out[0]["tier"], "soft")

    def test_total_cap_throttles_every_node_at_hard_tier(self):
        out = self._plan({"N1": 150, "N2": 150, "N3": 5})
        self.assertEqual(out[0]["tier"], "hard")
        self.assertEqual(out[0]["over"], ["N1", "N2", "N3"],
                         "总额度用尽后四台一起限速")

    def test_total_cap_is_constant_when_node_count_changes(self):
        """加减节点不得改变总额度 —— 旧模型把总量写成各节点上限之和,
        每加一台机器所有人的额度就悄悄涨一截。"""
        four = dict(self.CFG)
        four["nodes"] = [{"code": c} for c in ("N1", "N2", "N3", "N4")]
        usage = {"N1": 100, "N2": 100, "N3": 100, "N4": 0}
        out = self._plan(usage, cfg=four)
        self.assertEqual(out[0]["tier"], "hard")
        self.assertEqual(out[0]["caps"]["total"], 300.0)

    def test_no_change_produces_no_action(self):
        cur = {"u1": {"nodes": ["N1"], "tier": "soft"}}
        self.assertEqual(self._plan({"N1": 12, "N2": 0, "N3": 0}, cur), [])

    def test_tier_change_alone_counts_as_change(self):
        """名单一样但档次变了也必须下发,否则处置会停在旧档上。"""
        cur = {"u1": {"nodes": ["N1", "N2", "N3"], "tier": "soft"}}
        out = self._plan({"N1": 150, "N2": 150, "N3": 5}, cur)
        self.assertEqual(out[0]["tier"], "hard")

    def test_legacy_key_is_rejected_as_double_source_of_truth(self):
        bad = dict(self.CFG)
        bad["node_quota_policies"] = [{"patterns": ["开发专用-"], "limit_gb": 10}]
        with self.assertRaises(SystemExit):
            panai_node_quota.quota_policy(bad)

    def test_no_record_groups_shrunk_to_the_two_solo_roles(self):
        self.assertEqual(sorted(panai_node_quota.NO_REC_DEFAULT),
                         sorted(["架构专用", "全栈专用"]))


class ClientUaTests(unittest.TestCase):
    """客户端 UA 识别。认不出来的会落进"未知客户端",而"未知"是排查时
    最没用的那一格 —— 分不清是设备没上报,还是我们没认出来。"""

    def test_streisand_is_recognised_as_ios(self):
        """2026-09-17 起 iOS 首选客户端由 V2RayTun 改为 Streisand。"""
        for ua in ("Streisand/1.4.2", "Streisand", "streisand/2.0"):
            with self.subTest(ua=ua):
                got = panai_conn.parse_ua(ua)
                self.assertEqual(got["app"], "Streisand")
                self.assertEqual(got["os"], "iOS")
                self.assertEqual(got["kind"], "client")

    def test_streisand_version_is_captured_when_present(self):
        self.assertEqual(panai_conn.parse_ua("Streisand/1.4.2")["version"], "1.4.2")
        self.assertIsNone(panai_conn.parse_ua("Streisand")["version"])

    def test_existing_clients_still_parse(self):
        """新加一条正则不能把既有的识别挤掉 —— 顺序敏感的匹配最容易这样坏。"""
        for ua, app, os_ in (("v2raytun/ios", "V2RayTun", "iOS"),
                             ("v2rayNG/2.2.6", "v2rayNG", "Android"),
                             ("v2rayN/7.24.4", "v2rayN", "Windows"),
                             ("Shadowrocket/2.2.35", "Shadowrocket", "iOS")):
            with self.subTest(ua=ua):
                got = panai_conn.parse_ua(ua)
                self.assertEqual((got["app"], got["os"]), (app, os_))


class VnstatAccountingTests(unittest.TestCase):
    """vnstat 计量:配额单位与计费周期。

    两条都是 2026-09-17 查 NZL 查出来的:
      · Kuroit 面板写 "3072 GB" 实为 GiB —— 十进制用量比二进制配额,差 7.37%
      · 厂商按开通日周年计费(NZL 3 号、Ashburn 16 号),面板却按自然月
    第二条对 Ashburn 是致命的:它 16 号开通,自然月会在每月 1 号把计数器归零,
    而厂商数到 15 号 —— 面板显示"刚重置"时机房已经逼近上限。
    """
    # ---- 配额单位 ----
    def test_gib_is_converted_to_decimal_gb(self):
        """抄厂商面板的 3072 必须换算,否则与 /1e9 的用量不同尺。"""
        self.assertAlmostEqual(panel_api._vnstat_quota_gb({"quota_gib": 3072}),
                               3072 * 2 ** 30 / 1e9, places=3)

    def test_plain_gb_is_left_alone(self):
        self.assertEqual(panel_api._vnstat_quota_gb({"quota_gb": 3072}), 3072.0)

    def test_both_units_is_refused_as_double_source_of_truth(self):
        """两个都填就拒绝。悄悄挑一个用,等于让填错的人永远发现不了。"""
        self.assertIsNone(panel_api._vnstat_quota_gb({"quota_gib": 3072, "quota_gb": 3298}))

    def test_no_quota_source_returns_none(self):
        self.assertIsNone(panel_api._vnstat_quota_gb({}))

    def test_the_two_units_actually_differ(self):
        """锁住"换算真的发生了"。两者若相等,上面几条测了个寂寞。"""
        self.assertNotAlmostEqual(panel_api._vnstat_quota_gb({"quota_gib": 3072}),
                                  panel_api._vnstat_quota_gb({"quota_gb": 3072}), places=0)

    # ---- 计费周期起点 ----
    def _start(self, day, y, m, d):
        return panel_api._vnstat_cycle_start(day, datetime.date(y, m, d))

    def test_after_cycle_day_starts_this_month(self):
        self.assertEqual(self._start(16, 2026, 9, 20), datetime.date(2026, 9, 16))

    def test_on_cycle_day_starts_today(self):
        self.assertEqual(self._start(16, 2026, 9, 16), datetime.date(2026, 9, 16))

    def test_before_cycle_day_falls_back_to_last_month(self):
        """9/5 在 16 号之前,本周期是 8/16 起 —— 不是 9/16(那还没到)。"""
        self.assertEqual(self._start(16, 2026, 9, 5), datetime.date(2026, 8, 16))

    def test_january_falls_back_across_the_year(self):
        self.assertEqual(self._start(16, 2026, 1, 5), datetime.date(2025, 12, 16))

    def test_day_31_clamps_to_short_month(self):
        """31 号开通的机器,9 月没有 31 号。不夹取会直接抛 ValueError。"""
        self.assertEqual(self._start(31, 2026, 9, 20), datetime.date(2026, 8, 31))
        self.assertEqual(self._start(31, 2026, 10, 31), datetime.date(2026, 10, 31))

    def test_february_clamp(self):
        self.assertEqual(self._start(30, 2026, 3, 10), datetime.date(2026, 2, 28))

    def test_nzl_and_ashburn_real_cycles(self):
        """两台真机的实际周期。NZL 与自然月只差 2 天,Ashburn 差半个月。"""
        self.assertEqual(self._start(3, 2026, 9, 17), datetime.date(2026, 9, 3))
        self.assertEqual(self._start(16, 2026, 9, 17), datetime.date(2026, 9, 16))

    # ---- 取数:按周期求和 + 覆盖不足必须失败 ----
    GB = 10 ** 9

    def _run(self, days_back, per_day_gb, cycle_day=16, quota_gib=5120, today=(2026, 9, 20),
             created=None):
        """造一份日数据(最早一天在 days_back 天前),跑真正的 _vnstat_traffic。

        created 为接口创建日;不给就默认"很早就在"(即数据是被裁掉的)。
        """
        t = datetime.date(*today)
        days = []
        for i in range(days_back, -1, -1):
            d = t - datetime.timedelta(days=i)
            days.append({"date": {"year": d.year, "month": d.month, "day": d.day},
                         "rx": int(per_day_gb * self.GB / 2), "tx": int(per_day_gb * self.GB / 2)})
        c = created or (t - datetime.timedelta(days=days_back + 365))
        payload = json.dumps({"interfaces": [{
            "created": {"date": {"year": c.year, "month": c.month, "day": c.day}},
            "traffic": {"day": days}}]})
        node = {"address": "192.0.2.1",
                "vnstat": {"iface": "ens3", "quota_gib": quota_gib, "cycle_day": cycle_day}}

        class _Today(datetime.date):
            @classmethod
            def today(cls):
                return t
        with mock.patch.object(panel_api.subprocess, "run",
                               return_value=mock.Mock(stdout=payload, returncode=0)), \
             mock.patch.object(panel_api.datetime, "date", _Today):
            return panel_api._vnstat_traffic(node)

    def test_cycle_display_and_direction_totals(self):
        row = self._run(35, 2, cycle_day=16)
        self.assertEqual(row["cycle_start"], "2026-09-16")
        self.assertEqual(row["next_cycle"], "2026-10-16")
        self.assertEqual((row["rx_gb"], row["tx_gb"], row["used_gb"]), (5, 5, 10))

    def test_next_cycle_uses_configured_day_after_short_month(self):
        row = self._run(35, 1, cycle_day=31, today=(2026, 3, 2))
        self.assertEqual(row["cycle_start"], "2026-02-28")
        self.assertEqual(row["next_cycle"], "2026-03-31")
        row = self._run(35, 1, cycle_day=3, today=(2026, 12, 5))
        self.assertEqual(row["next_cycle"], "2027-01-03")

    def test_sums_only_the_days_inside_the_billing_cycle(self):
        """今天 9/20、周期 16 号起 → 只该算 9/16–9/20 这 5 天,不是全部 30 天。"""
        got = self._run(days_back=29, per_day_gb=10.0)
        self.assertEqual(got["used_gb"], 50.0, "5 天 × 10GB")

    def test_short_daily_data_fails_closed_instead_of_undercounting(self):
        """接口早就在、日数据只回溯 2 天 —— 数据是被裁掉的,必须返回 None。

        这是整个改动里最危险的方向:少算会让保留线在该动手时不动手。
        "有多少算多少"会给出 20GB,看起来完全正常,而真实用量可能已经触线。
        """
        self.assertIsNone(self._run(days_back=2, per_day_gb=10.0))

    def test_interface_created_after_cycle_start_is_complete_not_short(self):
        """接口在周期开始之后才建 —— 之前没有流量可漏,手上这些天就是全部。

        新节点必然是这一类:vnstat 库建于开服当天,而周期起点在它之前。
        2026-09-17 上线 USA-IAD-A1 时实测到的就是这一条 —— 当时一律拒绝,
        新节点要空等整整一个计费周期才有读数,而那正是它最可能跑飞的一个月。
        """
        got = self._run(days_back=2, per_day_gb=10.0,
                        created=datetime.date(2026, 9, 18))
        self.assertIsNotNone(got, "接口比周期起点新,求和是完整的,不该拒绝")
        self.assertEqual(got["used_gb"], 30.0, "3 天 × 10GB")

    def test_created_exactly_on_cycle_start_is_accepted(self):
        got = self._run(days_back=2, per_day_gb=10.0,
                        created=datetime.date(2026, 9, 16))
        self.assertIsNotNone(got)

    def test_created_one_day_before_cycle_start_still_fails_closed(self):
        """边界另一侧:接口早于周期起点一天,就可能漏掉那一天 —— 仍须失败。"""
        self.assertIsNone(self._run(days_back=2, per_day_gb=10.0,
                                    created=datetime.date(2026, 9, 15)))

    def test_missing_created_field_fails_closed(self):
        """vnstat 没报创建日就无从判断,按危险侧处理。"""
        t = datetime.date(2026, 9, 20)
        days = [{"date": {"year": t.year, "month": t.month, "day": t.day},
                 "rx": self.GB, "tx": self.GB}]
        payload = json.dumps({"interfaces": [{"traffic": {"day": days}}]})
        node = {"address": "192.0.2.1",
                "vnstat": {"iface": "ens3", "quota_gib": 5120, "cycle_day": 16}}

        class _Today(datetime.date):
            @classmethod
            def today(cls):
                return t
        with mock.patch.object(panel_api.subprocess, "run",
                               return_value=mock.Mock(stdout=payload, returncode=0)), \
             mock.patch.object(panel_api.datetime, "date", _Today):
            self.assertIsNone(panel_api._vnstat_traffic(node))

    def test_quota_is_reported_in_decimal_gb(self):
        got = self._run(days_back=29, per_day_gb=1.0)
        self.assertAlmostEqual(got["quota_gb"], round(5120 * 2 ** 30 / 1e9, 1), places=1)
        self.assertAlmostEqual(got["remaining_gb"], got["quota_gb"] - got["used_gb"], places=1)


class NodeReserveTests(unittest.TestCase):
    """节点保留线:机房配额快见底时在**那一台**整体限速,把余量留给运维通道。

    与账号配额是两回事 —— 账号配额管"这个人用了多少",保留线管"这台机器
    还能不能再跑"。A2 在 2026-09-16 被机房停机,就是因为面板只提示不拦流量。
    """
    CFG = {
        "nodes": [{"code": "N1"}, {"code": "N2"}, {"code": "N3"}],
        "quota_policy": {"patterns": ["开发专用-"],
                         "node_throttle_gb": 10, "total_gb": 300},
    }

    def _plan(self, per_node, reserve=None, cur=None, cfg=None):
        uid = "u1"
        roster = {uid: {"name": "开发专用-002"}}
        store = {"nodes": {c: {uid: {"used": int(g * 10 ** 9)}}
                           for c, g in per_node.items()}}
        return panai_node_quota.plan(cfg or self.CFG, roster, store, cur or {}, reserve)

    # ---- 判定:什么算跌破 ----
    def test_pct_default_is_five_percent(self):
        self.assertEqual(panai_node_quota.reserve_pct({}), 0.05)

    def test_pct_zero_disables_the_whole_feature(self):
        """留一个关掉的办法,且关掉后行为要退回改动之前。"""
        for off in ({"node_reserve_pct": 0}, {"node_reserve_pct": "x"},
                    {"node_reserve_pct": 1.5}, {"node_reserve_pct": -0.1}):
            with self.subTest(cfg=off):
                self.assertEqual(panai_node_quota.reserve_pct(off), 0.0)

    def _traffic(self, nodes):
        cfg = copy.deepcopy(self.CFG)
        payload = json.dumps({"nodes": nodes}).encode()
        with mock.patch.object(panai_node_quota.urllib.request, "urlopen",
                               mock.mock_open(read_data=payload)):
            return panai_node_quota.node_reserve(cfg, "k")

    def test_node_below_line_is_flagged_and_healthy_one_is_not(self):
        got = self._traffic([
            {"code": "N1", "remaining_gb": 40.0, "quota_gb": 1000.0},    # 4% 跌破
            {"code": "N2", "remaining_gb": 300.0, "quota_gb": 1000.0},   # 30% 正常
        ])
        self.assertEqual(sorted(got), ["N1"], "只有跌破的那台该被标记")

    def test_missing_quota_source_is_not_treated_as_exhausted(self):
        """remaining=None 是"这台没接计量",不是"剩余为 0"。
        当成 0 会把没接计量的节点直接打成已耗尽,把所有人降到 10KB/s。"""
        self.assertEqual(self._traffic([
            {"code": "N1", "remaining_gb": None, "quota_gb": None},
            {"code": "N2", "remaining_gb": None, "quota_gb": 1000.0},
        ]), {})

    def test_api_failure_means_no_action_not_zero_remaining(self):
        """取不到数就不处置。失败被当成"剩余为 0"会在面板出故障时
        把全员限速 —— 失败必须显式当作不放行,而不是当作最坏值。"""
        with mock.patch.object(panai_node_quota.urllib.request, "urlopen",
                               side_effect=OSError("unreachable")):
            self.assertEqual(panai_node_quota.node_reserve(copy.deepcopy(self.CFG), "k"), {})

    # ---- 落到账号上 ----
    def test_reserve_throttles_everyone_on_that_node_even_at_zero_usage(self):
        """限的理由不是这个人用超了,是那台机器快被停机了。"""
        out = self._plan({"N1": 0, "N2": 0, "N3": 0}, {"N2": (40.0, 1000.0, 50.0)})
        self.assertEqual(out[0]["over"], ["N2"])
        self.assertEqual(out[0]["hard_nodes"], ["N2"])

    def test_reserve_does_not_upgrade_other_nodes_to_hard(self):
        """这一条是整个设计的要害:同一个人在别台该 soft 还是 soft。
        没有 hard_nodes 就只能把整条记录抬成 hard,顺手把别台也加重。"""
        out = self._plan({"N1": 12, "N2": 0, "N3": 0}, {"N2": (40.0, 1000.0, 50.0)})
        self.assertEqual(out[0]["over"], ["N1", "N2"])
        self.assertEqual(out[0]["tier"], "soft", "N1 只是个人超额,仍是 soft")
        self.assertEqual(out[0]["hard_nodes"], ["N2"], "只有 N2 因保留线转 hard")

    def test_account_already_hard_is_not_marked_again(self):
        """总额度已用尽=四台都 10KB/s,再标保留线不会更严,只会制造假变更。"""
        out = self._plan({"N1": 150, "N2": 150, "N3": 5}, {"N2": (40.0, 1000.0, 50.0)})
        self.assertEqual(out[0]["tier"], "hard")
        self.assertEqual(out[0]["hard_nodes"], [])

    def test_reserve_lifting_produces_a_change_that_removes_it(self):
        """月度重置后必须自己解除 —— 否则处置永不结束。"""
        cur = {"u1": {"nodes": ["N2"], "tier": "soft", "hard_nodes": ["N2"]}}
        out = self._plan({"N1": 0, "N2": 0, "N3": 0}, {}, cur)
        self.assertEqual(out[0]["over"], [], "保留线解除后不该再限任何节点")
        self.assertEqual(out[0]["hard_nodes"], [])

    def test_unknown_node_code_from_api_is_ignored(self):
        out = self._plan({"N1": 0, "N2": 0, "N3": 0}, {"N9": (1.0, 1000.0, 50.0)})
        self.assertEqual(out, [], "面板返回的 code 与 config 对不上时不处置")

    def test_no_reserve_behaves_exactly_as_before(self):
        """向后兼容:不传 reserve 时结果必须与改动前一致。"""
        self.assertEqual(self._plan({"N1": 12, "N2": 3, "N3": 0}, None)[0]["over"], ["N1"])
        self.assertEqual(self._plan({"N1": 0, "N2": 0, "N3": 0}, None), [])


class HardNodesRuleTests(unittest.TestCase):
    """hard_nodes 必须只在它列出的那一台生效。

    这是内核侧的落地判据:名单对了但下发时不分节点,等于保留线把人在
    所有节点都打到 10KB/s —— 而名单上写着 soft,查起来是笔糊涂账。
    """
    # 直接调生产函数。第一版这里照抄了一份分档逻辑,结果是:把 sync_all 改坏
    # (删掉 hard_nodes 判断)之后 16 条测试**全绿** —— 测的是副本,不是它。
    _split = staticmethod(panai_admin.tier_split)

    THR = {"1.1.1.1": {"nodes": ["N1", "N2"], "tier": "soft", "hard_nodes": ["N2"]}}

    def test_listed_node_goes_hard(self):
        self.assertEqual(self._split(self.THR, "N2"), (["1.1.1.1"], []))

    def test_other_node_stays_soft(self):
        self.assertEqual(self._split(self.THR, "N1"), ([], ["1.1.1.1"]))

    def test_record_without_hard_nodes_is_unchanged(self):
        """历史记录没有这个字段,升级不该把既有处置悄悄加重。"""
        old = {"1.1.1.1": {"nodes": ["N1"], "tier": "soft"}}
        self.assertEqual(self._split(old, "N1"), ([], ["1.1.1.1"]))

    def test_hard_tier_still_wins_everywhere(self):
        t = {"1.1.1.1": {"nodes": ["N1", "N2"], "tier": "hard"}}
        self.assertEqual(self._split(t, "N1"), (["1.1.1.1"], []))
        self.assertEqual(self._split(t, "N2"), (["1.1.1.1"], []))

    def test_sync_all_calls_the_shared_implementation(self):
        """锁住"下发路径真的走这个函数"。

        判据必须**剥掉注释**再看:第一版写成 assertIn("hard_nodes", 源码),
        而 hard_nodes 这个词也出现在紧邻的注释里 —— 把分档逻辑整个删掉之后,
        断言仍被注释满足,测试照绿。注释不是代码。
        """
        import inspect
        code_only = "\n".join(
            ln.split("#", 1)[0] for ln in inspect.getsource(panai_admin.sync_all).splitlines())
        self.assertIn("tier_split(", code_only, "sync_all 必须调用共用的分档实现")


class SelfCheckTests(unittest.TestCase):
    """客户端离线自检。这一族测试的存在本身就是 2026-09-07 那次事故的产物:
    原判据埋在 tray.py 的闭包里,没有任何测试能碰到它,于是"判据与自己的
    说明互相矛盾"这种错误活了下来。
    """

    @staticmethod
    def _sc():
        spec = importlib.util.spec_from_file_location(
            "vpn_selfcheck_under_test", ROOT / "src" / "vpn_selfcheck.py")
        m = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = m
        spec.loader.exec_module(m)
        return m

    @staticmethod
    def _cfg(auto_rule, outbounds=("USA-LAX-A1", "USA-LAX-A2"), balancers=("auto",)):
        return {
            "outbounds": [{"tag": t, "settings": {"vnext": [{"address": "192.0.2.1"}]}}
                          for t in outbounds] + [{"tag": "direct"}],
            "routing": {
                "rules": ([auto_rule] if auto_rule else []) + [
                    {"inboundTag": ["socks-USA-LAX-A1"], "outboundTag": "USA-LAX-A1"}],
                "balancers": [{"tag": b, "selector": list(outbounds)} for b in balancers],
            },
        }


    # ---- TUN 豁免的无 root 核对(2026-09-08 新增) ----
    #
    # 背景:TUN 配置是 root-only,而托盘以用户身份跑自检,于是"节点端点已被
    # TUN 豁免"这条最要紧的判据在托盘上永远显示"无法核对"。改用路由裁决兜底。
    # 下面五条里第四条最关键 —— TUN 根本没接管路由时,各端点当然都走物理
    # 网卡,判据必须**弃权**而不是变绿。只验"能通过"会得到一个什么都不检查
    # 也能通过的假绿灯,这正是本项目 2026-08-22 那批缺陷的共同形状。

    _EPS = {"192.0.2.231",
            "192.0.2.234", "192.0.2.233"}

    def _route_verdict(self, fake_dev):
        m = self._sc()
        m.route_dev = fake_dev
        return m, m.tun_exclusion_by_route(set(self._EPS))

    def test_tun_exclusion_by_route_passes_when_excluded(self):
        m = self._sc()
        tun, ctrl = m.TUN_IFACE, m.ROUTE_PROBE_CONTROLS
        _, (ok, detail) = self._route_verdict(
            lambda ip: tun if ip in ctrl else "eth0")
        self.assertIs(ok, True, detail)

    def test_tun_exclusion_by_route_fails_when_one_endpoint_captured(self):
        """单个端点没被豁免就必须变红 —— 2026-09-07 断网正是这一种:
        旧版 vpn-mode 写死三个 IP,漏了 NZL,去连它的流量被 TUN 吃掉。
        """
        m = self._sc()
        tun, ctrl = m.TUN_IFACE, m.ROUTE_PROBE_CONTROLS
        _, (ok, detail) = self._route_verdict(
            lambda ip: tun if (ip in ctrl or ip == "192.0.2.233") else "eth0")
        self.assertIs(ok, False)
        self.assertIn("192.0.2.233", detail)

    def test_tun_exclusion_by_route_fails_when_all_captured(self):
        m = self._sc()
        _, (ok, _) = self._route_verdict(lambda ip: m.TUN_IFACE)
        self.assertIs(ok, False)

    def test_tun_exclusion_abstains_when_tun_routes_nothing(self):
        """对照组的意义:TUN 没接管路由时,端点"直连"什么也证明不了。
        这时给绿灯等于把判据变成空转。必须返回 None(无法核对)。
        """
        _, (ok, detail) = self._route_verdict(lambda ip: "eth0")
        self.assertIsNone(ok)
        self.assertIn("对照组", detail)

    def test_tun_exclusion_abstains_when_route_unavailable(self):
        m = self._sc()
        tun, ctrl = m.TUN_IFACE, m.ROUTE_PROBE_CONTROLS
        _, (ok, _) = self._route_verdict(
            lambda ip: tun if ip in ctrl else None)
        self.assertIsNone(ok)

    def test_auto_route_is_order_sensitive(self):
        """routing 第一条命中就生效。前面插一条 outboundTag 规则,
        后面的 balancer 规则就被彻底架空 —— 这正是那次事故的做法。"""
        sc = self._sc()
        cfg = self._cfg(None)
        cfg["routing"]["rules"] = [
            {"inboundTag": ["socks-auto", "http-auto"], "outboundTag": "USA-LAX-A2"},
            {"inboundTag": ["socks-auto", "http-auto"], "balancerTag": "auto"},
        ]
        self.assertEqual(sc.auto_route(cfg), ("outbound", "USA-LAX-A2"),
                         "必须取第一条,不能因为后面有 balancer 规则就说它跟随 balancer")

    def test_detects_the_2026_09_07_fault_exactly(self):
        """auto 指向 proxy-la,而出站里只有节点码 —— 当天的真实故障态。"""
        sc = self._sc()
        cfg = self._cfg({"inboundTag": ["socks-auto", "http-auto"],
                         "outboundTag": "proxy-la"})
        kind, tag = sc.auto_route(cfg)
        self.assertEqual((kind, tag), ("outbound", "proxy-la"))
        self.assertNotIn(tag, sc.outbound_tags(cfg))
        bad = sc.dangling_route_tags(cfg)
        self.assertIn((0, "proxy-la"), bad, "指向不存在出站的规则必须被列出")

    def test_valid_pin_is_not_a_fault(self):
        """钉在**存在**的出站 = 有人主动选了节点,合理状态,不得报错。"""
        sc = self._sc()
        cfg = self._cfg({"inboundTag": ["socks-auto", "http-auto"],
                         "outboundTag": "USA-LAX-A2"})
        self.assertEqual(sc.dangling_route_tags(cfg), [])

    def test_dangling_balancer_selector_is_caught(self):
        """selector 少一个不会报错,只会让那个节点永远轮不到 —— 必须查出来。"""
        sc = self._sc()
        cfg = self._cfg({"inboundTag": ["socks-auto", "http-auto"],
                         "balancerTag": "auto"})
        cfg["routing"]["balancers"][0]["selector"].append("NZL-AKL-A1")
        self.assertEqual(sc.dangling_balancer_selectors(cfg), [("auto", "NZL-AKL-A1")])

    def test_repair_restores_balancer_when_pointing_nowhere(self):
        sc = self._sc()
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "config.json"
            p.write_text(json.dumps(self._cfg(
                {"inboundTag": ["socks-auto", "http-auto"],
                 "outboundTag": "proxy-la"})), encoding="utf-8")
            ok, msg = sc.repair_restore_balancer(p)
            self.assertTrue(ok, msg)
            cfg = json.loads(p.read_text(encoding="utf-8"))
            self.assertEqual(sc.auto_route(cfg), ("balancer", "auto"))
            # 修复必须留下可回退的备份 —— 改配置不留后路等于赌一把
            self.assertTrue(list(Path(tmp).glob("*.bak-selfcheck-*")))

    def test_repair_refuses_to_override_a_deliberate_node_choice(self):
        """这是本模块的红线:修复绝不改变用户意图。
        auto 指向有效出站 = 用户选了节点,自动修复不得把它抹掉。"""
        sc = self._sc()
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "config.json"
            original = json.dumps(self._cfg(
                {"inboundTag": ["socks-auto", "http-auto"],
                 "outboundTag": "USA-LAX-A2"}))
            p.write_text(original, encoding="utf-8")
            ok, msg = sc.repair_restore_balancer(p)
            self.assertFalse(ok)
            self.assertIn("用户选择", msg)
            self.assertEqual(p.read_text(encoding="utf-8"), original, "文件不得被改动")

    def test_unreadable_config_is_unknown_not_failure(self):
        """"没能核对"必须是第三种状态。折成通过是假绿灯,折成失败是误报,
        两种都会让人学会忽略这一行。"""
        sc = self._sc()
        r = sc.Result("x", "示例", None, "读不到")
        self.assertIsNone(r.ok)
        self.assertFalse(r.failed, "无法核对不算失败")
        head, fatal, degraded, unknown = sc.summarize([r])
        self.assertEqual((fatal, degraded), ([], []))
        self.assertEqual(len(unknown), 1)
        self.assertIn("无法核对", head)
        self.assertIn("❓", sc.format_report([r]))

    def test_fatal_and_degraded_are_separated(self):
        sc = self._sc()
        rs = [sc.Result("a", "致命", False, "", sc.SEV_FATAL),
              sc.Result("b", "降级", False, "", sc.SEV_DEGRADED),
              sc.Result("c", "好的", True, "")]
        head, fatal, degraded, unknown = sc.summarize(rs)
        self.assertEqual([r.id for r in fatal], ["a"])
        self.assertEqual([r.id for r in degraded], ["b"])
        self.assertIn("致命", head)

    def test_tun_expectation_follows_mode_not_a_hardcoded_true(self):
        """原判据无条件要求 TUN active,于是代理模式下永远红。
        新判据必须按 mode 决定 TUN 该不该活。"""
        sc = self._sc()
        with tempfile.TemporaryDirectory() as tmp:
            cfgp = Path(tmp) / "config.json"
            cfgp.write_text(json.dumps(self._cfg(
                {"inboundTag": ["socks-auto", "http-auto"],
                 "balancerTag": "auto"})), encoding="utf-8")
            modep = Path(tmp) / "mode.json"
            modep.write_text(json.dumps({"mode": "proxy"}), encoding="utf-8")
            with mock.patch.object(sc, "service_active", return_value=False), \
                 mock.patch.object(sc, "port_listening", return_value=True), \
                 mock.patch.object(sc, "kernel_version", return_value=(26, 7, 28)):
                rs = sc.collect(cfg_path=cfgp, mode_state=modep)
            ids = {r.id: r for r in rs}
            self.assertIn("tun.consistent", ids, "非 TUN 模式应走一致性判据")
            self.assertNotIn("tun.service", ids, "非 TUN 模式不该要求 TUN 在跑")
            self.assertTrue(ids["tun.consistent"].ok, "TUN 没跑,符合 proxy 模式")


class ConfigBackupTests(unittest.TestCase):
    """配置一键备份与恢复。

    这一族测试守的核心是一条:**不完整的备份必须说出来**。
    这套配置横跨三个权限域,用户身份跑一定读不到 /etc/sing-box。
    一个叫"完整配置备份"却缺 TUN 配置的包,比没有备份更危险 ——
    真要恢复那天,人会以为手里有全套。
    """

    @staticmethod
    def _bk():
        spec = importlib.util.spec_from_file_location(
            "vpn_backup_under_test", ROOT / "src" / "vpn_backup.py")
        m = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = m
        spec.loader.exec_module(m)
        return m

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def _with_items(self, bk, items):
        old = bk.ITEMS
        self.addCleanup(setattr, bk, "ITEMS", old)
        bk.ITEMS = items

    def test_missing_file_makes_the_package_partial_and_is_recorded(self):
        bk = self._bk()
        present = self.root / "present.json"
        present.write_text('{"a":1}', encoding="utf-8")
        self._with_items(bk, [(str(present), "x/present.json", "在的"),
                              (str(self.root / "nope.json"), "x/nope.json", "不在的")])
        tgz, man = bk.create(self.root / "out")
        self.assertTrue(man["partial"], "缺文件就必须标 partial")
        self.assertIn("-partial", tgz.name, "包名要让人一眼看出不是全套")
        self.assertEqual([m["path"] for m in man["missing"]],
                         [str(self.root / "nope.json")])
        self.assertEqual(len(man["files"]), 1)

    def test_complete_package_is_marked_full(self):
        bk = self._bk()
        f = self.root / "a.json"; f.write_text("{}", encoding="utf-8")
        self._with_items(bk, [(str(f), "x/a.json", "唯一一项")])
        tgz, man = bk.create(self.root / "out")
        self.assertFalse(man["partial"])
        self.assertIn("-full", tgz.name)

    def test_package_is_owner_only(self):
        """包里有账号 UUID(VLESS 凭据本体)与节点密钥,绝不能落成 644。
        本项目刚在冷备上栽过一次:/tmp 里一份 644 的全量凭据包躺了 9 天。"""
        bk = self._bk()
        f = self.root / "a.json"; f.write_text("{}", encoding="utf-8")
        self._with_items(bk, [(str(f), "x/a.json", "")])
        tgz, _ = bk.create(self.root / "out")
        self.assertEqual(oct(tgz.stat().st_mode)[-3:], "600")
        self.assertEqual(oct((self.root / "out").stat().st_mode)[-3:], "700")

    def test_verify_catches_tampering(self):
        bk = self._bk()
        f = self.root / "a.json"; f.write_text('{"v":1}', encoding="utf-8")
        self._with_items(bk, [(str(f), "x/a.json", "")])
        tgz, _ = bk.create(self.root / "out")
        self.assertTrue(bk.verify(tgz)[0])
        # 改掉包里的内容,校验必须变红 —— 否则清单里的 sha256 等于没写
        import tarfile, io
        extracted = self.root / "ex"; extracted.mkdir()
        with tarfile.open(tgz, "r:gz") as tf:
            tf.extractall(extracted, filter="data")
        (extracted / "x/a.json").write_text('{"v":666}', encoding="utf-8")
        with tarfile.open(tgz, "w:gz") as tf:
            for p in sorted(extracted.rglob("*")):
                if p.is_file():
                    tf.add(p, arcname=str(p.relative_to(extracted)))
        ok, problems = bk.verify(tgz)
        self.assertFalse(ok)
        self.assertTrue(any("校验和不符" in x for x in problems))

    def test_restore_refuses_a_tampered_package(self):
        bk = self._bk()
        f = self.root / "a.json"; f.write_text("{}", encoding="utf-8")
        self._with_items(bk, [(str(f), "x/a.json", "")])
        tgz, _ = bk.create(self.root / "out")
        with mock.patch.object(bk, "verify", return_value=(False, ["伪造的问题"])):
            ok, log = bk.restore(tgz, dry_run=False)
        self.assertFalse(ok)
        self.assertIn("拒绝恢复", log[0])

    def test_restore_refuses_when_xray_config_fails_its_own_test(self):
        """RUNBOOK 第 2 节:配置校验不过就不要重启。恢复同理 ——
        坏配置写进去再重启,只会让服务以坏配置反复起停。"""
        bk = self._bk()
        f = self.root / "config.json"; f.write_text('{"outbounds":[]}', encoding="utf-8")
        self._with_items(bk, [(str(f), "xray/config.json", "")])
        tgz, _ = bk.create(self.root / "out")
        with mock.patch.object(bk, "_xray_test", return_value=(False, "bad config")):
            ok, log = bk.restore(tgz, dry_run=False)
        self.assertFalse(ok)
        self.assertTrue(any("自检不通过,拒绝恢复" in x for x in log))

    def test_unverifiable_xray_config_is_not_treated_as_passed(self):
        """取不到 xray 二进制时是"没能验",不是"验过了"。
        把没看到折成通过,正是本项目反复栽跟头的那类错误。"""
        bk = self._bk()
        f = self.root / "config.json"; f.write_text("{}", encoding="utf-8")
        self._with_items(bk, [(str(f), "xray/config.json", "")])
        tgz, _ = bk.create(self.root / "out")
        with mock.patch.object(bk, "_xray_test", return_value=(None, "找不到二进制")):
            ok, log = bk.restore(tgz, dry_run=True)
        self.assertTrue(ok, "无法校验不该阻断演练")
        self.assertTrue(any("无法校验" in x for x in log),
                        "但必须在日志里如实说出来,不能静默当成通过")

    def test_dry_run_writes_nothing(self):
        bk = self._bk()
        target = self.root / "live.json"
        target.write_text('{"original":true}', encoding="utf-8")
        self._with_items(bk, [(str(target), "x/live.json", "")])
        tgz, _ = bk.create(self.root / "out")
        target.write_text('{"changed":true}', encoding="utf-8")
        ok, _ = bk.restore(tgz, dry_run=True)
        self.assertTrue(ok)
        self.assertEqual(json.loads(target.read_text(encoding="utf-8")),
                         {"changed": True}, "演练不得写回")

    def test_real_restore_round_trips_and_snapshots_first(self):
        """恢复本身也要能撤销:写回前先给现状拍快照。"""
        bk = self._bk()
        target = self.root / "live.json"
        target.write_text('{"v":1}', encoding="utf-8")
        self._with_items(bk, [(str(target), "x/live.json", "")])
        tgz, _ = bk.create(self.root / "out")
        target.write_text('{"v":2}', encoding="utf-8")
        ok, log = bk.restore(tgz, dry_run=False, snapshot_dir=self.root / "snap")
        self.assertTrue(ok, log)
        self.assertEqual(json.loads(target.read_text(encoding="utf-8")), {"v": 1})
        self.assertTrue(any("已拍快照" in x for x in log))
        self.assertTrue(list((self.root / "snap").glob("panai-config-*.tar.gz")))

    def test_prune_keeps_three(self):
        bk = self._bk()
        d = self.root / "out"; d.mkdir()
        for i in range(6):
            p = d / ("panai-config-2026090%d-000000-full.tar.gz" % i)
            p.write_bytes(b"x")
            os.utime(p, (time.time() - i * 86400, time.time() - i * 86400))
        hold, drop = bk.prune(d, apply=True)
        self.assertEqual(len(hold), 3)
        self.assertEqual(len(drop), 3)
        self.assertEqual(len(list(d.glob("*.tar.gz"))), 3)


class GeoAccuracyTests(unittest.TestCase):
    """归属地精度。这一族守的是三条实测出来的缺陷。"""

    @staticmethod
    def _geo():
        spec = importlib.util.spec_from_file_location(
            "panai_geo_under_test", PANEL_API / "panai_geo.py")
        m = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = m
        spec.loader.exec_module(m)
        return m

    def test_datacenter_beats_carrier_keywords(self):
        """判机房必须**先于**判运营商。

        第一版这条测试拿腾讯云做输入,而 "TENCENT-NET-AP …" 里根本不含
        任何运营商关键词 —— 顺序对它不起作用,测试怎么改代码顺序都是绿的。
        负向测试把这件事暴露了出来:一条证明不了自己声称之事的测试,
        比没有测试更糟,因为它让人以为这里有保护。
        改用**两类关键词都含**的真实机构名:运营商自家的云。
        """
        g = self._geo()
        for as_field in ("AS4809 CHINATELECOM-CTCLOUD China Telecom Cloud Computing",
                         "AS4837 CHINA169-Backbone Unicom Cloud Data Center"):
            blob = as_field.lower()
            self.assertTrue(any(k in blob for k in g._DC_KEYS), as_field)
            self.assertTrue(any(k in blob for k in g._TELECOM_KEYS),
                            "输入必须同时含运营商关键词,否则测不出顺序")
            self.assertEqual(g.classify_network(as_field)[0], g.NET_DATACENTER,
                             "运营商自家的云仍然是机房,不是消费级宽带")
        # 腾讯云单独再验一次:它是最常见的那个,但证明不了顺序
        self.assertEqual(g.classify_network(
            "AS45090 TENCENT-NET-AP Shenzhen Tencent Computer Systems")[0],
            g.NET_DATACENTER)

    def test_mobile_carrier_is_flagged_as_nat(self):
        """移动蜂窝 = 运营商级 NAT。出口 IP 对应省级网关,不是任何一个基站。"""
        g = self._geo()
        for as_field in ("AS56046 CMNET-JIANGSU-AP China Mobile communications corporation",
                         "AS56040 CMNET-GUANGDONG-AP China Mobile communications corporation"):
            nt, nat = g.classify_network(as_field)
            self.assertEqual(nt, g.NET_MOBILE, as_field)
            self.assertTrue(nat, "移动蜂窝必须标成 NAT,否则距离判据会误报")

    def test_fixed_broadband_is_not_nat(self):
        g = self._geo()
        nt, nat = g.classify_network("AS4134 CHINANET-BACKBONE No.31,Jin-rong Street")
        self.assertEqual(nt, g.NET_BROADBAND)
        self.assertFalse(nat)

    def test_carrier_idc_is_not_enough_to_conclude_server(self):
        """运营商 IDC 段同时装着云主机与**企业专线**,不足以判"跑在服务器上"。

        这条是实测逼出来的:第一版把 "idc"/"server" 直接塞进机房关键词,
        结果 11 个账号被判成跑在服务器上,其中包括总经理 ——
        而群里明确说过"机房专线也可以",那多半就是公司自己的专线。
        按那个结论去封号,会封掉在公司专线上正常办公的人。
        拆开之后同一批数据只剩 6 个账号,总经理不在其中。
        """
        g = self._geo()
        for as_field in ("AS4837 UNICOM-SHENZHEN-IDC China Unicom Guangdong IDC",
                         "AS4134 CT-DONGGUAN-IDC CHINANET Guangdong province"):
            nt, _ = g.classify_network(as_field)
            self.assertEqual(nt, g.NET_CARRIER_IDC, as_field)
            self.assertNotIn(nt, g.SERVER_SIDE,
                             "运营商 IDC 段不得用来下「跑在服务器上」的结论")

    def test_real_cloud_still_counts_as_server_side(self):
        """拆分不能把真云厂商一起放过 —— 那样等于把判据关了。"""
        g = self._geo()
        for as_field in ("AS45090 TENCENT-NET-AP Shenzhen Tencent Computer Systems",
                         "AS36352 AS-COLOCROSSING"):
            nt, _ = g.classify_network(as_field)
            self.assertEqual(nt, g.NET_DATACENTER, as_field)
            self.assertIn(nt, g.SERVER_SIDE)

    def test_unknown_network_is_unknown_not_broadband(self):
        """认不出来就说认不出来。默认归到固网会让机房 IP 悄悄变成"合规"。"""
        g = self._geo()
        self.assertEqual(g.classify_network("AS99999 SOMETHING-ELSE")[0], g.NET_UNKNOWN)
        self.assertEqual(g.classify_network("")[0], g.NET_UNKNOWN)


class ImpossibleTravelTests(unittest.TestCase):
    """不可能旅行只能对**位置可信**的 IP 做。

    2026-09-07 主群里有一条"1 分钟内从 China 到 China·Nanjing,相距 1154km,
    折合时速 69291km/h" —— 人没动,动的是移动 NAT 的出口。
    这类误报多了,真的异地共用反而没人看。
    """

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.old = panai_alert.CFG
        self.addCleanup(setattr, panai_alert, "CFG", self.old)
        panai_alert.CFG = {"roster": str(Path(self.tmp.name) / "roster.json"),
                           "alerts": {"types": {"new_ip": False, "multi_country": False,
                                                "over_limit": False, "auto_block": False}}}

    def _run(self, reliable):
        uid = "00000000-0000-4000-8000-000000000001"
        now = int(time.time())
        online = {uid: {"ips": {"1.1.1.1": {"last": now - 600},
                                "2.2.2.2": {"last": now}}}}
        geo = {
            "1.1.1.1": {"cc": "CN", "country": "中国", "city": "深圳市",
                        "lat": 22.54, "lon": 114.06, "geo_reliable": reliable},
            "2.2.2.2": {"cc": "CN", "country": "中国", "city": "南京市",
                        "lat": 32.06, "lon": 118.80, "geo_reliable": reliable},
        }
        roster = {uid: {"name": "总经理专用-001"}}
        hist = {uid: {"ips": {"1.1.1.1": {"first": now - 9999},
                              "2.2.2.2": {"first": now - 9999}}}}
        evs = panai_alert.detect(online, hist, geo, roster)
        return [e for e in evs if e["type"] == "impossible_travel"]

    def test_unreliable_location_produces_no_impossible_travel(self):
        self.assertEqual(self._run(False), [],
                         "移动 NAT 的位置不可用于距离判定")

    def test_reliable_location_still_reports(self):
        """把可信位置也一并静音就等于把这个判据关了 —— 必须仍然报。"""
        hits = self._run(True)
        self.assertEqual(len(hits), 1)
        self.assertIn("疑似异地共用", hits[0]["msg"])

    def test_previous_point_reliability_is_checked_too(self):
        """两道守卫:**当前点**与**上一个点**都要位置可信。

        负向测试发现只拆掉当前点那道,告警仍然不发 —— 因为上一个点那道
        还拦着。这是好事(纵深),但也说明单拆一道测不出问题。
        这条测试专门验第二道:当前点可信、上一个点不可信,必须不报。
        """
        uid = "00000000-0000-4000-8000-000000000001"
        now = int(time.time())
        online = {uid: {"ips": {"1.1.1.1": {"last": now - 600},
                                "2.2.2.2": {"last": now}}}}
        geo = {
            "1.1.1.1": {"cc": "CN", "country": "中国", "city": "深圳市",
                        "lat": 22.54, "lon": 114.06, "geo_reliable": False},
            "2.2.2.2": {"cc": "CN", "country": "中国", "city": "南京市",
                        "lat": 32.06, "lon": 118.80, "geo_reliable": True},
        }
        roster = {uid: {"name": "总经理专用-001"}}
        hist = {uid: {"ips": {"1.1.1.1": {"first": now - 9999},
                              "2.2.2.2": {"first": now - 9999}}}}
        evs = [e for e in panai_alert.detect(online, hist, geo, roster)
               if e["type"] == "impossible_travel"]
        self.assertEqual(evs, [], "上一个点位置不可信时同样不能算距离")


class ViolationKindTests(unittest.TestCase):
    def test_datacenter_is_classified_from_net_type_not_keywords(self):
        """同一个 IP,画像页与告警必须说同一件事。
        两处各用关键词判一遍,迟早漂移成两种结论。

        注意判定结果是「机房接入」而不是笼统的「外网登录」:
        机房接入说的是"账号跑在服务器上",与"人在哪登录"是两件事,
        处置也分开配(server_source_action / action)。合成一类的后果是
        要么为了拦服务器接入把出差的人一起限速,要么反过来一起放行。
        """
        g = {"net_type": "datacenter", "isp": "China Telecom", "cc": "CN",
             "region": "Guangdong"}
        self.assertEqual(panai_alert._violation_kind(g, {"cc": "CN"}), "机房接入")

    def test_third_party_proxy_is_its_own_kind(self):
        """第三方代理商与机房分开:机房可能是公司自己的跳板,代理商不是。"""
        g = {"net_type": "proxy", "isp": "NordVPN", "cc": "NL"}
        self.assertEqual(panai_alert._violation_kind(g, {"cc": "CN"}),
                         "第三方代理接入")

    def test_location_kinds_are_unchanged(self):
        """地点类判定不受这次拆分影响 —— 它们仍然只提示不处置。"""
        g = {"net_type": "broadband", "isp": "China Telecom", "cc": "CN",
             "region": "Jiangsu"}
        self.assertEqual(
            panai_alert._violation_kind(g, {"cc": "CN", "region": "Guangdong"}),
            "异地登录")

    def test_mobile_is_judged_by_location_not_called_foreign(self):
        g = {"net_type": "mobile", "isp": "China Mobile", "cc": "CN",
             "region": "Jiangsu"}
        self.assertEqual(
            panai_alert._violation_kind(g, {"cc": "CN", "region": "Guangdong"}),
            "异地登录")

    def test_missing_net_type_falls_back_to_keywords(self):
        """老缓存没有 net_type。升级不该让判定凭空消失。"""
        g = {"isp": "Some Cloud", "as": "AS64500 SOMECLOUD", "cc": "CN"}
        self.assertEqual(panai_alert._violation_kind(g, {"cc": "CN"}), "外网登录")


class ChainSelfProxyTests(unittest.TestCase):
    """我方节点自代理:**只提示,绝不封号**(用户 2026-09-08 定)。

    改这条口径是有实据的:2026-08-25 方案专用某号被这个判据封停,
    4 小时后人工核实"触发源确认为运维排障流量误经我方节点
    自代理,非账号方二次代理",只能人工恢复。
    这个信号会被我方自身流量触发,不该有封号权。

    真正的阻断在内核:四台的 nft node4 集合丢弃节点间 443 互访
    (实测两个方向都不通)。检测保留,是为了那道防护失效时能被看见。
    """

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.old = panai_alert.CFG
        self.addCleanup(setattr, panai_alert, "CFG", self.old)
        self.NODE = "192.0.2.10"
        panai_alert.CFG = {
            "roster": str(Path(self.tmp.name) / "roster.json"),
            "nodes": [{"code": "N1", "address": self.NODE}],
            "never_auto_disable_groups": ["总经理专用", "董事长专用", "CTO专用",
                                          "全栈专用", "架构专用", "管理专用",
                                          "AI专用", "服务器专用", "会议室专用"],
            "alerts": {"network_watch": {
                "patterns": ["开发专用-", "总经理专用-", "服务器专用-",
                             "会议室专用-", "董事长专用-", "管理专用-"],
                "require": {"cc": "CN"}}},
        }

    def _vio(self, name):
        uid = "00000000-0000-4000-8000-000000000001"
        online = {uid: {"ips": {self.NODE: {"last": 9999999999}}}}
        roster = {uid: {"name": name}}
        return panai_alert.network_violations(online, {}, roster), roster

    def test_self_proxy_never_bans_any_account(self):
        """职能组也不封。这是本条口径的全部内容 ——
        判据会被我方自身流量触发,对谁都不该有封号权。"""
        for name in ("开发专用-007", "外援专用-001", "方案专用-005",
                     "总经理专用-001", "服务器专用-002"):
            vio, roster = self._vio(name)
            if not vio:
                continue                      # 不在检测名单里的组
            self.assertTrue(vio[0]["chain"], name)
            self.assertFalse(vio[0].get("disable"), "%s 不得封号" % name)
            self.assertFalse(vio[0].get("kick"), "%s 不得断线" % name)

    def test_self_proxy_alert_says_not_banned_and_asks_for_human_check(self):
        vio, roster = self._vio("开发专用-007")
        e = panai_alert.network_events(vio, roster, {})[0]
        self.assertEqual(e["type"], "network_violation")
        self.assertNotIn("已被系统封停", e["msg"])
        self.assertIn("仅提示,不封号", e["msg"])
        self.assertIn("请人工核实", e["msg"],
                      "误封过一次,通知必须提醒人去分辨是哪一种")
        self.assertNotIn("启用账号", e["msg"], "没被封的号不该给解封步骤")

    def test_detection_itself_is_kept(self):
        """降为只提示不等于不再检测 —— 内核那道防护失效时,这是唯一的可见性。"""
        vio, _ = self._vio("开发专用-007")
        self.assertEqual(len(vio), 1)
        self.assertTrue(vio[0]["chain"])


class MaxIpsBanStillActiveTests(unittest.TestCase):
    """自代理降为只提示之后,**并发超限仍然封号** —— 别把两件事一起关掉。"""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.old = panai_admin.CFG
        self.addCleanup(setattr, panai_admin, "CFG", self.old)
        panai_admin.CFG = {"roster": str(Path(self.tmp.name) / "roster.json")}

    def test_over_concurrency_still_produces_ban_candidates(self):
        uid = "00000000-0000-4000-8000-000000000001"
        now = int(time.time())
        roster = {uid: {"name": "开发专用-007", "max_ips": 5, "enable": True}}
        online = {uid: {"ips": {"198.51.100.%d" % i: {"last": now}
                                for i in range(7)}}}
        out = panai_admin.enforce_max_ips(online, {}, roster)
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["max_ips"], 5)
        self.assertEqual(len(out[0]["ips"]), 7)


class TrafficAccountingTests(unittest.TestCase):
    """跨月基线与日志解析。两条都是 2026-09-09 从"conn-history 有缺口"
    这个现象一路查下去挖出来的 —— 现象在连接历史,病根一个在计量、
    一个在正则。
    """

    GB = 2 ** 30

    @staticmethod
    def _rollover(store, period, totals, keep_baseline=True):
        """复刻 panai_node_quota.collect 的跨月 + 累加两步。"""
        store = copy.deepcopy(store)
        if store.get("period") != period:
            if keep_baseline:
                prev = store.get("nodes") or {}
                store = {"period": period,
                         "nodes": {c: {u: {"used": 0,
                                           "last": int((r or {}).get("last") or 0)}
                                       for u, r in (b or {}).items()}
                                   for c, b in prev.items()}}
            else:                     # 修复前的行为,只用于证明它确实会算错
                store = {"period": period, "nodes": {}}
        for code, cur in totals.items():
            book = store["nodes"].setdefault(code, {})
            for uuid, total in cur.items():
                rec = book.setdefault(uuid, {"used": 0, "last": 0})
                if total < rec["last"]:
                    rec["used"] += total
                else:
                    rec["used"] += total - rec["last"]
                rec["last"] = total
        return store

    def _used(self, store):
        return store["nodes"]["A1"]["u1"]["used"] / self.GB

    def _aug(self):
        return {"period": "2026-08",
                "nodes": {"A1": {"u1": {"used": 6 * self.GB, "last": 6 * self.GB}}}}

    def test_rollover_keeps_counter_baseline(self):
        """跨月只清 used,last 必须留下当基线。

        清掉 last,新月第一次轮询算的就是 total-0 = 自 xray 启动以来的全部
        累计,整月的账在月初一次性砸到新月头上。2026-09-09 实测现场:
        管理专用-001 四台 used 与原始计数器完全相等,而它在全部归档日志里
        一行都没有 —— 流量发生在日志保留窗口之外,却被记成本月用量。
        """
        s = self._rollover(self._aug(), "2026-09", {"A1": {"u1": 6 * self.GB}})
        self.assertAlmostEqual(self._used(s), 0.0, places=2)

    def test_old_rollover_really_was_wrong(self):
        """反过来钉住:不保留基线时确实会把上月的账算进本月。
        没有这一条,上面那条测的可能是一个本来就对的实现。
        """
        s = self._rollover(self._aug(), "2026-09", {"A1": {"u1": 6 * self.GB}},
                           keep_baseline=False)
        self.assertAlmostEqual(self._used(s), 6.0, places=2)

    def test_rollover_then_real_usage_counts_only_delta(self):
        s = self._rollover(self._aug(), "2026-09", {"A1": {"u1": 6 * self.GB}})
        s = self._rollover(s, "2026-09", {"A1": {"u1": 8 * self.GB}})
        self.assertAlmostEqual(self._used(s), 2.0, places=2)

    def test_counter_reset_still_accumulates(self):
        """计数器回退 = xray 重启,回退后的读数要整段加上,不能算成负数。"""
        s = self._rollover(self._aug(), "2026-09", {"A1": {"u1": 6 * self.GB}})
        s = self._rollover(s, "2026-09", {"A1": {"u1": 8 * self.GB}})
        s = self._rollover(s, "2026-09", {"A1": {"u1": 1 * self.GB}})
        self.assertAlmostEqual(self._used(s), 3.0, places=2)

    def test_brand_new_account_is_fully_counted(self):
        """全新账号的计数器本来就从 0 起,它的读数就是它的用量,不能被基线吃掉。"""
        s = self._rollover({"period": "2026-09", "nodes": {}}, "2026-09",
                           {"A1": {"u1": 5 * self.GB}})
        self.assertAlmostEqual(self._used(s), 5.0, places=2)

    # ---- access.log 解析 ----

    def _ip(self, line):
        m = panai_conn._RE_XRAY.match(line)
        return m.group("ip") if m else None

    def test_parser_accepts_tcp_udp_prefixed_source(self):
        """xray 对 UDP 连接写的是 "from tcp:<ip>:<port> accepted udp:..."。
        原正则要求 from 后直接跟 IP,这类行整段漏掉 —— 2026-09-09 实测
        A1 漏 72 行、A2 147 行、NZL 13 行。
        """
        self.assertEqual(self._ip(
            "2026/09/09 00:40:12.082722 from tcp:5.6.7.8:11541 accepted "
            "udp:9.9.9.9:123 [vless-in >> direct] email: bbb"), "5.6.7.8")
        self.assertEqual(self._ip(
            "2026/09/09 00:40:12.082722 from udp:5.6.7.9:11541 accepted "
            "udp:9.9.9.9:123 [vless-in >> direct] email: ccc"), "5.6.7.9")

    def test_parser_takes_source_not_destination(self):
        """目的地也是 IP 时必须仍然抓来源。抓错了,连接历史记的就是
        用户访问了哪里,异地登录判定会拿目的地当用户位置。
        """
        self.assertEqual(self._ip(
            "2026/09/09 00:00:03.579386 from tcp:11.22.33.44:64370 accepted "
            "tcp:55.66.77.88:80 [vless-in >> direct] email: ddd"), "11.22.33.44")

    def test_parser_still_handles_plain_and_ipv6(self):
        self.assertEqual(self._ip(
            "2026/09/09 00:00:26.995330 from 1.2.3.4:51831 accepted "
            "tcp:chatgpt.com:443 [vless-in >> direct] email: aaa"), "1.2.3.4")
        self.assertEqual(self._ip(
            "2026/09/09 00:00:03.579386 from tcp:[2001:db8::1]:64370 accepted "
            "tcp:1.1.1.1:80 [vless-in >> direct] email: eee"), "[2001:db8::1]")


class IdentityMappingTests(unittest.TestCase):
    """email(Xray 统计主键)与 uuid 的互转。

    2026-09-09 起 email 从 UUID 改成账号名 —— UUID 就是 VLESS 凭据本体,
    而 access.log 每行都带 email。改它牵动计量、配额、并发封号三条链路。
    """

    ROSTER = {
        "11111111-1111-4111-8111-111111111111": {"name": "开发专用-007"},
        "00000000-0000-4000-8000-000000000002": {"name": "AI专用-001"},
        "00000000-0000-4000-8000-000000000004": {"name": ""},           # 无名
        "00000000-0000-4000-8000-000000000005": {"name": "坏 名 字"},    # 含空白
    }

    def _idx(self):
        return panai_identity.build_index(self.ROSTER)

    def test_both_forms_resolve_during_migration(self):
        """迁移窗口内两种形态并存 —— 只认一种,另一种就会被算成
        「这个账号没有流量」。空结果被当成零,本项目最爱栽的那个跟头。
        """
        idx = self._idx()
        uid = "11111111-1111-4111-8111-111111111111"
        self.assertEqual(panai_identity.uuid_for(uid, idx), uid, "旧形态(uuid)必须认")
        self.assertEqual(panai_identity.uuid_for("开发专用-007", idx), uid, "新形态(名字)必须认")

    def test_unknown_email_returns_none_not_a_default(self):
        """认不出来必须返回 None。返回一个看似合理的默认值,
        等于把某个人的流量记到别人头上。
        """
        self.assertIsNone(panai_identity.uuid_for("查无此人", self._idx()))
        self.assertIsNone(panai_identity.uuid_for(None, self._idx()))

    def test_alias_rejects_names_that_would_break_the_stats_key(self):
        """email 原样出现在 user>>><email>>>traffic 里,也会传给 xray api。
        带空白/引号/反斜杠/尖括号或 >>> 的名字会把键或命令拆坏。
        """
        for bad in ("坏 名 字", 'a"b', "a'b", "a\\b", "a<b", "a>>>b", "", "   "):
            self.assertIsNone(panai_identity.safe_alias(bad), f"{bad!r} 不该被接受")
        self.assertEqual(panai_identity.safe_alias("开发专用-007"), "开发专用-007")

    def test_alias_rejects_a_name_that_is_itself_a_uuid(self):
        """名字若恰好长得像 uuid,用它当别名就等于没改 —— 明文凭据照样进日志。"""
        self.assertIsNone(
            panai_identity.safe_alias("11111111-1111-4111-8111-111111111111"))

    def test_email_for_falls_back_to_uuid_when_name_unusable(self):
        """名字不可用时回落到 uuid:宁可这一个账号继续用旧形态,
        也不要写进一个会把统计键拆坏的值。
        """
        self.assertEqual(
            panai_identity.email_for("00000000-0000-4000-8000-000000000004",
                                     {"name": ""}),
            "00000000-0000-4000-8000-000000000004")
        self.assertEqual(
            panai_identity.email_for("00000000-0000-4000-8000-000000000005",
                                     {"name": "坏 名 字"}),
            "00000000-0000-4000-8000-000000000005")
        self.assertEqual(
            panai_identity.email_for("11111111-1111-4111-8111-111111111111",
                                     {"name": "开发专用-007"}), "开发专用-007")

    def test_index_never_maps_an_unsafe_name(self):
        idx = self._idx()
        self.assertNotIn("坏 名 字", idx)
        self.assertNotIn("", idx)


class EmailMigrationReadersTests(unittest.TestCase):
    """email 从 uuid 换成账号名之后,三条读取链路必须仍按 uuid 归集。

    这一族测试盯的是本次迁移最大的风险:所有调用方都按 uuid 取数,
    而节点回报的键变成了名字。少归一一处,那一处就会**静默地**
    看到"零" —— 零流量(配额失效)、零在线 IP(永不封号)、
    或者把同一个人记成两个人(连接历史分叉)。三处都不会报错。
    """

    U1 = "11111111-1111-4111-8111-111111111111"
    U2 = "00000000-0000-4000-8000-000000000002"
    ROSTER = {U1: {"name": "开发专用-007"}, U2: {"name": "AI专用-001"}}

    def _idx(self):
        return panai_identity.build_index(self.ROSTER)

    # ---- 链路一:在线 IP(唯一会封号的那条规则的输入)----

    def test_online_map_keys_are_uuid_after_migration(self):
        """并发超限是本项目唯一会封号的规则,它的输入就是这张表。
        表若以名字为键,enforce_max_ips 按 uuid 取到空 —— 于是所有人
        并发多少都不会被封,而且日志里一片安静。
        """
        idx = self._idx()
        per_node = {"开发专用-007": {"1.2.3.4": 100, "5.6.7.8": 200}}
        m = {}
        for email, ips in per_node.items():
            uid = panai_identity.uuid_for(email, idx)
            self.assertIsNotNone(uid, "账号名必须能映射回 uuid")
            m.setdefault(uid, {"ips": {}})["ips"].update(ips)
        self.assertIn(self.U1, m)
        self.assertEqual(len(m[self.U1]["ips"]), 2)

    def test_over_concurrency_still_bans_when_email_is_a_name(self):
        """端到端:节点按名字回报在线 IP,封号候选仍要算得出来。"""
        idx = self._idx()
        uid = panai_identity.uuid_for("开发专用-007", idx)
        now = int(time.time())
        online = {uid: {"ips": {"198.51.100.%d" % i: {"last": now} for i in range(7)}}}
        roster = {uid: {"name": "开发专用-007", "max_ips": 5, "enable": True}}
        with tempfile.TemporaryDirectory() as tmp:
            panai_admin.CFG = {"roster": str(Path(tmp) / "roster.json")}
            out = panai_admin.enforce_max_ips(online, {}, roster)
        self.assertEqual(len(out), 1, "迁移后并发超限必须仍能产出封号候选")
        self.assertEqual(out[0]["name"], "开发专用-007")

    # ---- 链路二:连接历史 ----

    def test_access_log_ingest_keys_by_uuid(self):
        hist = {}
        line = ("2026/09/09 10:00:00.000000 from 203.0.113.9:1234 accepted "
                "tcp:example.com:443 [vless-in >> direct] email: 开发专用-007")
        panai_conn._ingest_xray(line, "USA-LAX-A1", hist, self._idx())
        self.assertIn(self.U1, hist, "日志里的账号名必须归到 uuid")
        self.assertNotIn("开发专用-007", hist, "不能同时以名字为键 —— 一个人会变两个人")

    def test_access_log_unknown_email_is_dropped_not_misfiled(self):
        """名册里查不到的 email 不能被当成一个新账号塞进历史库。"""
        hist = {}
        line = ("2026/09/09 10:00:00.000000 from 203.0.113.9:1234 accepted "
                "tcp:example.com:443 [vless-in >> direct] email: 查无此人")
        panai_conn._ingest_xray(line, "USA-LAX-A1", hist, self._idx())
        self.assertEqual(hist, {}, "归属不明的记录不该凭空造出一个账号")

    def test_ingest_without_index_keeps_old_behaviour(self):
        """不传索引时维持原样 —— 迁移是分步的,不能要求所有调用方同时改。"""
        hist = {}
        line = ("2026/09/09 10:00:00.000000 from 203.0.113.9:1234 accepted "
                "tcp:example.com:443 [vless-in >> direct] email: %s" % self.U1)
        panai_conn._ingest_xray(line, "USA-LAX-A1", hist)
        self.assertIn(self.U1, hist)


class LocationFixTests(unittest.TestCase):
    """设备自报坐标(GNSS 签到)。

    这一层要守住的不是"能不能收到坐标",而是**收到的坐标有没有被如实标注**。
    浏览器在没有 GPS 的台式机上照样会回一个坐标(走 WiFi/IP,accuracy 三万米),
    如果因为"它是从定位页来的"就统一标成卫星级,那正是本项目最常见的那类
    缺陷:做了,但验的不是那件事。
    """

    U1 = "00000000-0000-4000-8000-000000000001"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        panai_locfix.init({"roster": os.path.join(self.tmp.name, "roster.json"),
                           "sub_base": "https://sub.example/"})

    def _token(self):
        return panai_locfix.invite(self.U1)["token"]

    def test_source_is_derived_from_accuracy_not_from_entry_point(self):
        """来源标签由 accuracy 反推。反过来做就会把 30km 的 WiFi 定位标成卫星级。"""
        self.assertEqual(panai_locfix.classify(8.4), "gnss")
        self.assertEqual(panai_locfix.classify(50), "gnss")
        self.assertEqual(panai_locfix.classify(51), "wifi")
        self.assertEqual(panai_locfix.classify(500), "wifi")
        self.assertEqual(panai_locfix.classify(501), "coarse")
        self.assertEqual(panai_locfix.classify(30000), "coarse")

    def test_report_without_usable_accuracy_is_refused(self):
        """没有精度的坐标不知道多准,下游只会当成准的 —— 宁可没有。"""
        for bad in (None, 0, -1, "abc", float("nan"), float("inf")):
            with self.subTest(accuracy=bad):
                self.assertIsNone(panai_locfix.classify(bad))
                with self.assertRaises(ValueError):
                    panai_locfix.report(self._token(),
                                        {"lat": 22.5, "lon": 114.0, "accuracy": bad})

    def test_coarse_fix_is_refused_not_stored(self):
        """>50m 一律不入库。客户满世界跑,一个 ±30km 的坐标连城市都可能错,
        存下来只会被当成"知道他在哪"。"""
        with self.assertRaises(panai_locfix.NotAccurateEnough):
            panai_locfix.report(self._token(),
                                {"lat": 39.9042, "lon": 116.4074, "accuracy": 30000})
        self.assertIsNone(panai_locfix.fix_for(self.U1), "粗定位不该入库")

    def test_refused_fix_is_recorded_as_attempt_not_silence(self):
        """未达标要留痕。少了它,"从没点过"和"点了只到 ±800m"长得一模一样。"""
        with self.assertRaises(panai_locfix.NotAccurateEnough):
            panai_locfix.report(self._token(), {"lat": 22.5, "lon": 114.0, "accuracy": 800})
        att = panai_locfix.attempt_for(self.U1)
        self.assertEqual(att["count"], 1)
        self.assertEqual(att["best_accuracy_m"], 800)
        self.assertEqual(att["reason"], "no_gnss")

    def test_failed_attempt_does_not_burn_the_link(self):
        """未达标**不消耗链接** —— 室内必然失败,一次性链接会逼管理员
        为每个客户反复补发。客户走到室外要能用同一条链接重试。"""
        t = self._token()
        for _ in range(3):
            with self.assertRaises(panai_locfix.NotAccurateEnough):
                panai_locfix.report(t, {"lat": 22.5, "lon": 114.0, "accuracy": 900})
        self.assertEqual(panai_locfix.attempt_for(self.U1)["count"], 3)
        # 同一条链接最终达标,必须能成功
        self.assertTrue(panai_locfix.report(t, {"lat": 22.5, "lon": 114.0, "accuracy": 12})["ok"])
        # 达标后链接才失效
        with self.assertRaises(ValueError):
            panai_locfix.report(t, {"lat": 22.5, "lon": 114.0, "accuracy": 12})

    def test_success_clears_previous_attempt(self):
        """达标后要清掉失败记录,否则面板会同时显示"已达标"和"未达标"。"""
        t = self._token()
        with self.assertRaises(panai_locfix.NotAccurateEnough):
            panai_locfix.report(t, {"lat": 22.5, "lon": 114.0, "accuracy": 900})
        panai_locfix.report(t, {"lat": 22.5, "lon": 114.0, "accuracy": 12})
        self.assertIsNone(panai_locfix.attempt_for(self.U1))

    def test_approximate_permission_is_diagnosed_separately(self):
        """iOS/Android 的「大致位置」(~1-3km)是**授权档位问题**,再等也没用。

        把它和"信号差"合并成一句"定位失败",客户会对着一个永远收敛不了的
        页面白等 —— 这一档必须单独诊断成 approximate,指向系统设置。
        """
        with self.assertRaises(panai_locfix.NotAccurateEnough) as cm:
            panai_locfix.report(self._token(), {"lat": 22.5, "lon": 114.0, "accuracy": 2500})
        self.assertEqual(cm.exception.hint_key, "approximate")
        self.assertIn("精确位置", str(cm.exception))
        self.assertEqual(panai_locfix.attempt_for(self.U1)["reason"], "approximate")

    def test_customer_facing_hints_contain_no_markdown(self):
        """这些提示经 JSON 送到页面,页面用 textContent 渲染 —— **纯文本**。

        写 `**手机**` 只会让客户看到一串星号。2026-09-12 真机验证时在
        no_gnss 那条上看到了:"请改用**手机**在**室外或窗边**重试"。
        强调靠措辞,不靠标记。同类错误本项目已犯过(GTK 纯文本对话框里写
        markdown),判据放在这里免得再犯。
        """
        import re as _re
        for acc in (2500, 800, 120, 60):
            _, hint = panai_locfix._hint_for(acc)
            with self.subTest(accuracy=acc):
                self.assertNotIn("**", hint, "提示里有 markdown 粗体标记")
                self.assertIsNone(_re.search(r"(?<!\*)\*(?!\*)", hint),
                                  "提示里有裸星号")
                self.assertNotIn("`", hint, "提示里有反引号")

    def test_hint_distinguishes_all_three_failure_causes(self):
        """三种成因的处置完全不同,判据必须分得开。"""
        self.assertEqual(panai_locfix._hint_for(2500)[0], "approximate")   # 改授权
        self.assertEqual(panai_locfix._hint_for(800)[0], "no_gnss")        # 换手机
        self.assertEqual(panai_locfix._hint_for(120)[0], "converging")     # 去室外等

    def test_accept_threshold_is_the_stated_50m(self):
        """门槛就是 50m。边界两侧都要验 —— 只验通过侧会漏掉 off-by-one。"""
        self.assertEqual(panai_locfix.ACCEPT_MAX_M, 50.0)
        self.assertTrue(panai_locfix.report(
            self._token(), {"lat": 22.5, "lon": 114.0, "accuracy": 50})["ok"])
        with self.assertRaises(panai_locfix.NotAccurateEnough):
            panai_locfix.report(self._token(), {"lat": 22.5, "lon": 114.0, "accuracy": 50.1})

    def test_invite_survives_timezone_gap(self):
        """客户跨时区,链接多半隔几小时才从邮件里点开。15 分钟等于必然失效。"""
        self.assertGreaterEqual(panai_locfix.INVITE_TTL, 6 * 3600)

    def test_invite_token_is_single_use(self):
        """token 一次性。留着能重放就等于一条长期凭据。"""
        t = self._token()
        panai_locfix.report(t, {"lat": 22.5, "lon": 114.0, "accuracy": 9})
        with self.assertRaises(ValueError):
            panai_locfix.report(t, {"lat": 1, "lon": 1, "accuracy": 9})

    def test_expired_invite_is_refused(self):
        """过期链接必须失效 —— 它会经微信/飞书转发,活得越久面越大。"""
        t = panai_locfix.invite(self.U1, ttl=-1)["token"]
        with self.assertRaises(ValueError):
            panai_locfix.report(t, {"lat": 22.5, "lon": 114.0, "accuracy": 9})

    def test_forged_token_is_refused(self):
        for bad in ("0" * 32, "short", "", None, "../../etc/passwd"):
            with self.subTest(token=bad):
                with self.assertRaises(ValueError):
                    panai_locfix.report(bad, {"lat": 1, "lon": 1, "accuracy": 9})

    def test_coordinates_outside_earth_are_refused(self):
        for lat, lon in ((91, 0), (-91, 0), (0, 181), (0, -181)):
            with self.subTest(lat=lat, lon=lon):
                with self.assertRaises(ValueError):
                    panai_locfix.report(self._token(),
                                        {"lat": lat, "lon": lon, "accuracy": 9})

    def test_self_reported_flag_always_set(self):
        """界面要能标出"不可验证"。标记丢了,米级坐标会被当成铁证。"""
        panai_locfix.report(self._token(), {"lat": 22.5, "lon": 114.0, "accuracy": 9})
        self.assertIs(panai_locfix.fix_for(self.U1)["self_reported"], True)

    def test_location_is_refused_as_enforcement_input(self):
        """中心守卫:自报坐标不得进处置链。

        决令是「所有账号允许全球网络登录」,而这个值还可被模拟定位伪造 ——
        接进封号链等于给伪造者一个开关。守卫写在代码里,不靠人记。
        """
        for purpose in ("auto ban", "limit speed", "封号", "限速", "disable user", ""):
            with self.subTest(purpose=purpose):
                with self.assertRaises(panai_locfix.EnforcementRefused):
                    panai_locfix.assert_not_enforcement(purpose)
        self.assertTrue(panai_locfix.assert_not_enforcement("panel display"))

    def test_retention_purges_old_fixes(self):
        panai_locfix.report(self._token(), {"lat": 22.5, "lon": 114.0, "accuracy": 9})
        stale = panai_locfix._load("loc-fix.json", {})
        stale[self.U1]["ts"] = int(time.time()) - (panai_locfix.RETAIN_DAYS + 1) * 86400
        panai_locfix._save("loc-fix.json", stale)
        self.assertEqual(panai_locfix.purge_expired(), 1)
        self.assertIsNone(panai_locfix.fix_for(self.U1))

    def test_forget_removes_both_fix_and_attempts(self):
        """客户要求的是"删掉我的位置数据",不是"删掉其中一部分"。
        只删坐标会留下一条带 IP/UA 的尝试记录。"""
        t = self._token()
        with self.assertRaises(panai_locfix.NotAccurateEnough):
            panai_locfix.report(t, {"lat": 22.5, "lon": 114.0, "accuracy": 900})
        panai_locfix.report(t, {"lat": 22.5, "lon": 114.0, "accuracy": 9})
        # 先人为造一条尝试,确认两者都会被清掉
        t2 = self._token()
        with self.assertRaises(panai_locfix.NotAccurateEnough):
            panai_locfix.report(t2, {"lat": 22.5, "lon": 114.0, "accuracy": 900})
        self.assertTrue(panai_locfix.forget(self.U1)["removed"])
        self.assertIsNone(panai_locfix.fix_for(self.U1))
        self.assertIsNone(panai_locfix.attempt_for(self.U1), "尝试记录也必须删掉")

    def test_retention_also_purges_stale_attempts(self):
        """未达标记录同样带着客户 IP 与 UA,不能无限累积 ——
        那等于留了一份没人记得、也没承诺过保留期的个人数据。"""
        with self.assertRaises(panai_locfix.NotAccurateEnough):
            panai_locfix.report(self._token(), {"lat": 22.5, "lon": 114.0, "accuracy": 900})
        att = panai_locfix._load("loc-attempts.json", {})
        att[self.U1]["last_ts"] = int(time.time()) - (panai_locfix.RETAIN_DAYS + 1) * 86400
        panai_locfix._save("loc-attempts.json", att)
        self.assertEqual(panai_locfix.purge_expired(), 1)
        self.assertIsNone(panai_locfix.attempt_for(self.U1))

    def test_page_only_renders_locator_for_a_valid_token(self):
        """无效 token 不该拿到定位代码;有效 token 的页面不许残留占位符。"""
        t = self._token()
        good = panai_locfix.page_html(t)
        self.assertIn(t, good)
        self.assertIn("watchPosition", good)
        self.assertIn("isSecureContext", good)   # 非 HTTPS 必须显式报错,不能静默失败
        for placeholder in ("__TOKEN__", "__RETAIN__", "__ACCEPT__", "__APPROX__"):
            self.assertNotIn(placeholder, good)
        bad = panai_locfix.page_html("0" * 32)
        self.assertNotIn("watchPosition", bad)

    def test_rendering_the_page_does_not_consume_the_token(self):
        """刷新一次页面就把自己的 token 烧了,是个只会在现场出现的故障。"""
        t = self._token()
        panai_locfix.page_html(t)
        panai_locfix.page_html(t)
        self.assertEqual(panai_locfix.report(
            t, {"lat": 22.5, "lon": 114.0, "accuracy": 9})["ok"], True)


class IspOrgCleanupTests(unittest.TestCase):
    """IPtoASN 的机构名带**公司注册地址**,它不是位置。

    AS4134 的原串是 "CHINANET-BACKBONE No.31,Jin-rong Street" —— 中国电信在
    北京金融街 31 号的登记地址。面板原来把它直接拼进「归属地」列,于是广东的
    IP 显示成 Jin-rong Street,全国电信用户看起来都在同一条街上。
    """

    def test_registration_address_is_stripped(self):
        self.assertEqual(
            panai_geo.clean_org("CHINANET-BACKBONE No.31,Jin-rong Street"), "中国电信")
        self.assertNotIn(
            "Jin-rong", panai_geo.clean_org("CHINANET-BACKBONE No.31,Jin-rong Street"))

    def test_major_carriers_are_readable(self):
        self.assertEqual(panai_geo.clean_org("CHINA UNICOM China169 Backbone"), "中国联通")
        self.assertEqual(panai_geo.clean_org("China Mobile Communications Corporation"), "中国移动")

    def test_unknown_org_keeps_its_name_minus_address(self):
        """不认识的机构原样留,只砍地址尾巴 —— 猜出来的机构名会让 net_type 判错。"""
        self.assertEqual(panai_geo.clean_org("Cloudflare, Inc."), "Cloudflare")
        self.assertEqual(panai_geo.clean_org("HUAWEI CLOUDS"), "HUAWEI CLOUDS")

    def test_empty_org_returns_none_not_a_guess(self):
        self.assertIsNone(panai_geo.clean_org(""))
        self.assertIsNone(panai_geo.clean_org(None))

    def test_schema_bumped_so_cached_ips_are_requeried(self):
        """加了 isp_short 就必须升 SCHEMA,否则新字段只对新 IP 生效,
        老 IP 永远停在旧结论上 —— "精度提高了"对现有账号全是假的。"""
        self.assertGreaterEqual(panai_geo.SCHEMA, 8)



class LocationPageGlobalTests(unittest.TestCase):
    """授权页本身。客户在地球另一端,页面是**唯一**能指导他的东西 ——
    页面里少一句话,换来的就是一通跨时区的电话。"""

    U1 = "00000000-0000-4000-8000-000000000001"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        panai_locfix.init({"roster": os.path.join(self.tmp.name, "roster.json"),
                           "sub_base": "https://sub.example/"})
        self.page = panai_locfix.page_html(panai_locfix.invite(self.U1)["token"])

    def test_page_is_bilingual(self):
        """客户遍布全球,纯中文页面对相当一部分人等于打不开。"""
        self.assertIn("Location verification", self.page)
        self.assertIn("Precise Location", self.page)
        self.assertIn("satellite fix", self.page.lower())

    def test_page_javascript_actually_parses(self):
        """**页面的 JS 必须真能解析,而不只是"文本里有这些字符串"。**

        2026-09-12 上线当天:页面渲染完全正常、所有 assertIn 判据全绿,
        但按钮点了毫无反应 —— PAGE 是普通三引号串,里面写给 JavaScript 的
        `\n` 被 Python 在导入时吃掉变成了真换行,28 处 JS 字符串字面量被
        换行截断,整个 <script> 语法错误,btn.onclick 根本没绑上。

        原来那几条 assertIn 一条都没红:语法错误不会让文本消失。
        **判据比目标宽 = 测的不是想测的那个。** 这条用真解析器顶上。
        """
        m = re.search(r"<script>(.*?)</script>", self.page, re.S)
        self.assertIsNotNone(m, "页面里没有 script 块")
        js = m.group(1)
        self.assertIn("watchPosition", js, "抽到的不是定位脚本")   # 防空文件假绿灯

        node = shutil.which("node")
        if node:
            with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False,
                                             encoding="utf-8") as f:
                f.write(js)
                path = f.name
            self.addCleanup(os.unlink, path)
            r = subprocess.run([node, "--check", path],
                               capture_output=True, text=True, timeout=30)
            self.assertEqual(r.returncode, 0,
                             "页面 JS 语法错误:\n" + (r.stderr or "")[:600])
        else:
            # 没有 node 时退回到确定性检查:JS 字符串字面量不允许跨行。
            # 这正是上面那个 bug 的形态,不依赖任何外部工具也能抓到。
            for i, line in enumerate(js.split("\n"), 1):
                self.assertEqual(
                    line.count("'") % 2, 0,
                    "第 %d 行有未闭合的 JS 字符串(字面量被换行截断):%s"
                    % (i, line.strip()[:60]))

    def test_newline_escape_reaches_javascript_intact(self):
        """写给 JS 的 \n 必须原样到达浏览器,不能被 Python 先消化掉。

        这是上面那个故障的根因判据:PAGE 必须是 raw 串。
        """
        self.assertIn(chr(92) + "n", self.page,
                      "页面里找不到 JS 的换行转义 —— PAGE 大概不是 raw 字符串")

    def test_page_converges_instead_of_taking_one_shot(self):
        """只调一次 getCurrentPosition 拿到的是缓存粗定位,几百米到几公里。
        必须 watchPosition 持续收敛,这一步就是 50m 和 3000m 的区别。"""
        self.assertIn("watchPosition", self.page)
        self.assertIn("enableHighAccuracy", self.page)
        self.assertIn("maximumAge: 0", self.page)

    def test_page_detects_approximate_permission(self):
        """「大致位置」这一档再等也不会好,页面要识别出来并指向系统设置。"""
        self.assertIn("APPROX", self.page)
        self.assertIn("精确位置", self.page)
        self.assertIn("设置 → 隐私与安全性", self.page)

    def test_approximate_verdict_waits_out_the_initial_coarse_fix(self):
        """**手机的第一个读数常常就是 1-3km 的网络粗定位**,GPS 随后才锁上。

        所以"精度 >=1km"这个判据比目标宽:它同时命中「授权档位不对」和
        「刚开始还没收敛」。只看精度就中止,会把本该成功的正常流程掐死在
        第一秒 —— 必须同时要求熬过观察期。判据比目标宽 = 测的不是想测的那个。
        """
        self.assertIn("GRACE", self.page)
        self.assertIn("Date.now() - T0 > GRACE", self.page,
                      "判 approximate 必须同时看观察期,不能只看精度")
        # 观察期要够 GPS 冷启动(典型 20-40 秒),太短等于没有
        m = re.search(r"GRACE\s*=\s*(\d+)", self.page)
        self.assertIsNotNone(m, "GRACE 必须是个明确常量")
        self.assertGreaterEqual(int(m.group(1)), 20000, "观察期太短,GPS 还没冷启动完")

    def test_transient_position_error_does_not_abort_the_attempt(self):
        """**只有"用户拒绝"才终止,code 2/3 必须继续等。**

        Android 在 GPS 还没锁上时会先抛 POSITION_UNAVAILABLE(code 2),
        十几秒后才给出定位。旧实现一收到就 retryable() 并停掉 watch ——
        等于在 GPS 正要工作的瞬间把自己掐断,客户看到"设备取不到位置",
        而其实再等 10 秒就有了。2026-09-12 用户手机上真的栽在这里,
        用 Playwright 按 Android 时序复现后确认。

        规范上 watchPosition 的错误回调本来就可以反复触发。
        """
        m = re.search(r"<script>(.*?)</script>", self.page, re.S)
        js = m.group(1)
        cb = js[js.index("function (err) {"):]
        cb = cb[:cb.index("},")]
        # 拒绝授权(code 1)必须终止
        self.assertIn("err.code === 1", cb)
        self.assertIn("retryable(", cb.split("err.code === 1")[1][:200],
                      "code 1 必须走 retryable 立即终止")
        # 而错误回调里**不得**有无条件的终止/提交路径
        after = cb.split("err.code === 1")[1]
        tail = after[after.index(";") + 1:] if ";" in after else after
        self.assertNotIn("stop()", tail,
                         "非拒绝类错误不该停掉 watch —— GPS 可能还在锁星")
        self.assertNotIn("send(", tail,
                         "非拒绝类错误不该直接提交")

    def test_final_failure_reports_the_real_cause(self):
        """彻底失败时要报出真实错误码与权限状态。

        一句笼统的"取不到位置"既不能指导客户(他不知道该开哪个开关),
        也让远端无法诊断 —— 客户在地球另一端,我们只能靠他念屏幕上的字。
        """
        self.assertIn("lastErr", self.page, "没有记录最后一次错误")
        self.assertIn("navigator.permissions", self.page, "没有查权限状态")
        self.assertIn("定位服务", self.page)
        self.assertIn("精确位置", self.page)

    def test_page_message_thresholds_match_the_backend(self):
        """页面的实时提示必须与后端 _hint_for 用同一套阈值。

        原实现只分两档:>=1km 说"网络定位",其余一律说"卫星已锁定,正在收敛"。
        于是 ±800m —— 后端明确判为 no_gnss(压根没用卫星)—— 在页面上被说成
        "卫星已锁定",客户会照这句话干等,而他真正该做的是换手机或去室外。
        页面说一套、后端判另一套,是最难查的那种分叉。
        """
        self.assertIn("NETMAX = %d" % int(panai_locfix.NET_MAX_M), self.page)
        self.assertIn("a > NETMAX", self.page, "缺少 no_gnss 这一档的判断")
        self.assertIn("尚未用上卫星", self.page)
        self.assertIn("no satellites yet", self.page)

    def test_page_keeps_customer_informed_while_converging(self):
        """收敛要十几秒到几十秒。期间不说话,客户会以为卡死并关掉页面。"""
        self.assertIn("正在等待卫星锁定", self.page)
        self.assertIn("waiting for satellites", self.page)

    def test_page_states_the_accuracy_target(self):
        self.assertIn(str(int(panai_locfix.ACCEPT_MAX_M)), self.page)

    def test_page_reports_insecure_context_instead_of_failing_silently(self):
        """非 HTTPS 下 geolocation 直接不存在。静默失败会让客户以为已经报上去了。"""
        self.assertIn("isSecureContext", self.page)

    def test_page_tells_customer_data_is_not_used_for_enforcement(self):
        """采集的是客户位置,用途必须写在客户看得到的地方,中英文都要有。"""
        self.assertIn("不作为停用/限速依据", self.page)
        self.assertIn("never to suspend or throttle", self.page)

    def test_page_promises_retention_and_matches_code(self):
        """页面承诺的保留期必须与代码一致 —— 承诺和实现分叉是最难查的那种错。"""
        self.assertIn(str(panai_locfix.RETAIN_DAYS), self.page)

    def test_expired_page_is_bilingual_too(self):
        bad = panai_locfix.page_html("0" * 32)
        self.assertIn("Link expired", bad)
        self.assertNotIn("watchPosition", bad)


class LocationNoRecordTests(unittest.TestCase):
    """免记录账号不得留下位置痕迹。

    架构专用/全栈专用这类号的设计意图是**不留任何持久痕迹** ——
    _purge_no_record 会把连接历史、订阅审计、首用绑定全部剔除。
    自报坐标是后加的**新持久库**,它一开始完全不知道这套机制的存在:
    给一个"不记录"的账号写进一条精确到 50 米的位置,是这套机制
    最不该漏的那一类数据。
    """

    U1 = "00000000-0000-4000-8000-000000000001"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        roster = os.path.join(self.tmp.name, "roster.json")
        with open(roster, "w", encoding="utf-8") as f:
            json.dump({self.U1: {"name": "全栈专用-001"}}, f)
        self._old = dict(panai_conn.CFG)
        self.addCleanup(lambda: panai_conn.CFG.update(self._old))
        panai_conn.init({"roster": roster,
                         "no_traffic_record_groups": ["架构专用", "全栈专用"]})
        panai_conn._LOAD_CACHE.clear()

    def test_account_is_recognised_as_no_record(self):
        """先证明判据本身认得出它 —— 认不出的话下面两条测了个寂寞。"""
        self.assertIn(self.U1, panai_conn._no_record_uuids())

    def test_purge_removes_location_fix_and_attempts(self):
        """位置库必须和另外三份持久库一起被清掉。"""
        panai_conn._save("loc-fix.json", {self.U1: {
            "lat": 22.5, "lon": 114.0, "accuracy_m": 9, "source": "gnss",
            "ts": int(time.time()), "self_reported": True}})
        panai_conn._save("loc-attempts.json", {self.U1: {
            "count": 2, "best_accuracy_m": 800, "last_ts": int(time.time()),
            "reason": "no_gnss"}})
        panai_conn._purge_no_record({}, {}, {})
        self.assertEqual(panai_conn._load("loc-fix.json", None), {},
                         "免记录账号的坐标必须被清掉")
        self.assertEqual(panai_conn._load("loc-attempts.json", None), {},
                         "未达标记录同样带着 IP/UA,一并清掉")

    def test_purge_keeps_other_accounts(self):
        """**负向**:只清免记录的那个,别把别人的一起清了。"""
        other = "00000000-0000-4000-8000-000000000003"
        panai_conn._save("loc-fix.json", {
            self.U1: {"lat": 1, "lon": 1, "accuracy_m": 9, "ts": int(time.time())},
            other:   {"lat": 2, "lon": 2, "accuracy_m": 9, "ts": int(time.time())}})
        panai_conn._purge_no_record({}, {}, {})
        kept = panai_conn._load("loc-fix.json", {})
        self.assertNotIn(self.U1, kept)
        self.assertIn(other, kept, "不在免记录组的账号不该被误清")


class LocationAutoReportTests(unittest.TestCase):
    """客户端连接成功时自动上报。

    网页那条路径要求每个客户手动开链接授权 —— 229 个全球客户,运营上
    不成立。真正要的是:客户装我们自己的客户端、安装时授权一次,
    之后**每次连上 VPN 自动上报**。

    这里守的是:两条采集路径必须共用同一套判定,不能分叉。
    """

    U1 = "00000000-0000-4000-8000-000000000001"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        panai_locfix.init({"roster": os.path.join(self.tmp.name, "roster.json"),
                           "sub_base": "https://sub.example/"})

    def test_auto_report_needs_no_invite_token(self):
        """客户端持有 UUID,不需要一次性链接 —— 那是网页场景的东西。"""
        r = panai_locfix.report_auto(self.U1, {"lat": 22.5, "lon": 114.0, "accuracy": 11})
        self.assertTrue(r["ok"])
        self.assertEqual(panai_locfix.fix_for(self.U1)["accuracy_m"], 11)

    def test_auto_report_obeys_the_same_50m_gate(self):
        """**门槛必须是同一个。** 两条路径各写一套判定,迟早有一条悄悄
        放行不合格的坐标,而且不会报错。"""
        with self.assertRaises(panai_locfix.NotAccurateEnough):
            panai_locfix.report_auto(self.U1, {"lat": 22.5, "lon": 114.0, "accuracy": 300})
        self.assertIsNone(panai_locfix.fix_for(self.U1))
        self.assertEqual(panai_locfix.attempt_for(self.U1)["reason"], "converging")

    def test_auto_report_still_marks_data_self_reported(self):
        """换了采集入口不代表数据变可信 —— 模拟定位照样能伪造。"""
        panai_locfix.report_auto(self.U1, {"lat": 22.5, "lon": 114.0, "accuracy": 11})
        self.assertIs(panai_locfix.fix_for(self.U1)["self_reported"], True)

    def test_auto_report_rejects_bad_uuid(self):
        for bad in ("", None, "not-a-uuid", "../../etc/passwd", "11111111"):
            with self.subTest(uuid=bad):
                with self.assertRaises(ValueError):
                    panai_locfix.report_auto(bad, {"lat": 1, "lon": 1, "accuracy": 9})

    def test_both_paths_share_one_implementation(self):
        """判据锁住"共用"这件事本身 —— 防止日后有人把其中一条复制出去改。"""
        import inspect
        src = inspect.getsource(panai_locfix.report_auto)
        self.assertIn("_store_fix", src, "自动上报必须走共用实现")
        self.assertIn("_store_fix", inspect.getsource(panai_locfix.report),
                      "网页上报必须走同一份共用实现")


if __name__ == "__main__":
    unittest.main()
