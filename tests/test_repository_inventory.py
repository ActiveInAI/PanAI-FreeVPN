"""Public examples and runtime selection must describe the same nodes."""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
from types import SimpleNamespace
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def load(path):
    spec = importlib.util.spec_from_file_location(Path(path).stem, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class InventoryTests(unittest.TestCase):
    def test_examples_use_the_deployment_inventory(self):
        ops = load("scripts/ops_inventory.py")
        nodes = json.loads((ROOT / "examples/nodes.example.json").read_text())["nodes"]
        panel = json.loads((ROOT / "panel-api/node-scripts/nodes-example.json").read_text())
        codes = {n[0] for n in ops.NODES}
        self.assertEqual(set(nodes), codes)
        self.assertTrue(all(set(v) <= {"label", "enabled", "note"} for v in nodes.values()))
        self.assertEqual({n["code"] for n in panel}, codes)
        self.assertEqual([n["code"] for n in panel if n["local"]], [ops.PREFERRED])
        with patch.dict("os.environ", PANAI_PANEL_NODE=ops.STANDBY):
            self.assertEqual(ops.reader_target(), next(x[1:3] for x in ops.NODES if x[0] == ops.STANDBY))
        with patch.dict("os.environ", PANAI_PANEL_NODE="not-a-host"):
            with self.assertRaises(ValueError):
                ops.reader_target()

    def test_register_discover_and_pin_dedicated_ports(self):
        switch = load("src/switch-node.py")
        for path in ("src/register-node.py", "panel-api/deploy/register-node.py"):
            register = load(path)
            code = "USA-IAD-A1"
            tag = register.node_tag(code.lower())
            self.assertEqual(tag, code)
            inbound = register.inbound_tag("socks", code)
            with tempfile.TemporaryDirectory() as tmp:
                cfg = Path(tmp) / "config.json"
                cfg.write_text(json.dumps({
                    "inbounds": [register.make_inbound(inbound, 10858, "socks")],
                    "outbounds": [{"protocol": "vless", "tag": tag}],
                }))
                with patch.object(switch, "CONFIG_PATH", str(cfg)):
                    codes = switch.load_node_codes()
            self.assertEqual(codes, [code])
            self.assertEqual(switch.dedicated_nodes(inbound, codes), {code})
            self.assertEqual(switch.dedicated_nodes(["http-" + code], codes), {code})
            self.assertEqual(switch.dedicated_nodes(["socks-auto"], codes), set())

    def test_partial_samples_cannot_classify_idle_users(self):
        module = load("scripts/idle-accounts.py")
        def reply(obj):
            return SimpleNamespace(stdout=json.dumps(obj), returncode=0)
        roster = reply({"sample": ["test-001", True]})
        stats = reply({"ok": True, "agg": {"sample": 0}})
        for last, expected in ((reply({"ok": False}), 2), (stats, 0)):
            out = io.StringIO()
            with patch.object(sys, "argv", ["idle-accounts"]), contextlib.redirect_stdout(out), \
                 patch.object(module, "ssh", side_effect=[roster] + [stats] * (len(module.NODES) - 1) + [last]):
                self.assertEqual(module.main(), expected)
            if expected:
                self.assertNotIn("零流量", out.getvalue())
            else:
                self.assertIn("期间有过流量 0 · 零流量 1", out.getvalue())
