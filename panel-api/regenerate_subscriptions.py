#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 PanAI
"""Generate and validate policy-correct subscriptions before publishing."""

import base64
import hashlib
import importlib.util
import json
import shutil
import sys
import time
from collections import Counter
from pathlib import Path
from urllib.parse import urlparse


PANEL = Path("/opt/panai-panel/panai-panel-api.py")
CONFIG = Path("/etc/panai-panel/config.json")
ROSTER = Path("/etc/panai-panel/roster.json")
LIVE = Path("/var/www/sub")

sys.path.insert(0, str(PANEL.parent))
spec = importlib.util.spec_from_file_location("panai_panel_api_regen", PANEL)
api = importlib.util.module_from_spec(spec)
spec.loader.exec_module(api)

cfg = json.loads(CONFIG.read_text(encoding="utf-8"))
roster = json.loads(ROSTER.read_text(encoding="utf-8"))
stamp = time.strftime("%Y%m%d-%H%M%S")
stage = Path("/var/www/sub.next-" + stamp)
backup = Path("/var/www/sub.bak-" + stamp)
stage.mkdir(mode=0o755)

api.CFG["sub_dir"] = str(stage)
api.CFG["sub_peers"] = []
for uid, meta in roster.items():
    api.write_sub(uid, meta)

all_generated = list(stage.glob("u*"))
files = [p for p in all_generated if not p.name.endswith(".json")]
json_files = [p for p in all_generated if p.name.endswith(".json")]
if len(files) != len(roster):
    raise SystemExit("generated subscription count mismatch")
if json_files and len(json_files) != len(roster):
    raise SystemExit("generated xray-config count mismatch")

distribution = Counter()
by_subid = {meta["subid"]: (uid, meta) for uid, meta in roster.items() if meta.get("subid")}
for item in files:
    if item.name not in by_subid:
        raise SystemExit("generated orphan subscription")
    uid, meta = by_subid[item.name]
    try:
        links = [line for line in base64.b64decode(
            item.read_text(encoding="utf-8"), validate=True).decode().splitlines() if line]
    except Exception as exc:
        raise SystemExit("invalid generated subscription: " + type(exc).__name__)
    expected = api.nodes_for_subscription(api.CFG, meta)
    expected_addresses = {node["address"] for node in expected}
    addresses = set()
    for link in links:
        parsed = urlparse(link)
        if parsed.scheme != "vless" or parsed.username != uid:
            raise SystemExit("generated identity mismatch")
        addresses.add(parsed.hostname)
    if len(links) != len(expected) or addresses != expected_addresses:
        raise SystemExit("generated node placement mismatch")
    distribution[len(links)] += 1

if LIVE.exists():
    shutil.copytree(LIVE, backup)
else:
    LIVE.mkdir(parents=True, mode=0o755)
# 完整 Xray 配置的独立校验:能解析、身份一致、出口节点集合与预期一致
for item in json_files:
    base_name = item.name[:-len(".json")]
    if base_name not in by_subid:
        raise SystemExit("generated orphan xray-config")
    uid, meta = by_subid[base_name]
    try:
        conf = json.loads(item.read_text(encoding="utf-8"))
    except Exception as exc:
        raise SystemExit("invalid generated xray-config: " + type(exc).__name__)
    vless_out = [o for o in conf.get("outbounds", []) if o.get("protocol") == "vless"]
    ids = {u.get("id") for o in vless_out for u in o["settings"]["vnext"][0]["users"]}
    if ids != {uid}:
        raise SystemExit("xray-config identity mismatch")
    expected = api.nodes_for_subscription(api.CFG, meta)
    if {o["settings"]["vnext"][0]["address"] for o in vless_out} != {n["address"] for n in expected}:
        raise SystemExit("xray-config node placement mismatch")
    sel = (conf.get("routing", {}).get("balancers") or [{}])[0].get("selector") or []
    if len(sel) != len(expected):
        raise SystemExit("xray-config balancer selector mismatch")
    # 密钥隔离自检:各出口的 reality 参数必须彼此不同,严禁被统一
    keys = [(o["streamSettings"]["realitySettings"]["publicKey"],
             o["streamSettings"]["realitySettings"]["shortId"])
            for o in vless_out]
    if len(set(keys)) != len(keys):
        raise SystemExit("xray-config reality keys are not isolated per node")

for item in files + json_files:
    shutil.copy2(item, LIVE / item.name)

manifest = hashlib.sha256("\n".join(sorted(
    item.name + ":" + hashlib.sha256(item.read_bytes()).hexdigest()
    for item in files)).encode()).hexdigest()[:16]
print("subscriptions_published files=%d distribution=%s manifest=%s stage=%s backup=%s" %
      (len(files), dict(sorted(distribution.items())), manifest, stage.name, backup.name))
