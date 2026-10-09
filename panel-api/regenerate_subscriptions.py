#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2021 PanAI
"""Generate and validate policy-correct subscriptions before publishing."""

import base64
import hashlib
import importlib.util
import json
import shutil
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path
from urllib.parse import urlparse


import panai_ha_state as _state
import panai_ha_config as _shared_cfg
from panai_ha_gate import acquire_writer_lease
_HA_LEASE = acquire_writer_lease()

PANEL = Path("/opt/panai-panel/panai-panel-api.py")
CONFIG = Path("/etc/panai-panel/config.json")
ROSTER = Path("/etc/panai-panel/roster.json")
LIVE = Path("/var/www/sub")

@_state.atomic
def _cycle():
    sys.path.insert(0, str(PANEL.parent))
    spec = importlib.util.spec_from_file_location("panai_panel_api_regen", PANEL)
    api = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(api)

    cfg = _shared_cfg.load(CONFIG)
    roster = _state.load("roster.json",{}) if _state.enabled() else json.loads(ROSTER.read_text(encoding="utf-8"))
    stamp = time.strftime("%Y%m%d-%H%M%S")
    stage = Path("/var/www/sub.next-" + stamp)
    backup = Path("/var/www/sub.bak-" + stamp)
    stage.mkdir(mode=0o700)

    api.CFG["sub_dir"] = str(stage)
    api.CFG["sub_peers"] = []
    for uid, meta in roster.items():
        if _state.enabled():
            links,full=api.render_sub(uid,meta)
            (stage/meta['subid']).write_text(links,encoding='utf-8')
            (stage/meta['subid']).chmod(0o600)
            if full:
                (stage/(meta['subid']+'.json')).write_text(full,encoding='utf-8')
                (stage/(meta['subid']+'.json')).chmod(0o600)
        else:api.write_sub(uid, meta)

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

    if not _state.enabled():
        if LIVE.exists():
            shutil.copytree(LIVE, backup)
            backup.chmod(0o700)
        else:LIVE.mkdir(parents=True, mode=0o755)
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

    if _state.enabled():
        for uid,meta in roster.items():
            for node in api.all_nodes():
                _state.effect('subscription',node['code'],{'subid':meta['subid'],
                    'links':(stage/meta['subid']).read_text(),
                    'config':(stage/(meta['subid']+'.json')).read_text() if (stage/(meta['subid']+'.json')).exists() else '',
                    'present':True})
        manifest=hashlib.sha256("\n".join(sorted(item.name+":"+hashlib.sha256(item.read_bytes()).hexdigest() for item in files)).encode()).hexdigest()[:16]
        shutil.rmtree(stage)
        return {'files':len(files),'distribution':dict(sorted(distribution.items())),'manifest':manifest,'fenced_publish':True}

    for item in files + json_files:
        shutil.copy2(item, LIVE / item.name)

    # ---- 推到各订阅副本 ------------------------------------------------------
    # 上面第 36 行把 sub_peers 清空,是为了让**暂存**阶段不外推 —— 但发布之后
    # 一直也没有补推。后果:订阅域名轮询解析到全部节点,而只有本机是新的,
    # 用户扫码时碰到哪台就拿哪份;2026-09-17 加节点后实测两台还在发旧的 4 节点
    # 列表,而另一台已停机什么都发不出来 —— 表现为"扫了没反应"。
    #
    # 一份只发布到本机的订阅,等于没发布。
    peers = [p for p in (json.loads(CONFIG.read_text(encoding="utf-8")).get("sub_peers") or [])]
    key = json.loads(CONFIG.read_text(encoding="utf-8")).get("sub_ssh_key") or \
          json.loads(CONFIG.read_text(encoding="utf-8")).get("node_ssh_key", "/root/.ssh/id_ed25519")
    pushed, failed = [], []
    if peers:
        import tarfile, io as _io
        buf = _io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tf:
            tf.add(str(LIVE), arcname=".")
        blob = buf.getvalue()
        for ip in peers:
            # 用 tar 管道,不用 rsync —— 现役节点里有的没装 rsync(NLD 就没有),
            # 而"命令不存在"会被当成一次普通失败,悄悄跳过那台。
            r = subprocess.run(
                ["ssh", "-i", key, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
                 "-o", "ConnectTimeout=10", f"root@{ip}",
                 f"mkdir -p {LIVE} && tar -C {LIVE} -xf -"],
                input=blob, capture_output=True, timeout=300)
            (pushed if r.returncode == 0 else failed).append(ip)

    manifest = hashlib.sha256("\n".join(sorted(
        item.name + ":" + hashlib.sha256(item.read_bytes()).hexdigest()
        for item in files)).encode()).hexdigest()[:16]
    print("subscriptions_published files=%d distribution=%s manifest=%s stage=%s backup=%s" %
          (len(files), dict(sorted(distribution.items())), manifest, stage.name, backup.name))
    print("peers_pushed=%s peers_failed=%s" % (pushed or "-", failed or "-"))
    if failed:
        # 不静默:推不到的那台会继续发旧订阅,而它仍在订阅域名的轮询里。
        print("! 以上节点未同步,它们仍会发旧订阅 —— 要么修好,要么从 DNS 摘掉",
              file=sys.stderr)

    return None


def main():
    result=_cycle()
    if result is not None:
        print("subscriptions_published files=%d distribution=%s manifest=%s"%(result["files"],result["distribution"],result["manifest"]))

if __name__=="__main__":
    main()
