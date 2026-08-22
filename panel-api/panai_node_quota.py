#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# PanAI-FreeVPN — 每用户 × 每节点 流量计量与配额执行
# Copyright (C) 2026 PanAI
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, either version 3 of the License, or (at your option) any
# later version. See <https://www.gnu.org/licenses/agpl-3.0.html>.
"""职能号在美国/新西兰每个节点各限 10GB,用满即封锁该节点(荷兰不受限)。

为什么需要新模块:原有计量只有"每用户总流量",无法表达"这个人在这个节点用了多少"。
每个节点的 Xray 自带 per-user 统计(statsUserUplink/Downlink 已开启),按节点分别采集即可。

必须处理的坑:Xray 的 stats 是**进程启动以来的累计值**,节点 xray 一重启就归零。
因此本模块保存上次读数,按差分累加;发现当前值小于上次值即判定为重启,把当前值整体计入
(而不是算出一个负数或把用量清零)。这与 token 计量里"resume 会累计快照必须减基线"是同类问题。

封锁与解封:超额写入 roster 的 nodes_blocked(策略层会同时从准入与订阅中排除该节点);
跨自然月自动归零并解封。管理员白名单 nodes 不受本模块改动。
"""
import json
import os
import re
import subprocess
import time
import urllib.request
from pathlib import Path

CFG_PATH = "/etc/panai-panel/config.json"
STORE = Path("/etc/panai-panel/node-user-traffic.json")
API_BASE = "http://127.0.0.1:9009"
GB = 10 ** 9
STAT_RE = re.compile(r"user>>>([0-9a-fA-F-]{36})>>>traffic>>>(uplink|downlink)")


def log(msg):
    print(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {msg}", flush=True)


def load_json(p, default):
    try:
        with open(p, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def save_store(store):
    tmp = str(STORE) + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(store, f, ensure_ascii=False)
    os.replace(tmp, STORE)
    os.chmod(STORE, 0o600)


def node_stats(cfg, node):
    """取该节点的每用户累计流量(字节,上下行合计)。"""
    key = cfg.get("node_ssh_key", "/root/.ssh/id_ed25519")
    xbin = cfg.get("xray_bin", "/usr/local/bin/xray")
    api = cfg.get("xray_api", "127.0.0.1:10085")
    cmd = [xbin, "api", "statsquery", "-s", api, "-pattern", "user>>>"]
    try:
        if node.get("local"):
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=30).stdout
        else:
            out = subprocess.run(
                ["ssh", "-i", key, "-o", "StrictHostKeyChecking=no", "-o", "BatchMode=yes",
                 "-o", "ConnectTimeout=8", f"root@{node['address']}", " ".join(cmd)],
                capture_output=True, text=True, timeout=45).stdout
        data = json.loads(out or "{}")
    except Exception as exc:
        log(f"  {node.get('code')} 统计读取失败({type(exc).__name__}),本轮跳过该节点")
        return None
    agg = {}
    for item in data.get("stat") or []:
        m = STAT_RE.match(item.get("name") or "")
        if m:
            agg[m.group(1)] = agg.get(m.group(1), 0) + int(item.get("value") or 0)
    return agg


def collect(cfg):
    """采集并累加当期用量;跨月自动归零。返回 store。"""
    period = time.strftime("%Y-%m")
    store = load_json(STORE, {})
    if store.get("period") != period:
        log(f"  进入新计费期 {period},每节点用量归零")
        store = {"period": period, "nodes": {}}
    for node in cfg.get("nodes") or []:
        code = node.get("code")
        cur = node_stats(cfg, node)
        if cur is None:
            continue                       # 读不到就不动账,避免把"读取失败"当成"没用量"
        book = store["nodes"].setdefault(code, {})
        for uuid, total in cur.items():
            rec = book.setdefault(uuid, {"used": 0, "last": 0})
            if total < rec["last"]:        # 计数器回退 = 该节点 xray 重启过
                rec["used"] += total
            else:
                rec["used"] += total - rec["last"]
            rec["last"] = total
    save_store(store)
    return store


def match_policy(name, policies):
    for pol in policies:
        if any(name.startswith(p) for p in (pol.get("patterns") or [])):
            return pol
    return None


def node_limits(name, policies):
    """账号名 -> {节点码: 上限字节}。合并全部命中的策略,而不是只取第一条。

    同一节点被多条策略覆盖时取最小值:限制取严不取松。
    """
    out = {}
    for pol in policies:
        if not any(name.startswith(p) for p in (pol.get("patterns") or [])):
            continue
        limit = float(pol.get("limit_gb", 10)) * GB
        for code in pol.get("nodes") or []:
            out[code] = min(out[code], limit) if code in out else limit
    return out


def plan(cfg, roster, store):
    """算出每个账号应当被封锁的节点集合,并与现状比对得出待改动项。"""
    policies = cfg.get("node_quota_policies") or []
    out = []
    for uuid, meta in roster.items():
        name = meta.get("name") or ""
        limits = node_limits(name, policies)
        if not limits:
            continue
        want = set()
        for code, limit in limits.items():
            used = ((store.get("nodes") or {}).get(code) or {}).get(uuid, {}).get("used", 0)
            if used >= limit:
                want.add(code)
        have = {str(c).upper() for c in (meta.get("nodes_blocked") or [])}
        if want != have:
            out.append({"uuid": uuid, "name": name,
                        "blocked": sorted(want), "was": sorted(have),
                        "limits": {c: round(v / GB, 2) for c, v in limits.items()},
                        "usage": {c: round(((store.get("nodes") or {}).get(c) or {})
                                           .get(uuid, {}).get("used", 0) / GB, 2)
                                  for c in limits}})
    return out


def apply(changes, key):
    """经面板 API 落地(会同时重新下发节点与重写订阅)。"""
    done = 0
    for ch in changes:
        body = json.dumps({"nodes_blocked": ch["blocked"]}).encode()
        req = urllib.request.Request(
            f"{API_BASE}/admin/user/{ch['uuid']}/", data=body, method="PATCH",
            headers={"Hiddify-API-Key": key, "Content-Type": "application/json"})
        try:
            urllib.request.urlopen(req, timeout=200).read()
            done += 1
            act = "封锁" if ch["blocked"] else "解封"
            log(f"  {act} {ch['name']}: {ch['was'] or '无'} → {ch['blocked'] or '无'}  用量 {ch['usage']}")
        except Exception as exc:
            log(f"  ✗ {ch['name']} 落地失败:{type(exc).__name__}")
    return done


def main():
    cfg = load_json(CFG_PATH, {})
    roster = load_json("/etc/panai-panel/roster.json", {})
    store = collect(cfg)
    changes = plan(cfg, roster, store)
    if not changes:
        log("每节点配额:无需变更")
        return 0
    log(f"每节点配额:{len(changes)} 个账号需要调整")
    apply(changes, cfg.get("admin_key", ""))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
