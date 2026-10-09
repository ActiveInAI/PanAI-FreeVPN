#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2021 PanAI
"""Per-user monthly traffic quota across every configured node."""

import json
import os
import shlex
import subprocess
import time

from node_policy import all_nodes, is_local, node_code, nodes_for_user
from panai_identity import future_no_record, build_index
import panai_ha_state as _state
import panai_ha_config as _shared_cfg

from panai_ha_gate import acquire_writer_lease
_HA_LEASE = acquire_writer_lease()

D = "/etc/panai-panel/"
DRY = os.environ.get("DRY")
APIPORT = "10085"


def load(name, default):
    if name=='config.json' and _state.enabled():return _shared_cfg.load(D+name)
    if name != "config.json" and _state.enabled():
        return _state.load(name, default)
    try:
        with open(D + name, encoding="utf-8") as stream:
            return json.load(stream)
    except Exception:
        return default


def save(name, value):
    if DRY:
        return
    if _state.enabled():
        return _state.save(name, value)
    path = D + name
    with open(path + ".tmp", "w", encoding="utf-8") as stream:
        json.dump(value, stream, ensure_ascii=False)
    os.chmod(path + ".tmp", 0o600)
    os.replace(path + ".tmp", path)


@_state.atomic
def _cycle():
    cfg = load("config.json", {})
    roster = load("roster.json", {})
    nodes = all_nodes(cfg)
    key = cfg.get("node_ssh_key", "/root/.ssh/id_ed25519")
    raw_snapshot = load("userstats-snapshot.json", {})
    monthly = load("monthly-usage.json", {})


    def run(node, argv, timeout=25):
        if is_local(node):
            return subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        return subprocess.run(
            ["ssh", "-i", key, "-o", "StrictHostKeyChecking=yes",
             "-o", "ConnectTimeout=12", "-o", "BatchMode=yes",
             "root@" + node["address"], shlex.join(argv)],
            capture_output=True, text=True, timeout=timeout,
        )


    def node_stats(node):
        cmd = ["/usr/local/bin/xray", "api", "statsquery",
               "--server=127.0.0.1:" + APIPORT]
        try:
            result = run(node, cmd)
            if result.returncode != 0:
                return None
            payload = json.loads(result.stdout)
        except Exception:
            return None
        stats = {}
        for stat in payload.get("stat", []) or []:
            name = stat.get("name", "")
            if name.startswith("user>>>"):
                uid = name.split(">>>")[1]
                stats[uid] = stats.get(uid, 0) + int(stat.get("value", 0))
        return stats


    def node_op(op, uid, meta):
        if DRY:
            return
        targets = nodes if op == "del" else nodes_for_user(cfg, meta)
        if _state.enabled():
            from panai_identity import email_for
            for node in targets:
                _state.effect('user',node_code(node),{'uuid':uid,'alias':email_for(uid,meta),'present':op=='add'})
            return
        for node in targets:
            try:
                run(node, ["/usr/local/bin/panai-node-user", op, uid])
            except Exception:
                pass


    index = build_index(roster)
    # 免记录分组:任何流量都不入账(用户 2026-08-22 定)。这些组不受配额约束,
    # 跳过只少了账目、不影响处置。已有账目一并清除,否则规则只对未来生效。
    _NO_REC = cfg.get("no_traffic_record_groups")
    if _NO_REC is None:
        _NO_REC = ["架构专用", "全栈专用"]   # 2026-09-07 收缩为两组,见 panai_node_quota.NO_REC_DEFAULT
    SKIP = {u for u, m in roster.items()
            if any((m.get("name") or "").startswith(g) for g in (_NO_REC or [])) or future_no_record(m, cfg)}
    PRESERVE = {u for u, m in roster.items() if future_no_record(m, cfg)}
    for _u in list(monthly):
        if index.get(_u) in SKIP and index.get(_u) not in PRESERVE:
            monthly.pop(_u, None)


    probed = {node_code(node): node_stats(node) for node in nodes}
    current_by_node = {code: {email: value for email, value in stats.items()
                              if index.get(email) is not None and index[email] not in SKIP}
                       for code, stats in probed.items() if stats is not None}
    new_schema = isinstance(raw_snapshot, dict) and raw_snapshot.get("_schema") == 2
    previous_by_node = raw_snapshot.get("nodes", {}) if new_schema else {}
    migrating = not new_schema

    delta_by_user = {}
    for code, current in current_by_node.items():
        previous = previous_by_node.get(code)
        if previous is None:
            # A newly added node establishes a baseline instead of charging all
            # traffic accumulated before quota tracking knew about it.
            continue
        for email, value in current.items():
            uid = index[email]
            old = int(previous.get(email, 0))
            delta = value - old if value >= old else value
            delta_by_user[uid] = delta_by_user.get(uid, 0) + delta

    if not migrating:
        for uid, delta in delta_by_user.items():
            if uid in SKIP:
                continue
            monthly[uid] = round(monthly.get(uid, 0) + delta / 1e9, 3)

    snapshot_nodes = dict(previous_by_node)
    snapshot_nodes.update(current_by_node)
    snapshot_nodes = {code: {uid: value for uid, value in values.items() if index.get(uid) not in SKIP}
                      for code, values in snapshot_nodes.items()}
    for code, values in previous_by_node.items():
        for email, value in values.items():
            if index.get(email) in PRESERVE:
                snapshot_nodes.setdefault(code, {})[email] = value
    snapshot = {"_schema": 2, "nodes": snapshot_nodes,
                "node_codes": [node_code(node) for node in nodes]}
    is_month_start = time.strftime("%d") == "01"
    acted = []

    # 配额用尽的处置是**限速**,不是停用 —— 与到期处置一致(panai_expiry.py)。
    # 停用等于把人彻底挡在外面:同事连不上就没法办公,而超额只是该收敛用量。
    # 限速留了一条能干活的路。这一条曾经是"停用",今天 00:17 真的停掉过一个账号。
    try:
        import panai_admin as _adm
    except Exception:                      # 取不到就不要退回停用 —— 那是更重的处置
        _adm = None


    def quota_throttle(uid, meta, on, reason=""):
        if DRY or _adm is None:
            return False
        try:
            return _adm.set_account_throttle(uid, on, reason)
        except Exception:
            return False


    if is_month_start:
        for uid, meta in roster.items():
            if uid in PRESERVE:
                continue
            if meta.get("quota_throttled"):
                meta["quota_throttled"] = False
                quota_throttle(uid, meta, False)
                acted.append("解除限速 " + str(meta.get("name")))
            # 兼容改判据之前遗留的停用状态:月初一并恢复,否则这些账号会一直停着,
            # 因为新逻辑不再设置 quota_disabled、也就不会有人来恢复它们。
            if meta.get("quota_disabled"):
                meta["enable"] = True
                meta["quota_disabled"] = False
                node_op("add", uid, meta)
                acted.append("恢复 " + str(meta.get("name")))
        monthly = {uid: value for uid, value in monthly.items() if index.get(uid) in PRESERVE}

    for uid, meta in roster.items():
        if uid in PRESERVE:
            continue
        if uid in SKIP:
            meta.pop("current_usage_GB", None)
            meta.pop("quota_throttled", None)
            continue
        used = round(monthly.get(uid, 0), 2)
        meta["current_usage_GB"] = used
        limit = meta.get("usage_limit_GB", 0)
        over = bool(limit) and used > limit
        if over and not meta.get("quota_throttled") and not is_month_start:
            meta["quota_throttled"] = True
            quota_throttle(uid, meta, True,
                           "本月用量 %.2fGB 超出 %dGB,已限速" % (used, limit))
            acted.append("%s 限速(本月%.2fGB>%dGB)" % (meta.get("name"), used, limit))
        elif meta.get("quota_throttled") and not over:
            # 用量被重算或额度上调后不再超额 —— 处置必须跟着撤销,
            # 否则限速会一直挂到下个月初,没人知道为什么慢。
            meta["quota_throttled"] = False
            quota_throttle(uid, meta, False)
            acted.append("解除限速 " + str(meta.get("name")))

    save("userstats-snapshot.json", snapshot)
    save("monthly-usage.json", monthly)
    save("roster.json", roster)

    names = {uid: (meta.get("name") or uid[:8]) for uid, meta in roster.items()}
    online_ids = {index[email] for stats in current_by_node.values() for email in stats}
    online_ids -= SKIP
    state = "迁移四节点快照,本轮不计增量" if migrating else "按节点增量"
    return (current_by_node,online_ids,state,acted,names,monthly,roster,SKIP)


def main():
    current_by_node,online_ids,state,acted,names,monthly,roster,SKIP=_cycle()
    print("[%s]%s 按uuid计费: 节点%d 在线uuid=%d (%s) | 限速/解除%d" %
          (time.strftime("%Y-%m-%d %H:%M"), " [DRY]" if DRY else "",
           len(current_by_node), len(online_ids), state, len(acted)))
    top = sorted(((names[uid], monthly.get(uid, 0), roster.get(uid, {}).get("usage_limit_GB", 0))
                  for uid in roster if uid not in SKIP and monthly.get(uid, 0) > 0), key=lambda item: -item[1])[:12]
    for name, used, limit in top:
        print("   %-16s 本月%.2fGB / %s" %
              (name, used, ("%dGB" % limit if limit else "不限")))
    for item in acted:
        print("   " + item)


if __name__ == "__main__":
    main()
