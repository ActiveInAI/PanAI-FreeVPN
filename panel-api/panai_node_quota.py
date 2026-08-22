#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# PanAI-FreeVPN — 每用户 × 每节点 流量计量与配额执行
# Copyright (C) 2026 PanAI
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, either version 3 of the License, or (at your option) any
# later version. See <https://www.gnu.org/licenses/agpl-3.0.html>.
"""职能号按节点计量,用满该节点额度即**在该节点限速**(不再封锁节点)。

为什么需要新模块:原有计量只有"每用户总流量",无法表达"这个人在这个节点用了多少"。
每个节点的 Xray 自带 per-user 统计(statsUserUplink/Downlink 已开启),按节点分别采集即可。

必须处理的坑:Xray 的 stats 是**进程启动以来的累计值**,节点 xray 一重启就归零。
因此本模块保存上次读数,按差分累加;发现当前值小于上次值即判定为重启,把当前值整体计入
(而不是算出一个负数或把用量清零)。这与 token 计量里"resume 会累计快照必须减基线"是同类问题。

处置为什么从"封锁节点"改成"限速":封锁会把该节点从准入与订阅里一并摘掉,
客户端看到的是节点消失、连接失败 —— 对使用者而言与故障无从区分,而且订阅要重下。
限速留着连接,人还能干活,只是慢;超额本来也不是要把人赶走。

粒度是**每账号 × 每节点**:在 A1 用满 10GB 就只在 A1 限速,切到 AMS 仍是全速,
直到 AMS 也用满它自己的额度。account-throttle 的 nodes 字段正好表达这件事,
sync_all 会把它映射成该节点上的 IP 限速规则。

跨自然月归零并自动解除限速。管理员白名单 nodes 不受本模块改动。
历史遗留的 nodes_blocked 会被一并清空 —— 旧规则封掉的节点不会自己回来。
"""
import json
import os
import re
import shlex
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
    """取该节点的每用户累计流量(字节,上下行合计)。读不到返回 None。

    两个曾经同时存在的坑,一个让远端永远取不到数,另一个让这件事没人发现:

    1) 远端命令必须 shlex.join,不能 " ".join。-pattern 的值是 `user>>>`,
       裸拼进 ssh 后由**远端 shell** 解析,`>>>` 被当成重定向:
           bash: syntax error near unexpected token `>`
       结果三台远端节点从来没有取到过任何数据(本机那台不过 shell,所以是好的)。
       monthly_quota.py 里的同类调用用的正是 shlex.join,这里漏了。

    2) 命令失败时 stdout 为空,`json.loads("" or "{}")` 得到 {} 而不是抛异常,
       于是返回一个空字典 —— 调用方的 `if cur is None: continue` 拦不住它,
       把"读取失败"当成了"这个节点没有流量"记进账。
       所以这里改成看退出码:非零一律当读取失败,宁可本轮不记账。
    """
    key = cfg.get("node_ssh_key", "/root/.ssh/id_ed25519")
    xbin = cfg.get("xray_bin", "/usr/local/bin/xray")
    api = cfg.get("xray_api", "127.0.0.1:10085")
    cmd = [xbin, "api", "statsquery", "-s", api, "-pattern", "user>>>"]
    try:
        if node.get("local"):
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        else:
            r = subprocess.run(
                ["ssh", "-i", key, "-o", "StrictHostKeyChecking=no", "-o", "BatchMode=yes",
                 "-o", "ConnectTimeout=8", f"root@{node['address']}", shlex.join(cmd)],
                capture_output=True, text=True, timeout=45)
        if r.returncode != 0:
            log(f"  {node.get('code')} 统计读取失败(退出码 {r.returncode}:"
                f"{(r.stderr or '').strip()[:80]}),本轮跳过该节点")
            return None
        data = json.loads(r.stdout or "{}")
    except Exception as exc:
        log(f"  {node.get('code')} 统计读取失败({type(exc).__name__}),本轮跳过该节点")
        return None
    agg = {}
    for item in data.get("stat") or []:
        m = STAT_RE.match(item.get("name") or "")
        if m:
            agg[m.group(1)] = agg.get(m.group(1), 0) + int(item.get("value") or 0)
    return agg


NO_REC_DEFAULT = ["CTO专用", "全栈专用", "架构专用", "AI专用", "管理专用"]


def no_record_uuids(cfg, roster):
    """免记录分组的 uuid 集合(用户 2026-08-22 定:这些账号的任何流量都不记录)。

    这些组本来也不受配额约束,所以跳过它们不影响任何处置 —— 少的只是账目。
    """
    groups = cfg.get("no_traffic_record_groups")
    if groups is None:
        groups = NO_REC_DEFAULT
    if not groups:
        return set()
    return {u for u, m in roster.items()
            if any((m.get("name") or "").startswith(g) for g in groups)}


def collect(cfg, skip=()):
    """采集并累加当期用量;跨月自动归零。返回 store。

    skip 里的账号既不入账,已有记录也一并清除 —— 只"以后不记"而留着旧账,
    等于这条规则只对未来生效,那不是"不要记录"。
    """
    period = time.strftime("%Y-%m")
    store = load_json(STORE, {})
    if store.get("period") != period:
        log(f"  进入新计费期 {period},每节点用量归零")
        store = {"period": period, "nodes": {}}
    skip = set(skip or ())
    purged = 0
    for code in list((store.get("nodes") or {})):
        for uuid in list(store["nodes"][code]):
            if uuid in skip:
                store["nodes"][code].pop(uuid, None)
                purged += 1
    if purged:
        log(f"  清除免记录账号的历史节点账目 {purged} 条")
    for node in cfg.get("nodes") or []:
        code = node.get("code")
        cur = node_stats(cfg, node)
        if cur is None:
            continue                       # 读不到就不动账,避免把"读取失败"当成"没用量"
        book = store["nodes"].setdefault(code, {})
        for uuid, total in cur.items():
            if uuid in skip:
                continue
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


def _adm():
    """延迟导入:本模块也在 cron 里跑,导入失败不该让整轮计量崩掉。"""
    import importlib.util as iu
    s = iu.spec_from_file_location("panai_admin", "/opt/panai-panel/panai_admin.py")
    m = iu.module_from_spec(s)
    s.loader.exec_module(m)
    return m


def plan(cfg, roster, store, cur_thr):
    """算出每个账号在哪些节点上已超额,并与当前限速名单比对得出待改动项。

    cur_thr: {uuid: [已限速的节点码...]},来自 account-throttle.json。
    只有集合真的变了才动手 —— 每轮重复下发同一份名单会把 nftables 规则
    反复重建,也会让日志里全是没有信息量的"变更"。
    """
    policies = cfg.get("node_quota_policies") or []
    out = []
    for uuid, meta in roster.items():
        name = meta.get("name") or ""
        limits = node_limits(name, policies)
        if not limits:
            continue
        over = set()
        for code, limit in limits.items():
            used = ((store.get("nodes") or {}).get(code) or {}).get(uuid, {}).get("used", 0)
            if used >= limit:
                over.add(code)
        have = {str(c).upper() for c in (cur_thr.get(uuid) or [])}
        # 旧规则封掉的节点必须一并解开:新逻辑不再写 nodes_blocked,
        # 没有这一步,历史被封的节点会永远回不来。
        stale_block = sorted({str(c).upper() for c in (meta.get("nodes_blocked") or [])})
        if over != have or stale_block:
            out.append({"uuid": uuid, "name": name,
                        "over": sorted(over), "was": sorted(have),
                        "unblock": stale_block,
                        "limits": {c: round(v / GB, 2) for c, v in limits.items()},
                        "usage": {c: round(((store.get("nodes") or {}).get(c) or {})
                                           .get(uuid, {}).get("used", 0) / GB, 2)
                                  for c in limits}})
    return out


def apply(changes, key):
    """落地:超额节点上限速;历史 nodes_blocked 经面板 API 清空(会重下发订阅)。"""
    adm = _adm()
    done = 0
    for ch in changes:
        try:
            if ch["over"]:
                cap = "、".join(f"{c} {ch['limits'].get(c, '?')}GB" for c in ch["over"])
                adm.set_account_throttle(
                    ch["uuid"], True,
                    f"节点额度用尽({cap}),已在该节点限速至 100KB/s",
                    nodes=ch["over"])
                log(f"  限速 {ch['name']}: {ch['was'] or '无'} → {ch['over']}  用量 {ch['usage']}")
            else:
                # 注意:nodes=[] 在 set_account_throttle 里表示"所有节点",
                # 所以"没有需要限速的节点"必须走关闭分支,不能传空列表。
                adm.set_account_throttle(ch["uuid"], False)
                log(f"  解除限速 {ch['name']}: {ch['was'] or '无'} → 无  用量 {ch['usage']}")
            done += 1
        except Exception as exc:
            log(f"  ✗ {ch['name']} 限速落地失败:{type(exc).__name__}: {exc}")
            continue
        if ch["unblock"]:
            body = json.dumps({"nodes_blocked": []}).encode()
            req = urllib.request.Request(
                f"{API_BASE}/admin/user/{ch['uuid']}/", data=body, method="PATCH",
                headers={"Hiddify-API-Key": key, "Content-Type": "application/json"})
            try:
                urllib.request.urlopen(req, timeout=200).read()
                log(f"    并解除旧封锁 {ch['name']}: {ch['unblock']} → 无")
            except Exception as exc:
                log(f"    ✗ {ch['name']} 解除旧封锁失败:{type(exc).__name__}")
    try:
        adm.sync_all()          # 立即把名单推到四台,不等下一轮采集
    except Exception as exc:
        log(f"  ! 防火墙同步失败,下一轮采集会补上:{type(exc).__name__}")
    return done


def main():
    cfg = load_json(CFG_PATH, {})
    roster = load_json("/etc/panai-panel/roster.json", {})
    store = collect(cfg, no_record_uuids(cfg, roster))
    try:
        cur = {u: (d.get("nodes") or []) for u, d in (_adm().load_account_throttle() or {}).items()}
    except Exception:
        cur = {}
    changes = plan(cfg, roster, store, cur)
    if not changes:
        log("每节点配额:无需变更")
        return 0
    log(f"每节点配额:{len(changes)} 个账号需要调整")
    apply(changes, cfg.get("admin_key", ""))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
