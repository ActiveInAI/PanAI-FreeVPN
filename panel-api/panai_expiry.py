#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# PanAI-FreeVPN — 账号到期执行(借鉴 3x-ui 的 expiry date,clean-room 自研实现)
# Copyright (C) 2026 PanAI
#
# 说明:3x-ui 为 GPL-3.0,本文件不含其任何代码,只借鉴"账号应当有有效期"这一
# 产品设计。实现方式、数据结构与执行路径均为本项目自有。
"""名册里原本有 max_ips(已执行)与 package_days(只存不用),唯独没有到期执行。

结果是 229 个账号全部永久有效 —— 包括 16 个访客号。访客离场之后凭据仍然可用,
而流量限额只能限制用多少,限制不了"用到什么时候"。这是泄露面里最安静的一块:
不会触发任何告警,因为每一次使用看起来都完全合规。

本模块只做三件事:
  · 到期即停用(与配额停用同一条落地路径,不另开机制);
  · 到期前若干天预警,给人留出续期时间;
  · 只认显式设置的 expire_at,没设的一律不动 —— 默认不改变任何现有行为。
"""
import json
import time
import urllib.request
from pathlib import Path

ROSTER = "/etc/panai-panel/roster.json"
CONFIG = "/etc/panai-panel/config.json"
STATE = "/etc/panai-panel/expiry-state.json"
API = "http://127.0.0.1:9009"
WARN_DAYS = (7, 3, 1)


def load(path, default):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception:
        return default


def api_post(path, body, key):
    req = urllib.request.Request(
        API + path, data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json", "Hiddify-API-Key": key},
        method="PATCH")
    with urllib.request.urlopen(req, timeout=120) as r:
        return r.status


def plan(roster, now):
    """回 (该停用的, 该预警的)。只看显式 expire_at,不推断、不代人做主。"""
    expired, warn = [], []
    for uuid, m in roster.items():
        exp = m.get("expire_at")
        if not exp:
            continue
        try:
            exp = int(exp)
        except (TypeError, ValueError):
            continue
        left = exp - now
        if left <= 0:
            if m.get("enable", True):
                expired.append((uuid, m, exp))
        else:
            days = left // 86400
            if days in WARN_DAYS:
                warn.append((uuid, m, exp, int(days)))
    return expired, warn


def main():
    cfg = load(CONFIG, {})
    roster = load(ROSTER, {})
    key = cfg.get("admin_key")
    now = int(time.time())
    expired, warn = plan(roster, now)

    state = load(STATE, {})
    sent = set(state.get("warned") or [])

    done = []
    for uuid, m, exp in expired:
        try:
            api_post(f"/admin/user/{uuid}/",
                     {"enable": False,
                      "comment": (m.get("comment") or "") + f" [到期停用 {time.strftime('%Y-%m-%d', time.localtime(exp))}]"},
                     key)
            done.append(m.get("name"))
        except Exception as e:
            print(f"停用 {m.get('name')} 失败:{type(e).__name__}: {e}")

    fresh = []
    for uuid, m, exp, days in warn:
        tag = f"{uuid}:{days}"
        if tag not in sent:
            fresh.append((m.get("name"), days,
                          time.strftime("%Y-%m-%d", time.localtime(exp))))
            sent.add(tag)

    Path(STATE).write_text(json.dumps(
        {"at": now, "warned": sorted(sent)}, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8")

    if done:
        print(f"已到期停用 {len(done)} 个:{'、'.join(done)}")
    if fresh:
        for name, days, when in fresh:
            print(f"即将到期:{name} 还剩 {days} 天({when})")
    if not done and not fresh:
        total = sum(1 for m in roster.values() if m.get("expire_at"))
        print(f"无到期或临期账号(共 {total}/{len(roster)} 个账号设了有效期)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
