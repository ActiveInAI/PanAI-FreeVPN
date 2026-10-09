#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# PanAI-FreeVPN — 账号到期执行(借鉴 3x-ui 的 expiry date,clean-room 自研实现)
# Copyright (C) 2021 PanAI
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
import panai_ha_state as _state
import panai_ha_config as _shared_cfg
import panai_admin as _adm
from panai_ha_gate import acquire_writer_lease
_HA_LEASE = acquire_writer_lease()

from pathlib import Path

ROSTER = "/etc/panai-panel/roster.json"
CONFIG = "/etc/panai-panel/config.json"
STATE = "/etc/panai-panel/expiry-state.json"
API = "http://127.0.0.1:9009"
WARN_DAYS = (7, 3, 1)


def load(path, default):
    if Path(path).name=='config.json' and _state.enabled():return _shared_cfg.load(path)
    if Path(path).name!='config.json' and _state.enabled():return _state.load(Path(path).name,default)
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


def plan(roster, now, never=()):
    """回 (该限速的, 该预警的)。只看显式 expire_at,不推断、不代人做主。

    不限量组只预警、不限速。用户口径是"限速只对限量号",到期也不例外 ——
    这些账号里有董事长、总经理、CTO,给他们降速的代价远大于让一条到期
    提醒多响几天。预警照发,处置留给人。
    """
    import re as _re
    never = set(never or ())
    expired, warn = [], []
    for uuid, m in roster.items():
        grp = _re.sub(r"-\d+$", "", m.get("name") or "")
        exp = m.get("expire_at")
        if not exp:
            continue
        try:
            exp = int(exp)
        except (TypeError, ValueError):
            continue
        left = exp - now
        if left <= 0:
            if grp in never:
                # 不限量组:到期只当预警,不落处置
                warn.append((uuid, m, exp, 0))
            elif m.get("enable", True):
                expired.append((uuid, m, exp))
        else:
            days = left // 86400
            if days in WARN_DAYS:
                warn.append((uuid, m, exp, int(days)))
    return expired, warn


@_state.atomic
def main():
    cfg = load(CONFIG, {})
    _adm.init(cfg)
    roster = load(ROSTER, {})
    groups=cfg.get('no_traffic_record_groups') or []
    names=cfg.get('no_record_names') or []
    roster={uid:meta for uid,meta in roster.items()
            if meta.get('name','') not in names and not any(meta.get('name','').startswith(group) for group in groups)}
    key = cfg.get("admin_key")
    now = int(time.time())
    expired, warn = plan(roster, now, cfg.get("never_auto_disable_groups") or [])

    state = load(STATE, {})
    sent = set(state.get("warned") or [])

    done = []
    for uuid, m, exp in expired:
        try:
            # 到期改为限速而不是停用:停用等于人被彻底挡在外面,而到期更接近
            # "该续期了"的提醒。限速留了一条能干活的路,也留出处理时间。
            _adm.set_account_throttle(
                uuid, True,
                f"账号已于 {time.strftime('%Y-%m-%d', time.localtime(exp))} 到期")
            done.append(m.get("name"))
        except Exception as e:
            if _state.enabled():raise
            print(f"停用 {m.get('name')} 失败:{type(e).__name__}: {e}")

    fresh = []
    for uuid, m, exp, days in warn:
        tag = f"{uuid}:{days}"
        if tag not in sent:
            fresh.append((m.get("name"), days,
                          time.strftime("%Y-%m-%d", time.localtime(exp))))
            sent.add(tag)

    value={"at":now,"warned":sorted(sent)}
    if _state.enabled():_state.save(Path(STATE).name,value)
    else:Path(STATE).write_text(json.dumps(value,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')

    if done:
        print(f"已到期限速 {len(done)} 个:{'、'.join(done)}")
    if fresh:
        for name, days, when in fresh:
            print(f"即将到期:{name} 还剩 {days} 天({when})")
    if not done and not fresh:
        total = sum(1 for m in roster.values() if m.get("expire_at"))
        print(f"无到期或临期账号(共 {total}/{len(roster)} 个账号设了有效期)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
