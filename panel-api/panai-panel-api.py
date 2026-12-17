#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2021 PanAI
# PanAI-FreeVPN 面板后端 —— 替代 Hiddify,直管本机 raw xray(VLESS Reality + mlkem768)。
# 把原 8770(user-manage.py)的用户管理逻辑,以 Hiddify-v2 兼容形状暴露给 React 面板(8443)。
# 零第三方依赖(标准库 http.server),部署在 CA 节点本地,直接读写本机 xray 配置。
#
# 鉴权:请求头 Hiddify-API-Key 必须匹配 legacy admin_key 或 admins[].key。
# 端点(nginx 把 /api/v2/ 剥到 /):
#   GET    /panel/info/            -> {version}
#   GET    /admin/me/              -> 管理员
#   GET    /admin/admin_user/      -> [管理员]
#   GET    /admin/user/            -> 用户列表(ApiUser[])
#   POST   /admin/user/            -> 新增用户
#   PATCH  /admin/user/<uuid>/     -> 改用户(名/备注/启停/限额/天数)
#   DELETE /admin/user/<uuid>/     -> 删用户
#   GET    /admin/server_status/   -> CPU/内存/连接
#   POST   /admin/bulk_register/   -> 批量登记持有人与设备(只改这两个字段)
#   GET    /admin/kernel/          -> 四台 Xray 内核事实(配置面+内核计量)
import calendar
import hashlib
import datetime
import json
import concurrent.futures
import shlex
import panai_identity
import panai_safe
import panai_ha_state as _state
import panai_ha_config as _shared_cfg
from functools import wraps
import os
import re
import secrets
import subprocess
import threading
import time
import uuid as uuidlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from node_policy import all_nodes as policy_all_nodes
from node_policy import nodes_for_subscription
from node_policy import nodes_for_user

# ---------------- 配置(部署时由 /etc/panai-panel/config.json 覆盖) ----------------
DEFAULTS = {
    "listen_host": "127.0.0.1",
    "listen_port": 9009,
    "admin_key": "",                       # 必填:登录用的密钥(也是 admin link 里的段)
    "admin_name": "Arch-GPT-VPN Admin",
    "admins": [],                           # 可选:独立可撤销的额外管理员
    "version": "1.0.0",
    "xray_config": "/usr/local/etc/xray/config.json",
    "xray_bin": "/usr/local/bin/xray",
    "xray_service": "xray",
    "xray_api": "127.0.0.1:10085",         # xray API(HandlerService)地址,用于热加/热删,免重启
    "inbound_tag": "vless-in",             # 主 VLESS inbound 的 tag
    "roster": "/etc/panai-panel/roster.json",
    "sub_dir": "/var/www/sub",             # 订阅文件目录(可选)
    "sub_base": "https://sub.vpn-origin.example:2096",  # 订阅基址(短链=扫码内容)
    "sub_peers": ["192.0.2.233", "192.0.2.232"],  # 订阅冗余:写/删时同步到这几台
    "sub_ssh_key": "/root/.ssh/id_ed25519",   # 推送订阅用的 SSH 私钥
    # 本节点(CA)VLESS Reality + mlkem768 链接参数:
    "node": {
        "label": "Arch-GPT-VPN-USA-LAX-A1",
        "address": "192.0.2.231",
        "port": 443,
        "sni": "www.apple.com",
        "pbk": "f5hW1vsWbFbq0Oyw28o0Ee4KIexFXAsULJD2hkNXK24",
        "sid": "30157495c65cc8d7",
        "fp": "chrome",
        "encryption": "",                  # 必填:mlkem768 client encryption 串(.0rtt...)
    },
}

CFG_PATH = os.environ.get("PANAI_PANEL_CONFIG", "/etc/panai-panel/config.json")


def load_cfg():
    cfg = json.loads(json.dumps(DEFAULTS))
    try:
        ext = _shared_cfg.load(CFG_PATH)
        for k, v in ext.items():
            if isinstance(v, dict) and isinstance(cfg.get(k), dict):
                cfg[k].update(v)
            else:
                cfg[k] = v
    except FileNotFoundError:
        pass
    return cfg


_state.prepare_startup()
CFG = load_cfg()


# ---------------- 自动部署后端(可选集成 deploy_core)----------------
# deploy_core = server/deploy-api-handler.py(改名),框架无关核心:校验/异步任务/调 deploy-remote.py。
# 缺文件/缺依赖时优雅降级(deploy_core=None),不影响用户管理主功能。
import sys as _sys

_DEPLOY_DIR = CFG.get("deploy_dir", "/opt/panai-panel/deploy")
os.environ.setdefault("DEPLOY_REMOTE_SCRIPT", os.path.join(_DEPLOY_DIR, "deploy-remote.py"))
try:
    if _DEPLOY_DIR not in _sys.path:
        _sys.path.insert(0, _DEPLOY_DIR)
    import deploy_core  # noqa: E402
except Exception:
    deploy_core = None

# 连接画像采集器(每用户·每 IP·客户端/系统家族);缺文件优雅降级。
try:
    if "/opt/panai-panel" not in _sys.path:
        _sys.path.insert(0, "/opt/panai-panel")
    import panai_conn  # noqa: E402
except Exception:
    panai_conn = None

# 管理动作层(nftables 拉黑/解封 + 每IP流量 + 最大IP自动封 + 踢下线);缺文件优雅降级。
try:
    import panai_admin  # noqa: E402
except Exception:
    panai_admin = None

# 异常告警引擎(多国IP/超并发/新IP/异地/自动封 → 飞书App+企业微信);缺文件优雅降级。
try:
    import panai_alert  # noqa: E402
except Exception:
    panai_alert = None

# 内核视图(四台 Xray 的入站/传输/REALITY/后量子/路由/内核计量);缺文件优雅降级。
try:
    import panai_kernel  # noqa: E402
except Exception:
    panai_kernel = None

# 设备自报坐标(GNSS 签到)。IP 反查的天花板是城市级,10 米级只能由设备自己报。
# 该模块的两个端点是**免鉴权**的(用户点链接时手里没有 admin key),
# 凭据是一次性短时 token,见 panai_locfix 模块文档。缺文件优雅降级。
try:
    import panai_locfix  # noqa: E402
except Exception:
    panai_locfix = None

# 机构名清洗(砍掉公司注册地址)。panai_geo 缺席时原样返回 —— 宁可显示
# 不好看的原串,也不要因为一个展示用的辅助函数把审计端点整个打挂。
try:
    from panai_geo import clean_org as _GEO_CLEAN  # noqa: E402
except Exception:
    def _GEO_CLEAN(org):
        return org


# ---------------- 名册(uuid -> 元数据,xray 只存 uuid) ----------------
def load_roster():
    if _state.enabled():return _state.load('roster.json',{})
    try:
        return json.loads(Path(CFG["roster"]).read_text(encoding="utf-8"))
    except Exception:
        return {}


def save_roster(r):
    if _state.enabled():return _state.save('roster.json',r)
    p = Path(CFG["roster"])
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(r, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.chmod(tmp, 0o600)
    os.replace(tmp, p)


# ---------------- xray 配置读写 ----------------
def xray_load():
    return json.loads(Path(CFG["xray_config"]).read_text(encoding="utf-8"))


def main_inbound(c):
    tag = CFG["inbound_tag"]
    for ib in c["inbounds"]:
        if ib.get("tag") == tag:
            return ib
    return c["inbounds"][0]


def xray_clients(c):
    return main_inbound(c)["settings"].setdefault("clients", [])


def persist_config(c):
    """写盘 + 校验,但【不重启】。实时生效靠 xray API(adu/rmu)。"""
    if panai_safe.off():panai_safe.refuse('persist_config')
    p = Path(CFG["xray_config"])
    try:
        (p.with_suffix(f".json.bak-{time.strftime('%Y%m%d-%H%M%S')}")
         ).write_text(p.read_text(encoding="utf-8"), encoding="utf-8")
    except Exception:
        pass
    tmp = p.parent / f".panai-xraytest-{os.getpid()}-{int(time.time())}.json"
    tmp.write_text(json.dumps(c, ensure_ascii=False, indent=2), encoding="utf-8")
    t = subprocess.run([CFG["xray_bin"], "run", "-test", "-format", "json", "-config", str(tmp)],
                       capture_output=True, text=True)
    if t.returncode != 0:
        tmp.unlink(missing_ok=True)
        raise RuntimeError("xray 配置校验失败: " + (t.stderr or t.stdout)[:300])
    os.replace(tmp, p)


def xray_api_add(client):
    """热加一个 client 到运行中的 inbound(免重启)。client 需含 id + email。"""
    if panai_safe.off():panai_safe.refuse('xray_api_add')
    c = xray_load()
    ib = json.loads(json.dumps(main_inbound(c)))
    ib["settings"]["clients"] = [client]
    fd = Path(f"/tmp/.panai-adu-{os.getpid()}-{int(time.time()*1000)}.json")
    fd.write_text(json.dumps({"inbounds": [ib]}), encoding="utf-8")
    try:
        r = subprocess.run([CFG["xray_bin"], "api", "adu", "-s", CFG["xray_api"], str(fd)],
                           capture_output=True, text=True, timeout=15)
        if "Added 1 user" not in (r.stdout + r.stderr):
            raise RuntimeError("xray api adu 失败: " + (r.stderr or r.stdout)[:200])
    finally:
        fd.unlink(missing_ok=True)


def xray_api_remove(email):
    """按 email 热删(免重启)。"""
    if panai_safe.off():panai_safe.refuse('xray_api_remove')
    subprocess.run([CFG["xray_bin"], "api", "rmu", "-s", CFG["xray_api"],
                    f"-tag={CFG['inbound_tag']}", email],
                   capture_output=True, text=True, timeout=15)


def all_nodes():
    """全部节点(用于生成订阅 + 多机加删)。优先 CFG['nodes'];回退单 CFG['node']。"""
    return policy_all_nodes(CFG)


def vless_link_for(uid, name, n, marker=""):
    from panai_subscriptions import vless_link_for as canonical_link
    return canonical_link(uid,name,n,marker)


def ordered_nodes_for_role(role, meta=None):
    """按角色排序节点:该角色默认节点排第一(客户端默认选它),备用节点(104)排末尾。"""
    allowed = nodes_for_subscription(CFG, meta) if meta is not None else all_nodes()
    nodes = [x for x in allowed if x.get("encryption")]
    roles = CFG.get("roles", {})
    order = roles.get(role) or roles.get(CFG.get("default_role", "business"))
    if not order:
        return nodes
    by_code = {n.get("code"): n for n in nodes}
    out = [by_code[c] for c in order if c in by_code]
    out += [n for n in nodes if n.get("code") not in order]  # 配置没列到的兜底
    return out


def vless_link(uid, name, meta=None):
    """主节点(第一个)的单条链接,用于 subscription 字段回退。"""
    ns = [x for x in nodes_for_subscription(CFG, meta or {}) if x.get("encryption")]
    return vless_link_for(uid, name, ns[0]) if ns else ""


def _alias(uid, meta):
    """该账号在节点上使用的 email。email 会原样进 access.log,所以不能是 uuid。

    meta 取不到时回落 uuid —— 加用户比"名字好看"重要,
    宁可这一个账号维持旧形态,也不要因为拿不到名字就加不进去。
    """
    return panai_identity.email_for(uid, meta or {})


def _sync_user_to_node(uid, code, op, meta=None):
    """只对单个节点执行加/删。用于落点差量同步,避免波及无关节点。"""
    if panai_safe.off():panai_safe.refuse('_sync_user_to_node')
    key = CFG.get("node_ssh_key", "/root/.ssh/id_ed25519")
    helper = CFG.get("node_user_helper", "/usr/local/bin/panai-node-user")
    for n in all_nodes():
        if (n.get("code") or "") != code:
            continue
        if panai_safe.manual_only():
            import panai_guarded
            panai_guarded.converge([n], CFG, dict(kind='user', uid=uid, alias=_alias(uid,meta), present=op=='add'))
            return True
        if _state.enabled():
            _state.effect('user',code,{'uuid':uid,'alias':_alias(uid,meta),'present':op=='add'})
            return True
        try:
            if n.get("local"):
                r = subprocess.run([helper, op, uid, _alias(uid, meta)], capture_output=True, text=True, timeout=20)
            else:
                r = subprocess.run(
                    ["ssh", "-i", key, "-o", "StrictHostKeyChecking=yes",
                     "-o", "BatchMode=yes", "-o", "ConnectTimeout=8",
                     f"root@{n['address']}", f"{helper} {op} {uid} {shlex.quote(_alias(uid, meta))}"],
                    capture_output=True, text=True, timeout=30)
        except (OSError, subprocess.TimeoutExpired):
            return False
        return r.returncode == 0 and (r.stdout or "").strip().split()[:1] == ["OK"]
    return False


def _sync_user_to_nodes(uid, op, meta=None):
    """Apply a user operation to its policy nodes; delete always covers every node."""
    if panai_safe.off():panai_safe.refuse('_sync_user_to_nodes')
    key = CFG.get("node_ssh_key", "/root/.ssh/id_ed25519")
    helper = CFG.get("node_user_helper", "/usr/local/bin/panai-node-user")
    ok = 0
    targets = all_nodes() if op == "del" else nodes_for_user(CFG, meta or {})
    if panai_safe.manual_only():
        import panai_guarded
        panai_guarded.converge(targets, CFG, dict(kind='user', uid=uid, alias=_alias(uid,meta), present=op=='add'))
        return len(targets), len(targets)
    if _state.enabled():
        for n in targets:
            _state.effect('user',n['code'],{'uuid':uid,'alias':_alias(uid,meta),'present':op=='add'})
        return len(targets),len(targets)
    for n in targets:
        try:
            if n.get("local"):
                r = subprocess.run([helper, op, uid, _alias(uid, meta)], capture_output=True, text=True, timeout=20)
            else:
                r = subprocess.run(
                    ["ssh", "-i", key, "-o", "StrictHostKeyChecking=yes",
                     "-o", "ConnectTimeout=8", "-o", "BatchMode=yes",
                     f"root@{n['address']}", f"{helper} {op} {uid} {shlex.quote(_alias(uid, meta))}"],
                    capture_output=True, text=True, timeout=25)
            if r.returncode == 0 and (r.stdout or "").strip().split()[:1] == ["OK"]:
                ok += 1
        except Exception:
            pass
    return ok, len(targets)


# ---------------- 业务:用户 CRUD ----------------
def now_ts():
    return int(time.time())


def to_api_user(uid, meta, online=None):
    created = meta.get("created", 0)
    days = meta.get("package_days")
    remaining = None
    if days:
        elapsed = (now_ts() - created) / 86400 if created else 0
        remaining = max(0, int(days - elapsed))
    on = online or {}
    is_online = bool(on.get("nodes"))
    # 在 备注 列追加一行实时/历史 IP 摘要(不改存储的 comment,只改返回值)
    comment = meta.get("comment", "")
    if panai_conn is not None:
        try:
            s = panai_conn.ip_summary(uid)
            if s:
                comment = (comment + " ｜ " + s) if comment else s
        except Exception:
            pass
    return {
        "uuid": uid,
        "name": meta.get("name", uid[:8]),
        "exclude_from_panel_statistics": bool(panai_conn and
            panai_conn.excluded_from_panel_statistics(meta, CFG)),
        "comment": comment,
        "current_usage_GB": meta.get("current_usage_GB", 0),
        "usage_limit_GB": meta.get("usage_limit_GB", 0),
        **_quota_view(meta),
        "sub_urls": sub_urls(meta),                          # 两种取用地址
        "nodes": meta.get("nodes") or [],                    # 管理员白名单(空=不限)
        "nodes_blocked": meta.get("nodes_blocked") or [],    # 配额用尽被临时封锁
        "package_days": days,
        "remaining_days": remaining,
        "last_online": meta.get("last_online"),
        "enable": meta.get("enable", True),
        "is_active": is_online,                       # 真实在线(有活跃连接)
        "online_nodes": on.get("nodes", []),          # 连在哪些节点
        "online_ips": len(set(on.get("ips", []))),    # 在线 IP 数
        "mode": "no_reset",
        "added_by_uuid": "admin",
        "role": meta.get("role", CFG.get("default_role", "business")),
        "owner": meta.get("owner", ""),               # 归属人(空=未分组)
        "device": meta.get("device", ""),             # 设备标签
        "kind": meta.get("kind", "shared"),           # device=独立设备号 / shared=旧共用号(可拆)
        "max_ips": int(meta.get("max_ips") or 0),     # 该号允许的并发 IP 上限(0=用全局阈值)
        "subscription": vless_link(uid, meta.get("name", uid[:8]), meta),
        # 订阅短链(=扫码内容;客户端扫这个导入订阅,拿全部节点)。无 subid 则回退 vless 链接
        "sub_url": (f"{CFG['sub_base'].rstrip('/')}/{meta['subid']}"
                    if meta.get("subid") and CFG.get("sub_base")
                    else vless_link(uid, meta.get("name", uid[:8]), meta)),
    }


def _clean_string_list(value, upper=False):
    """把外部传入的数组洗成干净的字符串列表;非数组抛错而不是静默吞掉。"""
    if value is None:
        return []
    if not isinstance(value, list):
        raise ValueError("期望数组")
    out = []
    for item in value:
        s = str(item).strip()
        if not s:
            continue
        out.append(s.upper() if upper else s)
    return out


def _parse_max_ips(value, default=0):
    """并发 IP 上限:非法值回退默认,不让 roster 里出现 'abc' 这种脏数据。"""
    try:
        n = int(value)
    except (TypeError, ValueError):
        return default
    return max(0, n)


def _valid_subid(sid):
    """订阅 ID 形态校验(u + 十六进制),防止路径穿越与畸形文件名。"""
    return bool(sid) and bool(re.fullmatch(r"u[0-9a-f]{8,32}", str(sid)))


def _record_subid_history(uid, old_sid, new_sid, reason="rotate"):
    """订阅轮换留痕:谁、什么时候、从哪个 subid 换到哪个、因为什么。

    对启用脱敏审计的账号仅记录不可用于认证的摘要。滚动保留最近 500 条。
    """
    path = Path(CFG.get("state_dir", "/etc/panai-panel")) / "subid-history.json"
    meta=load_roster().get(uid,{})
    if (panai_identity.future_no_record(meta,CFG) or
            any(meta.get('name','').startswith(group) for group in CFG.get('no_traffic_record_groups',[]) or [])):
        return
    if meta.get('name') in CFG.get('masked_subscription_accounts', []):
        uid = panai_identity.audit_ref(uid)
        old_sid, new_sid = [hashlib.sha256(k.encode()).hexdigest() if k else None
                            for k in (old_sid, new_sid)]
    if _state.enabled():
        hist=_state.load('subid-history.json',[])
        hist.append({'uuid':uid,'old':old_sid,'new':new_sid,'reason':reason,'ts':int(time.time())})
        return _state.save('subid-history.json',hist[-500:])
    try:
        hist = json.loads(path.read_text(encoding="utf-8")) if path.exists() else []
    except Exception:
        hist = []
    hist.append({"uuid": uid, "old": old_sid, "new": new_sid,
                 "reason": reason, "ts": int(time.time())})
    hist = hist[-500:]
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(hist, ensure_ascii=False), encoding="utf-8")
    try:
        tmp.chmod(0o600)
    except Exception:
        pass
    tmp.replace(path)


def sub_urls(meta):
    """一条订阅的两种取用地址:老客户端用 base64 链接列表,支持完整配置的用 .json。"""
    base = (CFG.get("sub_base") or "").rstrip("/")
    sid = meta.get("subid")
    if not (base and sid):
        return {}
    return {"links": f"{base}/{sid}", "xray_config": f"{base}/{sid}.json"}


@_state.atomic
def rotate_sub(uid):
    """换发订阅:生成新 subid、写新文件并同步四台、删除旧文件。用于泄露处置。"""
    roster = load_roster()
    meta = roster.get(uid)
    if not meta:
        raise ValueError("未知用户")
    old = meta.get("subid")
    meta["subid"] = "u" + secrets.token_hex(8)
    if meta.get("name") in CFG.get("masked_subscription_accounts", []):
        if panai_safe.off():
            panai_safe.refuse('masked subscription rotation')
        import panai_audit_rotation
        links, full = render_sub(uid, meta)
        def commit():
            current = load_roster()
            if (current.get(uid) or {}).get('subid') != old:
                raise RuntimeError('subscription changed during preparation')
            current[uid]['subid'] = meta['subid']
            save_roster(current)
            _record_subid_history(uid, old, meta['subid'])
        if _state.enabled():
            nodes = all_nodes()
            if not nodes or not old or not full or any(_state.node_is_offline(n['code']) for n in nodes):
                raise _state.StateBlocked('masked rotation requires all replicas')
            commit()
            for n in nodes:
                _state.effect('subscription', n['code'], {
                    'subid': meta['subid'], 'links': links, 'config': full, 'present': True,
                    'audit_previous_sha256': hashlib.sha256(old.encode()).hexdigest()})
            remove_sub(old)
            targets = len(nodes)
        else:
            try:
                targets = panai_audit_rotation.publish(
                    dict(uid=uid, old=old, new=meta['subid'], links=links, config=full), CFG, commit)
            except Exception:
                raise RuntimeError('脱敏换发未确认，须核对各副本状态，禁止自动重试') from None
        return {"uuid": panai_identity.audit_ref(uid), "name": meta["name"],
                "sync": {"targets": targets, "old_revoked": True, "failed_nodes": []},
                "rotated_at": int(time.time())}
    save_roster(roster)
    _record_subid_history(uid, old, meta["subid"])   # 轮换留痕,供事后审计
    write_sub(uid, meta)          # 新文件 + 同步对端
    failed = []
    targets = 1 + len(CFG.get("sub_peers") or [])      # 本机 + 各副本
    if old:
        remove_sub(old)           # 旧文件四台一起删
        # 逐台核实旧订阅确实不可读 —— 删不掉却报成功等于假止损
        sub_dir = CFG.get("sub_dir", "/var/www/sub")
        if not _state.enabled() and (Path(sub_dir) / old).exists():
            failed.append("local")
        key = CFG.get("sub_ssh_key")
        for ip in ([] if _state.enabled() else CFG.get("sub_peers") or []):
            try:
                r = subprocess.run(
                    ["ssh", "-i", key, "-o", "StrictHostKeyChecking=yes",
                     "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", f"root@{ip}",
                     f"test -f {sub_dir}/{old} && echo EXISTS || echo GONE"],
                    capture_output=True, text=True, timeout=20)
                if "GONE" not in (r.stdout or ""):
                    failed.append(ip)
            except Exception:
                failed.append(ip)                      # 核实不了就当作未撤销,宁严勿松
    return {"uuid": uid, "name": meta.get("name"), "old_subid": old,
            "subid": meta["subid"], "urls": sub_urls(meta),
            "sync": {"targets": targets, "old_revoked": not failed,
                     "failed_nodes": failed},
            "rotated_at": int(time.time())}


def sub_audit(limit=200, uuid=None):
    """订阅拉取审计。事件由 panai_conn 从四台 nginx 日志增量采集。"""
    if panai_conn is None:
        raise RuntimeError("连接画像模块未就绪")
    data = panai_conn._load("sub-audit.json", {"events": []})
    geo = panai_conn._load("geo-cache.json", {})
    roster = load_roster()
    refs = panai_conn.masked_refs(roster)
    hidden = {uid for uid, meta in roster.items()
              if panai_conn.hidden_from_panel(meta, CFG)}
    # 兼容升级前误标为 blocked 的成功响应，保留原始审计文件。
    evs = [dict(e, blocked=False, cache_not_modified=True)
           if e.get("status") == 304 else dict(e, blocked=False)
           if isinstance(e.get("status"), int) and 200 <= e["status"] < 300 else dict(e)
           for e in data.get("events", []) if e.get("uuid") not in hidden]
    blocked = sum(1 for e in evs if e.get("blocked"))
    if uuid:
        evs = [e for e in evs if e.get("uuid") == uuid or refs.get(e.get("uuid")) == uuid]
    evs = evs[-int(limit):][::-1]          # 最近的排前面
    for e in evs:
        g = geo.get(e.get("ip")) or {}
        e["city"] = g.get("city")
        # 给界面的是**清洗过的**机构名。原串带公司注册地址(AS4134 =
        # "…No.31,Jin-rong Street"),那是登记地不是 IP 所在地,直接显示会
        # 让全国电信用户看起来都在北京金融街同一条街上。
        # 旧缓存(SCHEMA<8)还没有 isp_short,现算一次兜底 —— 等回填,
        # 界面就要在回填完成前一直显示错的。
        e["isp"] = _GEO_CLEAN(g.get("isp_short") or g.get("isp"))
        e["asn"] = g.get("as")
        e["net_type"] = g.get("net_type")
        e["net_label"] = g.get("net_label")
        e["user_name"] = (roster.get(e.get("uuid")) or {}).get("name")
        if e.get('uuid') in refs:
            e['sub'] = e['uuid'] = refs[e['uuid']]
    return {"events": evs, "total": sum(e.get("uuid") not in hidden
            for e in data.get("events", [])), "blocked_total": blocked}


def sub_bindings():
    """各订阅的首用画像(基线国家/客户端)与违规记录。"""
    if panai_conn is None:
        raise RuntimeError("连接画像模块未就绪")
    b = panai_conn._load("sub-binding.json", {})
    roster = load_roster()
    refs = panai_conn.masked_refs(roster)
    out = []
    for uid, rec in b.items():
        meta = roster.get(uid) or {}
        if panai_conn.hidden_from_panel(meta, CFG):
            continue
        vio = rec.get("violations", [])
        out.append({
            "uuid": refs.get(uid, uid), "name": meta.get("name"), "owner": meta.get("owner"),
            "first_ts": rec.get("first_ts"),
            "countries": rec.get("countries", {}), "apps": rec.get("apps", {}),
            "violations": vio[-10:][::-1],
            "violation_count": len(vio),
            "worst": ("high" if any(r.get("level") == "high"
                                    for v in vio for r in v.get("reasons", []))
                      else ("medium" if vio else None)),
        })
    out.sort(key=lambda x: (x["worst"] != "high", x["worst"] != "medium",
                            -x["violation_count"]))
    return {"bindings": out}


def _meter_read(node):
    """Read cumulative counters without resetting them. Reject a restart during sampling."""
    stamp = "LC_ALL=C TZ=UTC systemctl show xray -p ExecMainStartTimestamp --value"
    query = shlex.join([CFG["xray_bin"], "api", "statsquery", "-s", CFG["xray_api"],
                       "-pattern", "user>>>"])
    command = f"set -e; {stamp}; {query}; echo; {stamp}"
    argv = ["sh", "-c", command] if node.get("local") else [
        "ssh", "-i", CFG.get("node_ssh_key", "/root/.ssh/id_ed25519"), "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=8", "-o", "StrictHostKeyChecking=yes", "root@" + node["address"], command]
    try:
        result = subprocess.run(argv, timeout=20, capture_output=True, text=True, check=True)
        first, *body, last = result.stdout.strip().splitlines()
        if first != last:
            return None
        start = calendar.timegm(time.strptime(first[4:], "%Y-%m-%d %H:%M:%S UTC"))
        stats = json.loads("\n".join(body))["stat"]
        totals = {}
        for item in stats:
            match = re.fullmatch(r"user>>>(.+?)>>>traffic>>>(uplink|downlink)", item["name"])
            if match:
                value = int(item.get("value", 0))
                if value < 0:
                    return None
                email = match[1]
                totals[email] = totals.get(email, 0) + value
        return (start, totals) if totals else None
    except (OSError, subprocess.SubprocessError, ValueError, TypeError, KeyError):
        return None


def _advance_meter(old, sample, now, boundary):
    """Only count bytes attributable to this month. Retain the last good sample on failure."""
    same_month = old.get("updated", 0) >= boundary
    if not sample or not 0 < sample[0] <= now:
        return dict(old, failed=True) if same_month and old else None
    start, totals = sample
    same_process = start == old.get("start")
    accounts = dict(old["accounts"]) if same_month else {}
    since = old["since"] if same_month else (start if start >= boundary else now)
    for key, total in totals.items():
        prior = accounts.get(key, {})
        if prior and same_process:
            previous = prior["last"]
            delta = total - previous if total >= previous else total
        elif start >= boundary or (same_process and same_month):
            delta = total
        else:
            delta = 0  # first sample of a process spanning a month boundary
        accounts[key] = {"last": total, "used": prior.get("used", 0) + delta}
    return dict(since=since, start=start, updated=now, failed=False, accounts=accounts)


def _meter_path():
    return Path(CFG["roster"]).with_name("node-observed-traffic.json")


def _meter_index(roster):
    """Allow a legacy alias only when it resolves to one registered identity."""
    candidates = {}
    for uid, meta in roster.items():
        for alias in panai_identity.build_index({uid: meta}):
            candidates.setdefault(alias, set()).add(uid)
    for inbound in xray_load()["inbounds"]:
        if inbound.get("protocol") != "vless":
            continue
        for client in inbound.get("settings", {}).get("clients", []):
            alias = client.get("email")
            if alias:
                candidates.setdefault(alias, set()).add(client.get("id"))
    return {alias: next(iter(ids)) for alias, ids in candidates.items()
            if len(ids) == 1 and ids.issubset(roster)}


def _meter_period(now):
    # The active panel may run on a UTC or UTC+8 host. Both use the same calendar.
    local = datetime.datetime.fromtimestamp(now, datetime.timezone(datetime.timedelta(hours=8)))
    start = local.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    return local.strftime("%Y-%m"), int(start.timestamp())


def _meter_tick():
    """Observation only. The quota writer and enforcement ledger are independent."""
    if not panai_safe.manual_only() or panai_conn is None:
        return
    path = _meter_path()
    if path.is_symlink():
        raise ValueError("unsafe meter path")
    nodes = [n for n in CFG.get("nodes", []) if n.get("code")]
    if not nodes:
        return
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(4, len(nodes))) as pool:
        results = list(pool.map(_meter_read, nodes))
    roster = load_roster()
    if not roster or not panai_safe.manual_only():
        return
    _commit_meter(nodes, results, roster)


@_state.atomic
def _commit_meter(nodes, results, roster):
    path = _meter_path()
    if not panai_safe.manual_only() or path.is_symlink():
        return
    if _state.enabled():
        roster = load_roster()
        previous = _state.load(path.name, {"samples": {}})["samples"]
    else:
        previous = json.loads(path.read_bytes())["samples"] if path.exists() else {}
    if not roster:
        return
    index = _meter_index(roster)
    skip = tuple(CFG.get("no_traffic_record_groups", ["架构专用", "全栈专用"]) or [])
    refs = {uid: panai_identity.audit_ref(uid) for uid, meta in roster.items()
            if not panai_conn.excluded_from_panel_statistics(meta, CFG)
            and not panai_identity.future_no_record(meta, CFG)
            and not (meta.get("name") or "").startswith(skip)}
    visible = set(refs.values())
    now = int(time.time())
    month, boundary = _meter_period(now)
    samples = {}
    for node, result in zip(nodes, results):
        code = node["code"]
        sample = None
        unmatched = 0
        if result:
            start, totals = result
            values = {}
            for email, value in totals.items():
                uid = panai_identity.uuid_for(email, index)
                if uid is None:
                    unmatched += 1
                key = refs.get(uid)
                if key:
                    values[key] = values.get(key, 0) + value
            if unmatched < len(totals):
                sample = start, values
        item = _advance_meter(previous.get(code, {}), sample, now, boundary)
        if item:
            if not item["failed"]:
                item["unmatched"] = unmatched
            item["accounts"] = {k: v for k, v in item["accounts"].items() if k in visible}
            samples[code] = item
    if _state.enabled():
        _state.save(path.name, dict(period=month, samples=samples))
        return
    import tempfile
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as f:
        try:
            json.dump(dict(period=month, samples=samples), f)
            f.flush()
            os.fsync(f.fileno())
            os.replace(f.name, path)
        finally:
            Path(f.name).unlink(missing_ok=True)


def _meter_loop():
    while panai_safe.manual_only():
        try:
            _meter_tick()
        except (_state.StateBlocked, Exception) as exc:
            print("quota observation failed:", type(exc).__name__, flush=True)
        time.sleep(120)


def _quota_store():
    try:
        path = Path(CFG["roster"]).with_name("node-user-traffic.json")
        data = json.loads(path.read_bytes())
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _quota_view(meta):
    # Match panai_node_quota.covered / thresholds without importing its writer lease.
    import math
    unknown = dict(quota_kind="unknown", limit_gb=None, total_gb=None)
    policy = CFG.get("quota_policy")
    if not isinstance(policy, dict) or CFG.get("node_quota_policies"):
        return unknown
    patterns = policy.get("patterns")
    name = meta.get("name")
    if not name or not isinstance(patterns, list) or not patterns or not all(
            isinstance(p, str) and p.strip() for p in patterns):
        return unknown
    if panai_identity.future_no_record(meta, CFG):
        return unknown
    try:
        node = float(policy.get("node_throttle_gb", 10))
        total = float(policy.get("total_gb", 300))
        account = float(meta.get("usage_limit_GB") or 0)
    except (TypeError, ValueError, OverflowError):
        return unknown
    if not all(math.isfinite(x) and x > 0 for x in (node, total)) or not math.isfinite(account) or account < 0:
        return unknown
    if name.startswith(tuple(patterns)):
        return dict(quota_kind="limited", limit_gb=node, total_gb=total)
    if account:
        return dict(quota_kind="account", limit_gb=None, total_gb=account)
    return dict(quota_kind="unlimited", limit_gb=None, total_gb=None)


def node_usage():
    """Read configured limits independently from the optional monthly meter."""
    if panai_conn is None:
        raise RuntimeError("quota visibility unavailable")
    store = _quota_store()
    month, _ = _meter_period(time.time())
    samples = {}
    if panai_safe.manual_only():
        try:
            meter = (_state.load(_meter_path().name, {}) if _state.enabled()
                     else json.loads(_meter_path().read_bytes()))
            if meter["period"] == month:
                samples = meter["samples"]
        except (OSError, ValueError, TypeError, KeyError):
            pass
    period = month if samples else store.get("period")
    codes = [n["code"] for n in CFG.get("nodes", []) if n.get("code")]
    books = store.get("nodes")
    current = bool(samples) or (period == month and isinstance(books, dict) and bool(books))
    observed = {code: dict(since=v["since"], updated=v["updated"], unmatched=v.get("unmatched", 0),
                           stale=v["failed"] or time.time() - v["updated"] > 360)
                for code, v in samples.items() if code in codes}
    roster = load_roster()
    refs = panai_conn.masked_refs(roster)
    skip = tuple(CFG.get("no_traffic_record_groups", ["架构专用", "全栈专用"]) or [])
    rows = []
    for uid, meta in roster.items():
        if panai_conn.excluded_from_panel_statistics(meta, CFG):
            continue
        name = meta.get("name") or "未命名账号"
        quota = _quota_view(meta)
        used = {}
        if current and not name.startswith(skip) and not panai_identity.future_no_record(meta, CFG):
            for code in codes:
                if samples:
                    entry = samples.get(code, {}).get("accounts", {}).get(panai_identity.audit_ref(uid))
                else:
                    book = books.get(code)
                    entry = book.get(uid) if isinstance(book, dict) else None
                value = entry.get("used") if isinstance(entry, dict) else None
                if type(value) is int and value >= 0:
                    used[code] = value / 10 ** 9
        rows.append({"uuid": refs.get(uid, uid), "name": name, **quota, "used_gb": used,
                     "metered_nodes": codes if quota["quota_kind"] == "limited" else [],
                     "blocked": meta.get("nodes_blocked") or []})
    rows.sort(key=lambda r: (-sum(r["used_gb"].values()), r["name"]))
    return {"month": month, "period": period, "current": current, "rows": rows,
            "nodes": codes, "observed": observed, "automatic_off": panai_safe.off()}


def list_users():
    c = xray_load()
    server_ids = {cl.get("id") for cl in xray_clients(c)}
    roster = load_roster()
    om = online_map()
    out = []
    for uid in server_ids:
        meta = roster.get(uid, {})
        if panai_conn and panai_conn.hidden_from_panel(meta, CFG):
            continue
        if not meta:
            meta = {"name": "（共享订阅·老用户合用）", "comment": "同事扫老订阅都在此身份,IP数=在连人数;建议改发独立用户", "enable": True}
        out.append(to_api_user(uid, meta, online=om.get(uid)))
    return out


@_state.atomic
def add_user(body):
    name = (body.get("name") or "").strip() or f"user-{secrets.token_hex(3)}"
    if not re.match(r"^[\w.\- 一-鿿]{1,40}$", name):
        raise ValueError("用户名仅限字母数字中文 . _ - 空格,≤40")
    roster = load_roster()
    if any((meta.get("name") or "").strip() == name for meta in roster.values()):
        raise ValueError("用户名已存在")
    uid = str(uuidlib.uuid4())
    role = body.get("role") if body.get("role") in (CFG.get("roles") or {}) else CFG.get("default_role", "business")
    meta = {
        "name": name,
        "comment": body.get("comment", ""),
        "role": role,
        "created": now_ts(),
        "package_days": body.get("package_days"),
        "usage_limit_GB": body.get("usage_limit_GB", 0),
        "enable": True,
        "subid": "u" + secrets.token_hex(8),
    }
    # 精准管理维度:一设备一号(kind=device)+ owner 归组;设备号默认限 2 个并发 IP
    if (body.get("owner") or "").strip():
        meta["owner"] = body["owner"].strip()
    if (body.get("device") or "").strip():
        meta["device"] = body["device"].strip()
    meta["kind"] = body.get("kind") if body.get("kind") in ("device", "shared") else "device"
    # 裸 int() 抛出的是 "invalid literal for int() with base 10: \'abc\'" ——
    # 操作者看不出是哪个字段错了。校验必须在下发到节点之前完成:
    # 先建号再失败会留下一个节点上有、名册里没有的幽灵账号。
    if body.get("max_ips") not in (None, ""):
        try:
            meta["max_ips"] = max(0, int(body["max_ips"]))
        except (TypeError, ValueError):
            raise ValueError(f"max_ips 必须是非负整数,收到 {body['max_ips']!r}")
    else:
        meta["max_ips"] = 2 if meta["kind"] == "device" else 0
    ok, expected = _sync_user_to_nodes(uid, "add", meta)
    if ok != expected:
        _sync_user_to_nodes(uid, "del")
        raise RuntimeError(f"节点同步失败({ok}/{expected}),已执行回滚")
    try:
        roster[uid] = meta
        save_roster(roster)
        write_sub(uid, roster[uid])
    except Exception:
        _sync_user_to_nodes(uid, "del")
        raise
    return to_api_user(uid, roster[uid])


@_state.atomic
def update_user(uid, body):
    roster = load_roster()
    meta = roster.get(uid)
    if panai_safe.manual_only() and (not meta or set(body) - {'uuid','enable'}
            or body.get('uuid', uid) != uid or type(body.get('enable')) is not bool):
        raise ValueError('受控模式仅支持已登记账号的启停')
    if panai_safe.manual_only() and meta.get('enable',True) == body['enable']:
        return to_api_user(uid,meta)
    if meta is None:
        meta = {"name": uid[:8], "created": now_ts(), "enable": True}
    previous = dict(meta)
    role_changed = "role" in body and body["role"] in (CFG.get("roles") or {}) and body["role"] != meta.get("role")
    # 中心守卫:无限量号永不被**自动**停用。
    # 封号路径已有三条(配额用尽 / 账号到期 / 二次代理),将来还会有第四条 ——
    # 规则写在每条路径里必然漂移,写在这里则一条都绕不过去。
    # 只挡自动化(body 里带 auto=true),不挡人工:管理员手动停用高管账号是人的
    # 决定,程序不该否决;自动化没有上下文,误判就是直接断人。
    if body.get("auto") and body.get("enable") is False:
        never = CFG.get("never_auto_disable_groups") or []
        nm = (meta.get("name") or "")
        grp = re.sub(r"-\d+$", "", nm)
        if grp in never:
            raise ValueError(
                f"「{nm}」属于 {grp},该组永不自动封号;"
                f"如确需停用请在面板上手动操作")

    for k in ("name", "comment", "usage_limit_GB", "package_days", "enable", "role", "max_ips",
              "expire_at",
              "owner", "device", "kind"):
        if k in body:
            meta[k] = body[k]
    if "nodes" in body:                     # 按用户的节点白名单;空=不限制
        wanted = body.get("nodes") or []
        if not isinstance(wanted, list):
            raise ValueError("nodes 必须是节点码数组")
        known = {str(n.get("code", "")).upper() for n in all_nodes()}
        codes = [str(c).upper() for c in wanted if str(c).strip()]
        bad = [c for c in codes if c not in known]
        if bad:
            raise ValueError("未知节点码:%s(现有:%s)" % (", ".join(bad), ", ".join(sorted(known))))
        if codes:
            meta["nodes"] = codes
        else:
            meta.pop("nodes", None)
    if "nodes_blocked" in body:             # 配额用尽被临时封锁的节点(系统维护)
        wanted = body.get("nodes_blocked") or []
        if not isinstance(wanted, list):
            raise ValueError("nodes_blocked 必须是节点码数组")
        known = {str(n.get("code", "")).upper() for n in all_nodes()}
        codes = [str(c).upper() for c in wanted if str(c).strip()]
        bad = [c for c in codes if c not in known]
        if bad:
            raise ValueError("未知节点码:%s" % ", ".join(bad))
        if codes:
            meta["nodes_blocked"] = codes
        else:
            meta.pop("nodes_blocked", None)
    # 停用/改额度时先清理旧落点，再按最新节点策略恢复；普通资料更新只补缺。
    placement_changed = (previous.get("enable", True) != meta.get("enable", True)
                         or previous.get("usage_limit_GB", 0) != meta.get("usage_limit_GB", 0)
                         or previous.get("nodes") != meta.get("nodes")
                         or previous.get("nodes_blocked") != meta.get("nodes_blocked"))
    if not meta.get("enable", True):
        synced, expected = _sync_user_to_nodes(uid, "del", previous)
    elif placement_changed:
        # 差量同步:只动真正变化的节点,避免"先全删再全加"造成的可感知断线
        before = {n.get("code") for n in nodes_for_user(CFG, previous)}
        after = {n.get("code") for n in nodes_for_user(CFG, meta)}
        for code in sorted(before - after):
            if not _sync_user_to_node(uid, code, "del", previous):
                raise RuntimeError('节点移除未确认，需核对实际状态')
        # add 是幂等的,无条件执行:差量只能反映"配置算出来的落点变化",
        # 反映不了"节点上实际缺了这个用户"(例如作用域放开前只下发过两个节点)。
        synced, expected = _sync_user_to_nodes(uid, "add", meta)
    else:
        synced, expected = _sync_user_to_nodes(uid, "add", meta)
    if synced != expected:
        raise RuntimeError('节点同步不完整，名册未更新，需核对实际状态')
    roster[uid] = meta
    save_roster(roster)
    if panai_safe.manual_only():
        import panai_guarded
        if load_roster().get(uid) != meta:
            raise RuntimeError('名册写入未确认')
        panai_guarded.confirmed()
    if (role_changed or previous.get("nodes") != meta.get("nodes")
            or previous.get("nodes_blocked") != meta.get("nodes_blocked")):
        write_sub(uid, meta)               # 角色或节点白名单变了,订阅要重写
    return to_api_user(uid, meta)


@_state.atomic
def del_user(uid):
    roster = load_roster()
    synced, expected = _sync_user_to_nodes(uid, "del", roster.get(uid))
    if not expected or synced != expected:
        raise RuntimeError('删除未在所有节点确认，保留名册')
    meta = roster.pop(uid, None)
    save_roster(roster)
    if meta and meta.get("subid"):
        remove_sub(meta["subid"])
    return {"status": "deleted", "uuid": uid}


# ---------------- 订阅(写 base64 vless 到 sub_dir,并同步到冗余节点)----------------
def _sub_sync_to_peers(subid, content=None):
    """把订阅文件推到 sub_peers(content=None 表示删除)。best-effort,失败不影响主流程。"""
    if panai_safe.off():panai_safe.refuse('_sub_sync_to_peers')
    key = CFG.get("sub_ssh_key")
    sshopt = ["-i", key, "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=8", "-o", "BatchMode=yes"]
    remote_dir = CFG.get("sub_dir", "/var/www/sub")
    for ip in CFG.get("sub_peers", []):
        try:
            if content is None:
                subprocess.run(["ssh", *sshopt, f"root@{ip}", f"rm -f {remote_dir}/{subid}"],
                               capture_output=True, timeout=15)
            else:
                # 经 ssh 管道写文件(免 scp 多握手)
                subprocess.run(["ssh", *sshopt, f"root@{ip}",
                                f"mkdir -p {remote_dir} && cat > {remote_dir}/{subid}"],
                               input=content.encode(), capture_output=True, timeout=15)
        except Exception:
            pass


def render_sub(uid,meta):
    """Pure subscription generation shared by validation and fenced publishing."""
    import panai_subscriptions
    return panai_subscriptions.render(uid,meta,CFG)


def write_sub(uid, meta):
    if panai_safe.off():panai_safe.refuse('write_sub')
    if not CFG.get("sub_dir") or not meta.get("subid"):
        return
    import base64
    if _state.enabled():
        links,full=render_sub(uid,meta)
        for n in all_nodes():
            _state.effect('subscription',n['code'],{'subid':meta['subid'],'links':links,'config':full,'present':True})
        return
    try:
        d = Path(CFG["sub_dir"])
        d.mkdir(parents=True, exist_ok=True)
        name = meta.get("name", uid[:8])
        # 订阅含全部节点,按角色排序(排第一的即该角色的默认出口)。
        #
        # 不再往别名里塞「默认 / 备用」字样(2026-09-17 用户定):
        # · 客户端里真正决定走哪条的是 .json 配置里的 leastPing 自动选路,
        #   别名上的「默认」只是排序的影子,两者不一致时反而误导人;
        # · 「备用」原本钉在末尾那台(当时是 A2),A2 退订后它漂到了新节点头上 ——
        #   一个会随节点增减自己乱跑的标签,说明它本来就不该写死在名字里。
        ordered = ordered_nodes_for_role(meta.get("role"), meta)
        from panai_transport import delivery_paths
        links = [vless_link_for(uid, name, n) for n in delivery_paths(ordered)]
        b64 = base64.b64encode("\n".join(links).encode()).decode()
        (d / f"{meta['subid']}").write_text(b64, encoding="utf-8")
        _sub_sync_to_peers(meta["subid"], b64)   # 订阅文件同步到 104/185
        # 追加:完整 Xray 配置(observatory + leastPing 自动选路),供 Xray 系客户端订阅
        try:
            from panai_xray_sub import xray_config_for
            full = xray_config_for(uid, name, ordered)
            if full:
                (d / f"{meta['subid']}.json").write_text(full, encoding="utf-8")
                _sub_sync_to_peers(f"{meta['subid']}.json", full)
        except Exception:
            pass   # 自动选路配置生成失败不得影响主订阅
    except Exception:
        pass


def remove_sub(subid):
    if panai_safe.off():panai_safe.refuse('remove_sub')
    if _state.enabled():
        for n in all_nodes():
            _state.effect('subscription',n['code'],{'subid':subid,'links':'','config':'','present':False})
        return
    try:
        (Path(CFG["sub_dir"]) / subid).unlink(missing_ok=True)
        _sub_sync_to_peers(subid, None)           # 三台一起删
        (Path(CFG["sub_dir"]) / f"{subid}.json").unlink(missing_ok=True)
        _sub_sync_to_peers(f"{subid}.json", None)
    except Exception:
        pass


# ---------------- 在线用户(xray statsgetallonlineusers,按 email=uuid)----------------
_ONLINE_CACHE = {"ts": 0.0, "data": {}}


def _extract_ips(v):
    if isinstance(v, dict):
        ips = v.get("ips", v)
        return list(ips.keys()) if isinstance(ips, dict) else list(ips or [])
    if isinstance(v, list):
        return v
    return []


def _run_xray_api(node, args):
    """在节点(本地或远程)跑 xray api 命令,返回 stdout。"""
    key = CFG.get("node_ssh_key", "/root/.ssh/id_ed25519")
    xbin = CFG.get("xray_bin", "/usr/local/bin/xray")
    api = CFG.get("xray_api", "127.0.0.1:10085")
    if node.get("local"):
        r = subprocess.run([xbin, "api", *args, "-s", api], capture_output=True, text=True, timeout=12)
    else:
        r = subprocess.run(
            ["ssh", "-i", key, "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=8",
             "-o", "BatchMode=yes", f"root@{node['address']}",
             f"{xbin} api {' '.join(args)} -s {api}"],
            capture_output=True, text=True, timeout=18)
    return r.stdout or ""


def online_map():
    """{uuid: {"nodes":[code...], "ips":{ip: {...}}}}。委托给 panai_conn,不再自己实现。

    这里原本有一份独立实现,和 panai_conn.online_ip_map() 做同一件事、各扫一遍
    四节点,一次 /admin/user/ 因此要付两趟跨洲 SSH。更麻烦的是两份会分头劣化:
    "每个在线用户单独开一条 SSH" 这个错误当初在两处各写了一遍,只修了这一处,
    另一处带着 15 秒自我作废的缓存又活了几个月,直到 /admin/user/ 超时 400 秒。

    调用方只用到 nodes 与 ips 两个字段,两种形状在这两个用法上等价
    (ips 是字典时 len(set(...)) 取的是键,计数一致),所以直接委托即可。

    panai_conn 缺席时返回空表 —— 该模块缺席时 /admin/connections/ 本来就返回 503,
    这是一个已有的、一致的降级状态,不需要为它再养一份影子实现。
    """
    if panai_conn is None:
        return {}
    try:
        return panai_conn.online_ip_map()
    except Exception:
        return {}

# ---------------- 节点剩余流量(KiwiVM)+ 低流量告警 ----------------
_TRAFFIC_CACHE = {"ts": 0.0, "data": []}
_TRAFFIC_CACHE_LOCK = threading.Lock()


def _vnstat_quota_gb(conf):
    """配额换算成**十进制 GB**,与 used 的 /1e9 对齐。

    Kuroit 面板上写的 "GB" 其实是 GiB:NZL 显示 "3072 GB",而 3072-142.56=2929.44
    又被它显示成 "2.86 TB"(2929.44/1024)。照抄那个 3072 填进 quota_gb,就变成
    十进制的用量去比二进制的配额,差 2^30/10^9 = 7.37%。

    所以单位要在配置里说清楚,而不是靠填的人记得换算:
      quota_gib —— 直接抄厂商面板上的数(Kuroit 这类)
      quota_gb  —— 真·十进制来源
    两个都给就拒绝(双事实源),宁可这台没有配额来源也不要悄悄用错那个。
    """
    gib, gb = conf.get("quota_gib"), conf.get("quota_gb")
    if gib and gb:
        return None
    if gib:
        return float(gib) * 2 ** 30 / 1e9
    return float(gb) if gb else None


def _vnstat_cycle_start(cycle_day, today):
    """本计费周期的起始日。cycle_day=16、今天 9/20 → 9/16;今天 9/5 → 8/16。

    月份长短不一:cycle_day=31 在 9 月没有对应日,取该月最后一天。
    """
    day = min(int(cycle_day), calendar.monthrange(today.year, today.month)[1])
    start = today.replace(day=day)
    if start > today:
        y, m = (today.year, today.month - 1) if today.month > 1 else (today.year - 1, 12)
        start = datetime.date(y, m, min(int(cycle_day), calendar.monthrange(y, m)[1]))
    return start


def _vnstat_traffic(node):
    """无厂商 API 的节点:SSH 读 vnstat 当期用量(十进制 GB,rx+tx 合计)。

    配了 cycle_day 就按**计费周期**切窗(日粒度求和),否则读月桶。

    厂商按开通日周年计费:NZL 是 3 号、Ashburn 是 16 号。NZL 上这件事一直是对的,
    但对在节点侧 —— /etc/vnstat.conf 里设了 `MonthRotate 3`,vnstat 的月桶
    本来就在 3 号翻滚(实测:月桶 153.26GB = 按 9/3 起求和,而按 9/1 起是 194.45GB)。

    问题是这个事实只存在于那台机器的配置文件里,面板这边看不见。节点重建一次、
    MonthRotate 回到默认的 1,月桶就变成自然月,而面板不会有任何察觉 ——
    数字照样返回,只是错了半个月。Ashburn 16 号计费,全新部署默认就是这个状态。

    所以按**日桶**求和:日桶不受 MonthRotate 影响,周期写在面板配置里,
    节点重建丢不掉。代价是要自己处理覆盖不足,见下面的 fail-closed。
    """
    conf = node.get("vnstat") or {}
    quota = _vnstat_quota_gb(conf)
    if not quota:
        return None
    key = CFG.get("node_ssh_key", "/root/.ssh/id_ed25519")
    iface = conf.get("iface", "ens3")
    cycle_day = conf.get("cycle_day")
    mode = "d" if cycle_day else "m"
    try:
        r = subprocess.run(
            ["ssh", "-i", key, "-o", "StrictHostKeyChecking=yes", "-o", "BatchMode=yes",
             "-o", "ConnectTimeout=8", f"root@{node['address']}",
             f"vnstat -i {iface} --json {mode}"],
            capture_output=True, text=True, timeout=30)
        data = json.loads(r.stdout)
        iface_data = data["interfaces"][0]
        buckets = iface_data["traffic"]["day" if cycle_day else "month"]
        created = (iface_data.get("created") or {}).get("date")
    except Exception:
        return None
    if not buckets:
        return None

    details = {}
    if not cycle_day:
        cur = buckets[-1]
        period = f"{cur['date']['year']}-{cur['date']['month']:02d}"
        used = (cur.get("rx", 0) + cur.get("tx", 0)) / 1e9
        if conf.get("baseline_period") == period:
            used += conf.get("baseline_gb", 0)
    else:
        today = datetime.date.today()
        start = _vnstat_cycle_start(cycle_day, today)
        def _d(b):
            return datetime.date(b["date"]["year"], b["date"]["month"], b["date"]["day"])
        # 日数据够不够覆盖整个周期。覆盖不到起点会**少算**,而少算会让保留线
        # 在该动手的时候不动手 —— 危险的那一侧,必须显式失败。
        #
        # 但"够不到起点"有两种成因,含义相反,不能混为一谈:
        #   · 接口在周期开始**之后**才创建 —— 之前这台机器还不存在/没在服务,
        #     没有任何流量可漏,手上这些天就是全部,求和是完整的。
        #     新节点必然落在这一类:vnstat 库建于开服当天,而周期起点在它之前。
        #     一律拒绝的话,新节点要空等一整个计费周期才有读数 —— 恰恰是它
        #     最可能跑飞的那个月里,保留线什么都保护不了。
        #   · 接口**更早就在**,数据是被 vnstat 保留策略裁掉的 —— 真的少算,失败。
        #
        # 判据用 vnstat 自报的接口创建日,不是"有几天数据"。
        if _d(buckets[0]) > start:
            if not (created and datetime.date(created["year"], created["month"],
                                              created["day"]) >= start):
                return None
        window = [b for b in buckets if _d(b) >= start]
        rx = sum(b.get("rx", 0) for b in window)
        tx = sum(b.get("tx", 0) for b in window)
        used = (rx + tx) / 1e9
        following = (start.replace(day=1) + datetime.timedelta(days=32)).replace(day=1)
        next_day = min(int(cycle_day), calendar.monthrange(following.year, following.month)[1])
        details = {"cycle_start": start.isoformat(), "next_cycle": following.replace(day=next_day).isoformat(),
                   "rx_gb": round(rx / 1e9, 2), "tx_gb": round(tx / 1e9, 2)}
    return {"used_gb": round(used, 1), "quota_gb": round(float(quota), 1),
            "remaining_gb": round(float(quota) - used, 1), **details}


def _kiwi_cycle(provider, next_reset, now):
    """Estimate the preceding monthly boundary. Keep provider billing totals independent."""
    try:
        reset = datetime.datetime.fromtimestamp(int(next_reset), datetime.timezone.utc)
    except (ValueError, OverflowError, OSError, TypeError):
        return {}
    if not now < reset.timestamp() <= now + 32 * 86400:
        return {}
    previous = reset.replace(day=1) - datetime.timedelta(days=1)
    start = previous.replace(day=min(reset.day, previous.day))
    if start.timestamp() > now:
        return {"next_cycle": reset.date().isoformat()}
    details = {"cycle_start": start.date().isoformat(), "next_cycle": reset.date().isoformat()}
    try:
        # Directional data is optional. Never turn a partial series into a billing total.
        rows = provider._call("getRawUsageStats")["data"]
        samples = sorted((int(r["timestamp"]), int(r["network_in_bytes"]), int(r["network_out_bytes"]))
                         for r in rows if start.timestamp() <= int(r["timestamp"]) <= now)
        if not samples or samples[0][0] - start.timestamp() > 1800 or now - samples[-1][0] > 1800:
            return details
        if any(not 0 < b[0] - a[0] <= 1800 for a, b in zip(samples, samples[1:])):
            return details
        if any(min(rx, tx) < 0 for _, rx, tx in samples):
            return details
        details.update(rx_gb=round(sum(x[1] for x in samples) / 1e9, 2),
                       tx_gb=round(sum(x[2] for x in samples) / 1e9, 2))
    except Exception:
        # The provider exception can contain URL parameters. Do not expose it.
        pass
    return details


def _kuroit_read(path, token):
    """GET only. Never forward the header to redirects or environment proxies."""
    import http.client
    conn = http.client.HTTPSConnection('console.webpillar.co.uk', timeout=8)
    try:
        conn.request("GET", path, headers={"Authorization": "Bearer " + token, "Accept": "application/json", "Content-Type": "application/json"})
        reply = conn.getresponse()
        if reply.status != 200:
            raise ConnectionError(reply.status)
        raw = reply.read(1048577)
        if len(raw) > 1048576:
            raise ValueError("oversize response")
        return json.loads(raw)
    finally:
        conn.close()


def _kuroit_file(path):
    import stat
    if (path.parent.resolve() != path.parent or path.parent.stat().st_uid != os.getuid()
            or path.parent.stat().st_mode & 0o022):
        raise ValueError("untrusted directory")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_mode & 0o077 or info.st_nlink != 1 or info.st_size > 16384):
            raise ValueError("unsafe provider settings")
        return stream.read(16385).decode().strip()


def _kuroit_customer(node, credential, get):
    """Fetch the documented end-user server resource. Never follow response URLs."""
    import math
    try:
        bearer = _kuroit_file(credential)
        if not re.fullmatch(r'[!-~]{1,4096}', bearer):
            raise ValueError
    except (OSError, ValueError):
        return {'api_status': 'configuration_error'}

    def matches(server):
        addresses = server['network']['primary']['ipv4']
        return any(a['address'] == node['address'] for a in addresses)

    try:
        candidates = []
        pages = None
        for page in range(1, 11):
            listing = get('/api/server?results=20&page=' + str(page), bearer)
            if (listing['current_page'] != page or type(listing['last_page']) is not int
                    or not page <= listing['last_page'] <= 10 or not isinstance(listing['data'], list)):
                raise ValueError
            if pages is not None and pages != listing['last_page']:
                raise ValueError
            pages = listing['last_page']
            candidates.extend(s['id'] for s in listing['data'] if matches(s))
            if page == pages:
                break
        if len(candidates) != 1 or not re.fullmatch(r'[a-zA-Z0-9_-]{1,96}', candidates[0]):
            raise ValueError
        server = get('/api/server/' + candidates[0] + '?state=true', bearer)['data']
        if server['id'] != candidates[0] or not matches(server):
            raise ValueError
        period = server['currentMonthlyPeriod']
        start, end = [datetime.datetime.fromisoformat(period[k].replace('Z', '+00:00'))
                      for k in ('start', 'end')]
        if not start <= datetime.datetime.now(datetime.timezone.utc) <= end:
            raise ValueError
        traffic = server['state']['network']['primary']['traffic']
        rx, tx, total = [traffic[k] for k in ('rx', 'tx', 'total')]
        if any(type(x) is not int or x < 0 for x in (rx, tx, total)) or rx + tx != total:
            raise ValueError
        limit = server['network']['primary'].get('limit')
        if limit is None:
            limit = _vnstat_quota_gb(node.get('vnstat') or {})
            quota_source = 'plan'
        else:
            quota_source = 'kuroit'
            # Customer API returns a decimal GB label, while state counters are bytes.
            if isinstance(limit, str):
                match = re.fullmatch(r'([0-9]+(?:\.[0-9]+)?)(?:[ \t]*GB)?', limit.strip())
                if not match:
                    raise ValueError
                limit = match.group(1)
        if isinstance(limit, bool) or not math.isfinite(float(limit)) or float(limit) <= 0:
            raise ValueError
        used = total / 1e9
        return dict(api_status='verified', source='kuroit', quota_source=quota_source,
                    used_gb=round(used,1), quota_gb=round(float(limit),1),
                    remaining_gb=round(max(0,float(limit)-used),1),
                    rx_gb=round(rx/1e9,2), tx_gb=round(tx/1e9,2),
                    cycle_start=start.date().isoformat(),
                    next_cycle=(end + datetime.timedelta(seconds=1)).date().isoformat())
    except ConnectionError as exc:
        status = {401:'access_denied',403:'access_denied',404:'instance_denied',
                  429:'rate_limited',503:'service_unavailable'}.get(exc.args[0] if exc.args else None)
        return {'api_status': status or 'unavailable'}
    except (KeyError, ValueError, TypeError, AttributeError, OverflowError, IndexError):
        return {'api_status': 'invalid_response'}
    except Exception:
        return {'api_status': 'unavailable'}


def _kuroit_traffic(node, root=Path('/etc/panai-providers'), get=_kuroit_read):
    """Use only the customer API path and response mapping confirmed by the operator."""
    import math
    profile = root / 'kuroit-api.json'
    if not os.path.lexists(profile):
        credential = root/'kuroit-api.token'
        if not os.path.lexists(credential):
            return {'api_status': 'not_configured'}
        return _kuroit_customer(node, credential, get)
    try:
        config = json.loads(_kuroit_file(profile))
        if set(config) != {'path', 'fields', 'unit', 'nodes'}:
            raise ValueError
        server = str(config['nodes'][node['code']])
        if (not re.fullmatch('[1-9][0-9]{0,18}', server)
                or list(map(str, config['nodes'].values())).count(server) != 1):
            raise ValueError
        path = config['path']
        if path.count('{id}') != 1 or not re.fullmatch(r'/api/(?:[a-zA-Z0-9_-]+/)*\{id\}(?:/[a-zA-Z0-9_-]+)*/?', path):
            raise ValueError
        fields = config['fields']
        if not {'id','used','quota'} <= set(fields) <= {'id','used','quota','rx','tx','start','next'}:
            raise ValueError
        if not all(re.fullmatch(r'[a-zA-Z0-9_-]+(?:\.[a-zA-Z0-9_-]+)*', p) for p in fields.values()):
            raise ValueError
        scale = {'bytes': 1e-9, 'MiB': 2**20/1e9, 'GiB': 2**30/1e9, 'GB': 1}[config['unit']]
        bearer = _kuroit_file(root/'kuroit-api.token')
        if not re.fullmatch(r'[!-~]{1,4096}', bearer):
            raise ValueError
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return {'api_status': 'configuration_error'}
    try:
        result = get(path.replace('{id}',server), bearer)
    except ConnectionError as exc:
        status = {401:'access_denied',403:'access_denied',429:'rate_limited'}.get(exc.args[0] if exc.args else None)
        return {'api_status': status or 'unavailable'}
    except Exception:
        return {'api_status': 'unavailable'}

    def field(name):
        value = result
        for part in fields[name].split('.'):
            value = value[int(part)] if isinstance(value, list) else value[part]
        return value

    def quantity(name):
        raw = field(name)
        number = float(raw) * scale
        if isinstance(raw, bool) or not math.isfinite(number) or number < 0:
            raise ValueError
        return number
    try:
        if str(field('id')) != server:
            raise ValueError
        quota, used = quantity('quota'), quantity('used')
        if quota <= 0:
            raise ValueError
        row = dict(api_status='verified', source='kuroit', used_gb=round(used, 1),
                   quota_gb=round(quota, 1), remaining_gb=round(max(0, quota-used), 1))
        if 'rx' in fields and 'tx' in fields:
            row.update(rx_gb=round(quantity('rx'),2), tx_gb=round(quantity('tx'),2))
        if 'start' in fields and 'next' in fields:
            start, end = [datetime.date.fromisoformat(field(k)) for k in ('start','next')]
            if not start <= datetime.datetime.now(datetime.timezone.utc).date() < end:
                raise ValueError
            row.update(cycle_start=start.isoformat(), next_cycle=end.isoformat())
        return row
    except (KeyError, ValueError, TypeError, OverflowError, IndexError):
        return {'api_status': 'invalid_response'}


def node_traffic():
    """各节点剩余月流量(GB)。需节点配 veid+kiwivm_api_key;缺则 remaining_gb=None。缓存 5 分钟。"""
    now = time.time()
    if now - _TRAFFIC_CACHE["ts"] < 300 and _TRAFFIC_CACHE["data"]:
        return _TRAFFIC_CACHE["data"]
    try:
        import providers
    except Exception:
        providers = None
    threshold = float(CFG.get("traffic_alert_gb", 100))
    def probe(n):
        item = {"code": n.get("code"), "label": n.get("label"), "address": n.get("address"),
                "remaining_gb": None, "used_gb": None, "quota_gb": None,
                "low": False, "threshold_gb": threshold,
                "provider": n.get("provider") or ("kiwivm" if n.get("veid") else "other"),
                "source": "none",
                # 「节点/加密」页的加密标注:此前不返回这两项,页面恒显红「加密参数缺失/
                # 传输安全未标注」。节点配置里 encryption(mlkem768 串)在即为已加密;
                # REALITY 由 pbk+sid 标识(节点配置无独立 security 字段)。真实内核状态
                # 见 /admin/kernel/。纯显示标注,不参与任何加密/准入判定。
                "vless_encryption": bool(n.get("encryption")),
                "transport_security": ("reality" if (n.get("pbk") and n.get("sid"))
                                       else (n.get("security") or None))}
        if item["provider"] == "kuroit":
            item.update(_kuroit_traffic(n))
            if item["source"] == "kuroit":
                item["low"] = item["remaining_gb"] <= threshold
                return item
        vn = _vnstat_traffic(n)
        if vn:
            item.update(vn)
            item["low"] = item["remaining_gb"] is not None and item["remaining_gb"] <= threshold
            item["source"] = "vnstat"
            return item
        veid, key = n.get("veid"), n.get("kiwivm_api_key")
        if providers and veid and key:
            item["source"] = "kiwivm"
            try:
                provider = providers.KiwiVMProvider(veid=str(veid), api_key=str(key))
                info = provider.service_info()
                quota = float(info.get("plan_monthly_data", 0) or 0)
                mult = float(info.get("monthly_data_multiplier", 1) or 1)
                used = float(info.get("data_counter", 0) or 0) * mult
                rem = max(0.0, quota - used)
                item.update(quota_gb=round(quota / 1e9, 1), used_gb=round(used / 1e9, 1),
                            remaining_gb=round(rem / 1e9, 1), low=(rem / 1e9) <= threshold)
                provider.timeout = 8
                item.update(_kiwi_cycle(provider, info.get("data_next_reset"), time.time()))
            except Exception:
                item["error"] = "厂商流量查询失败"
        return item
    with _TRAFFIC_CACHE_LOCK:
        if time.time() - _TRAFFIC_CACHE["ts"] < 300 and _TRAFFIC_CACHE["data"]:
            return _TRAFFIC_CACHE["data"]
        nodes = all_nodes()
        with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(len(nodes), 8))) as pool:
            out = list(pool.map(probe, nodes))
        _TRAFFIC_CACHE["ts"] = time.time()
        _TRAFFIC_CACHE["data"] = out
        return out


# ---------------- server_status ----------------
_DASH_LOCK = threading.Lock()
_DASH_SAMPLE = {"previous": {}, "at": None, "values": {}, "busy": False}


def _node_traffic_sample(node):
    # StatsService counters are read without resetting them.
    data = json.loads(panai_conn._xray_api(node, ["statsquery", "-pattern=inbound"]))
    values = {}
    for row in data.get("stat") or []:
        parts = row.get("name", "").split(">>>")
        if (len(parts) == 4 and parts[0] == "inbound" and parts[1] in ("vless-in", "vless-h3")
                and parts[2] == "traffic" and parts[3] in ("uplink", "downlink")):
            value = int(row.get("value", 0))
            if value < 0 or (parts[1], parts[3]) in values:
                raise ValueError("invalid inbound counter")
            values[parts[1], parts[3]] = value
    if len(values) != 4:
        raise ValueError("incomplete inbound counters")
    return (time.monotonic(), *(sum(values[tag, direction] for tag in ("vless-in", "vless-h3"))
                                for direction in ("uplink", "downlink")))


def _traffic_metrics(previous, current):
    if not current:
        return {}
    metrics = {"bytes_sent_cumulative": sum(row[1] for row in current.values()),
               "bytes_recv_cumulative": sum(row[2] for row in current.values())}
    if previous.keys() != current.keys():
        return metrics
    upload = download = 0.0
    for code, (stamp, up, down) in current.items():
        last, old_up, old_down = previous[code]
        interval = stamp - last
        if not 0 < interval <= 30 or up < old_up or down < old_down:
            return metrics
        upload += (up - old_up) / interval
        download += (down - old_down) / interval
    return dict(metrics, bytes_sent=round(upload), bytes_recv=round(download))


def _connection_metrics(online, roster):
    unique = set()
    connections = 0
    for uid, row in online.items():
        if uid not in roster or panai_conn.excluded_from_panel_statistics(roster[uid], CFG):
            continue
        ips = row.get("ips") or {}
        connections += len(ips)
        unique.update(ips)
    return dict(total_connections=connections, total_unique_ips=len(unique))


def _collect_dashboard():
    current = {}
    try:
        nodes = list(all_nodes())
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            current = dict(zip((n["code"] for n in nodes), pool.map(_node_traffic_sample, nodes)))
        if len(current) != len(nodes):
            current = {}
    except Exception:
        current = {}
    finally:
        with _DASH_LOCK:
            values = _traffic_metrics(_DASH_SAMPLE["previous"], current)
            _DASH_SAMPLE.update(previous=current, at=time.monotonic(), values=values, busy=False)


def _dashboard_metrics():
    with _DASH_LOCK:
        at = _DASH_SAMPLE["at"]
        age = time.monotonic() - at if at is not None else float("inf")
        if age >= 4 and not _DASH_SAMPLE["busy"]:
            _DASH_SAMPLE["busy"] = True
            threading.Thread(target=_collect_dashboard, daemon=True).start()
        result = dict(_DASH_SAMPLE["values"]) if age < 30 else {}
    # Share the existing online collection with the user list. Never wait on SSH here.
    if panai_conn is not None:
        online = panai_conn._ONLINE.copy()
        if online.get("complete") and time.time() - online["ts"] <= panai_conn._ONLINE_TTL:
            result.update(_connection_metrics(online["data"], load_roster()))
    return result


def server_status():
    # 内存
    mem = {}
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            k, _, v = line.partition(":")
            mem[k] = int(v.strip().split()[0]) * 1024
    except Exception:
        pass
    ram_total = mem.get("MemTotal", 0)
    ram_used = ram_total - mem.get("MemAvailable", 0)
    # CPU(粗略一次采样)
    cpu = 0.0
    try:
        def snap():
            p = Path("/proc/stat").read_text().splitlines()[0].split()[1:]
            v = list(map(int, p))
            idle = v[3] + v[4]
            return sum(v), idle
        t1, i1 = snap(); time.sleep(0.15); t2, i2 = snap()
        dt = t2 - t1
        cpu = round(100 * (1 - (i2 - i1) / dt), 1) if dt else 0.0
    except Exception:
        pass
    return {
        "stats": {
            "system": {
                "cpu_percent": cpu,
                "ram_used": ram_used,
                "ram_total": ram_total,
                **_dashboard_metrics(),
            },
            "top5": [],
        },
        "usage_history": [],
    }


# ---------------- HTTP ----------------
def admin_records():
    records = []
    legacy_key = str(CFG.get("admin_key") or "")
    if legacy_key:
        records.append({"name": CFG.get("admin_name", "Arch-GPT-VPN Admin"),
                        "key": legacy_key, "mode": "super_admin",
                        "can_add_admin": True, "comment": "Arch-GPT-VPN"})
    seen = {legacy_key} if legacy_key else set()
    for item in CFG.get("admins") or []:
        key = str(item.get("key") or "")
        if not key or key in seen:
            continue
        seen.add(key)
        records.append({"name": item.get("name") or "admin",
                        "key": key,
                        "mode": item.get("mode") or "super_admin",
                        "can_add_admin": bool(item.get("can_add_admin", True)),
                        "comment": item.get("comment") or "Arch-GPT-VPN"})
    return records



@_state.atomic
def bulk_register(rows):
    """批量登记持有人与设备。

    rows: [{"name"|"uuid": ..., "owner": ..., "device": ...}, ...]
    只写 owner / device 两个字段。名册里找不到的行原样回报,不静默丢弃 ——
    粘进来的表格里错一个编号是常事,悄悄跳过会让人以为全部成功。
    """
    roster = load_roster()
    by_name = {(m.get("name") or ""): u for u, m in roster.items()}
    done, missing = [], []
    for r in rows or []:
        key = (r.get("uuid") or "").strip()
        name = (r.get("name") or "").strip()
        uid = key if key in roster else by_name.get(name)
        if not uid:
            missing.append(name or key or "(空行)")
            continue
        m = roster[uid]
        changed = False
        for f in ("owner", "device"):
            v = (r.get(f) or "").strip()
            if v and m.get(f) != v:
                m[f] = v
                changed = True
        if changed:
            done.append(m.get("name"))
    if done:
        save_roster(roster)
    return {"updated": done, "not_found": missing,
            "total": len(rows or []), "changed": len(done)}


_READERS = "panel-report-readers.json"
_READERS_LOCK = threading.RLock()


def _report_readers():
    if _state.enabled():
        return _state.load(_READERS, {})
    path = Path(CFG["roster"]).with_name(_READERS)
    if not os.path.lexists(path):
        return {}
    info = path.lstat()
    if path.is_symlink() or not path.is_file() or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise _state.StateBlocked("unsafe report permissions")
    return json.loads(path.read_bytes())


def _may_manage_readers(admin):
    return (admin.get('mode') == 'super_admin' and admin.get('can_add_admin') is True
            and not panai_safe.manual_only() and not write_block(admin))


@_state.atomic
def _change_reader(admin, body, remove=None):
    import tempfile
    if not _may_manage_readers(admin):
        raise PermissionError()
    with _READERS_LOCK:
        readers = dict(_report_readers())
        if remove is not None:
            if remove not in readers:
                raise ValueError()
            del readers[remove]
            result = {"revoked": True}
        else:
            if not isinstance(body, dict) or set(body) != {"name", "digest"}:
                raise ValueError()
            name, digest = body['name'], body['digest']
            if (not isinstance(name, str) or not re.fullmatch(r'[\w.-]{1,48}', name)
                    or not isinstance(digest, str) or not re.fullmatch('[0-9a-f]{64}', digest)
                    or len(readers) >= 100 or any(r['name'] == name or r['digest'] == digest
                                                 for r in readers.values())
                    or any(a.get("name") == name for a in admin_records())):
                raise ValueError()
            key = uuidlib.uuid4().hex
            readers[key] = dict(name=name, digest=digest)
            result = {"id": key}
        if _state.enabled():
            _state.save(_READERS, readers)
        else:
            path = Path(CFG["roster"]).with_name(_READERS)
            with tempfile.NamedTemporaryFile(mode='w', dir=path.parent, delete=False) as tmp:
                try:
                    json.dump(readers, tmp)
                    tmp.flush()
                    os.fsync(tmp.fileno())
                    os.replace(tmp.name, path)
                    directory = os.open(path.parent, os.O_DIRECTORY)
                    try:
                        os.fsync(directory)
                    finally:
                        os.close(directory)
                finally:
                    Path(tmp.name).unlink(missing_ok=True)
        if _report_readers() != readers:
            raise _state.StateBlocked("report permissions not confirmed")
        return result


def write_block(admin):
    if (os.path.lexists(panai_safe.MARKER)
            or os.path.lexists(panai_safe.MARKER.with_name('management-pending.json'))
            or (panai_safe.manual_only() and _state.enabled())):
        return 'protected'
    if admin.get('mode', 'super_admin') not in ('super_admin', 'admin'):
        return 'role'
    return None


def _ha_request(function):
    @wraps(function)
    def call(self,*args,**kwargs):
        if function.__name__ != 'do_GET' and self._path().startswith(('/admin/', '/deploy/')):
            import syslog
            # Avoid touching the state backend before writer and role checks.
            caller = self.headers.get("Hiddify-API-Key", "")
            actor = next((a for a in admin_records() if caller and caller.isascii()
                          and secrets.compare_digest(caller, a['key'])), None)
            category = self._path().strip('/').split('/')[:2]
            action = category[-1] if category[-1] in {
                'user','block_ip','unblock_ip','kick','rotate_sub','report_readers',
                'alert_config','alert_test','loc_invite','loc_forget','bulk_register','kiwivm'
            } else 'unknown'
            self._audit_operation = dict(operation=uuidlib.uuid4().hex, method=function.__name__[3:],
                action=action, actor=hashlib.sha256(str(actor.get('name','')).encode()).hexdigest()[:16]
                if actor else 'anonymous')
            syslog.syslog(syslog.LOG_NOTICE, json.dumps(dict(self._audit_operation, phase='attempt')))
        # 处置已关:任何非 GET 请求在路由分发之前一律拒绝,含两个免鉴权的定位上报入口。
        if function.__name__!='do_GET' and os.path.lexists(panai_safe.MARKER):
            return self._send(403,{'detail':'处置与写操作已关闭'})
        try:
            role_status=_state.check_writer_role()
            def dispatch():
                if _state.enabled():
                    global CFG
                    CFG=load_cfg()
                    for module in (panai_admin,panai_alert,panai_conn,panai_locfix):
                        if module is not None:module.init(CFG)
                if function.__name__ != 'do_GET' and panai_safe.manual_only():
                    if _state.enabled() or not (function.__name__ == 'do_PATCH' and self._uuid_from_path()
                            or function.__name__ == 'do_POST' and self._path() in ('/admin/block_ip/', '/admin/unblock_ip/')):
                        return self._send(403, {'detail':'受控管理仅开放账号启停和来源封禁管理'})
                    admin = self._admin()
                    if not admin:
                        return self._send(401, {'detail':'unauthorized'})
                    if write_block(admin):
                        return self._send(403, {'detail':'当前账号为只读'})
                    with panai_safe.manual_request():
                        if panai_safe.off() or write_block(admin):
                            return self._send(403, {'detail':'处置与写操作已关闭'})
                        return function(self,*args,**kwargs)
                if function.__name__ != 'do_GET' and self._path() not in ('/loc/report/', '/loc/auto/'):
                    admin = self._admin()
                    if admin is None:
                        return self._send(401, {'detail': 'unauthorized'})
                    if write_block(admin):
                        return self._send(403, {'detail': '当前面板或账号为只读'})
                return function(self,*args,**kwargs)
            if function.__name__=='do_GET':
                with _state.read_view(status=role_status):return dispatch()
            return dispatch()
        except _state.StateBlocked:
            return self._send(503,{'detail':'HA state or node outcome requires reconciliation; no automatic replay'})
    return call


class H(BaseHTTPRequestHandler):
    server_version = "PanAIFreeVpnPanelAPI"

    def _send(self, code, obj):
        if getattr(self, '_audit_operation', None):
            import syslog
            syslog.syslog(syslog.LOG_NOTICE, json.dumps(dict(self._audit_operation, phase='response', status=code)))
            self._audit_operation = None
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, code, html):
        body = html.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        # 定位页不该被缓存:token 一次性,缓存住的页面只会让人对着一个
        # 已经烧掉的 token 反复点"上报失败"。
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(body)

    def _client_ip(self):
        """取真实来源 IP。面板只监听 127.0.0.1,由 nginx 反代,
        所以直连地址永远是 127.0.0.1 —— 必须看 X-Forwarded-For,
        否则限频会把所有人算成同一个来源,等于没有限频。"""
        xff = self.headers.get("X-Forwarded-For", "")
        if xff:
            return xff.split(",")[0].strip()[:45]
        return (self.client_address[0] if self.client_address else "")[:45]

    def _admin(self):
        key = self.headers.get("Hiddify-API-Key", "")
        if not key or not key.isascii():
            return None
        for admin in admin_records():
            if secrets.compare_digest(key, admin["key"]):
                return admin
        if re.fullmatch(r"view_[A-Za-z0-9_-]{43}", key):
            digest = hashlib.sha256(key.encode()).hexdigest()
            for row in _report_readers().values():
                if secrets.compare_digest(digest, row["digest"]):
                    return dict(name=row['name'], mode='report_reader', can_add_admin=False)
        return None

    def _auth(self):
        return self._admin() is not None

    def _body(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        if not n:
            return {}
        try:
            return json.loads(self.rfile.read(n).decode("utf-8") or "{}")
        except Exception:
            return {}

    def _path(self):
        return self.path.split("?", 1)[0].rstrip("/") + "/"

    def log_message(self, *a):
        pass

    @_ha_request
    def do_GET(self):
        p = self._path()
        if p == "/panel/info/":
            return self._send(200, {"version": CFG["version"]})
        # 定位授权页:**必须在 _auth() 之前**。用户点链接时手里没有 admin key,
        # 凭据是 URL 里的一次性 token。这里只渲染页面、不消费 token ——
        # 消费在 /loc/report,否则用户刷新一次页面就把自己的 token 烧了。
        m = re.match(r"^/loc/([0-9a-f]{32})/$", p)
        if m:
            if panai_locfix is None:
                return self._send_html(503, "定位模块未就绪(缺 panai_locfix.py)")
            return self._send_html(200, panai_locfix.page_html(m.group(1)))
        current_admin = self._admin()
        if current_admin is None:
            return self._send(401, {"detail": "unauthorized"})
        if current_admin.get('mode') == 'report_reader' and p not in ('/admin/me/', '/admin/traffic_daily/'):
            return self._send(403, {"detail": "仅可查看汇总报表"})
        if p == "/admin/traffic_daily/":
            if panai_conn is None:
                return self._send(503, {"detail": "流量汇总暂不可用"})
            report = panai_conn.traffic_report(90)
            return self._send(200, {"daily": [
                {k: row[k] for k in ('date', 'up', 'down')} for row in report['daily']
            ]})
        if p == "/admin/me/":
            admin = dict(current_admin)
            admin.pop("key", None)
            admin["write_block"] = write_block(admin)
            admin["can_write"] = admin["write_block"] is None
            admin["manual_only"] = panai_safe.manual_only()
            admin["manage_readers"] = _may_manage_readers(current_admin)
            return self._send(200, admin)
        if p == "/admin/admin_user/":
            users = [
                {k: value for k, value in admin.items() if k != "key"}
                for admin in admin_records()
            ]
            users.extend(dict(uuid=k, name=v["name"], mode="report_reader") for k,v in _report_readers().items())
            return self._send(200, users)
        if p == "/admin/user/":
            return self._send(200, list_users())
        if p == "/admin/server_status/":
            return self._send(200, server_status())
        if p == "/admin/connections/":
            if panai_conn is None:
                return self._send(503, {"detail": "连接画像模块未就绪(缺 panai_conn.py)"})
            try:
                return self._send(200, panai_conn.connections_view())
            except Exception as e:
                return self._send(500, {"detail": str(e)})
        if p == "/admin/alert_config/":
            if panai_alert is None:
                return self._send(503, {"detail": "告警引擎未就绪"})
            return self._send(200, panai_alert.get_settings())
        if p == "/admin/traffic_report/":
            if panai_conn is None:
                return self._send(503, {"detail": "连接画像模块未就绪"})
            days = 14
            try:
                from urllib.parse import parse_qs, urlparse
                days = int(parse_qs(urlparse(self.path).query).get("days", ["14"])[0])
            except Exception:
                pass
            try:
                return self._send(200, panai_conn.traffic_report(days))
            except Exception as e:
                return self._send(500, {"detail": str(e)})
        if p == "/admin/node_usage/":
            try:
                return self._send(200, node_usage())
            except Exception as e:
                return self._send(500, {"detail": str(e)})
        if p == "/admin/sub_audit/":
            try:
                from urllib.parse import parse_qs, urlparse as _up
                q = parse_qs(_up(self.path).query)
                return self._send(200, sub_audit(int(q.get("limit", ["200"])[0]),
                                                 (q.get("uuid") or [None])[0]))
            except Exception as e:
                return self._send(500, {"detail": str(e)})
        if p == "/admin/sub_bindings/":
            try:
                return self._send(200, sub_bindings())
            except Exception as e:
                return self._send(500, {"detail": str(e)})
        if p == "/admin/network_quality/":
            if panai_kernel is None:
                return self._send(503, {"detail": "网络质量采集不可用"})
            panai_kernel.init(CFG)
            return self._send(200, panai_kernel.quality_view())
        if p == "/admin/kernel/":
            if panai_kernel is None:
                return self._send(503, {"detail": "内核视图模块未就绪(缺 panai_kernel.py)"})
            try:
                from urllib.parse import parse_qs, urlparse as _up
                force = parse_qs(_up(self.path).query).get("force", ["0"])[0] == "1"
                panai_kernel.init(CFG)
                return self._send(200, panai_kernel.kernel_view(force=force))
            except Exception as e:
                return self._send(500, {"detail": str(e)})
        if p == "/nodes/traffic/":
            return self._send(200, {"nodes": node_traffic(), "roles": CFG.get("roles", {})})
        if p == "/deploy/health/":
            return self._send(200, {"ok": True, "ready": deploy_core is not None})
        m = re.match(r"^/deploy/status/([0-9a-fA-F]+)/$", p)
        if m:
            if deploy_core is None:
                return self._send(503, {"detail": "deploy 后端未就绪"})
            job = deploy_core.get_job(m.group(1))
            if not job:
                return self._send(404, {"detail": "未知 job_id"})
            public = {k: job[k] for k in ("status", "ok") if k in job}
            if job.get("status") == "done" and not job.get("ok"):
                public["error"] = "部署未确认，请在服务器核对任务状态，勿重复提交。"
            return self._send(200, public)
        return self._send(404, {"detail": "not found"})

    @_ha_request
    def do_POST(self):
        p = self._path()
        if p == "/admin/report_readers/":
            try:
                return self._send(201, _change_reader(self._admin(), self._body()))
            except PermissionError:
                return self._send(403, {"detail": "无报表授权权限"})
            except ValueError:
                return self._send(400, {"detail": "请检查名称、重复授权或授权数量"})
        # 坐标上报:**必须在 _auth() 之前**(用户手里没有 admin key)。
        # 免鉴权端点的三道闸门,一道都不能省:
        #   1. 体积上限 —— 否则一个 Content-Length: 10G 就能把内存吃光
        #   2. 一次性 token —— 凭据本身在 panai_locfix 里校验并消费
        #   3. 按来源 IP 限频 —— 见 _client_ip 对 X-Forwarded-For 的说明
        if p == "/loc/report/":
            if panai_locfix is None:
                return self._send(503, {"detail": "定位模块未就绪"})
            n = int(self.headers.get("Content-Length", 0) or 0)
            if n > panai_locfix.MAX_BODY:
                return self._send(413, {"detail": "上报体过大"})
            try:
                b = json.loads(self.rfile.read(n).decode("utf-8") or "{}")
            except Exception:
                return self._send(400, {"detail": "上报体不是合法 JSON"})
            try:
                return self._send(200, panai_locfix.report(
                    (b or {}).get("token", ""), b,
                    ua=self.headers.get("User-Agent", ""),
                    src_ip=self._client_ip()))
            except panai_locfix.NotAccurateEnough as e:
                # **422 而不是 400。** 两者对客户的含义完全不同:
                # 422 = 拿到坐标但精度不够,链接**没被消耗**,换个地方就能重试;
                # 400 = 真出错了,重试没用。页面靠这个码决定是"再试一次"
                # 还是"去找管理员" —— 合并成一个码,客户只会放弃。
                return self._send(422, {"detail": str(e),
                                        "accuracy_m": e.accuracy_m,
                                        "hint": e.hint_key})
            except Exception as e:
                return self._send(400, {"detail": str(e)})
        # 客户端在**连接成功时**自动上报坐标。与 /loc/report 的区别只在凭据:
        # 那条用一次性 token(网页场景,客户手里没有账号凭据),这条用 UUID
        # 本身 —— 我们自己的客户端本来就持有它。免鉴权,闸门同样三道。
        if p == "/loc/auto/":
            if panai_locfix is None:
                return self._send(503, {"detail": "定位模块未就绪"})
            n = int(self.headers.get("Content-Length", 0) or 0)
            if n > panai_locfix.MAX_BODY:
                return self._send(413, {"detail": "上报体过大"})
            try:
                b = json.loads(self.rfile.read(n).decode("utf-8") or "{}")
            except Exception:
                return self._send(400, {"detail": "上报体不是合法 JSON"})
            uid = (b or {}).get("uuid", "")
            # 免记录账号一律不收 —— 与签发口同一条决令,两个入口都要拦,
            # 只拦一个等于没拦。
            if panai_conn is not None:
                try:
                    if uid in panai_conn._no_record_uuids():
                        return self._send(403, {"detail": "该账号属于免记录组,不采集位置"})
                except Exception:
                    return self._send(503, {"detail": "无法确认免记录归属,拒绝收取"})
            try:
                return self._send(200, panai_locfix.report_auto(
                    uid, b, ua=self.headers.get("User-Agent", ""),
                    src_ip=self._client_ip()))
            except panai_locfix.NotAccurateEnough as e:
                return self._send(422, {"detail": str(e),
                                        "accuracy_m": e.accuracy_m,
                                        "hint": e.hint_key})
            except Exception as e:
                return self._send(400, {"detail": str(e)})
        if not self._auth():
            return self._send(401, {"detail": "unauthorized"})
        m = re.match(r"^/admin/loc_invite/([0-9a-fA-F-]{36})/$", p)
        if m:
            if panai_locfix is None:
                return self._send(503, {"detail": "定位模块未就绪"})
            # 免记录账号一律不签发。这类号的设计意图是**不留任何持久痕迹**
            # (panai_conn._purge_no_record 会把连接历史/订阅审计/首用绑定
            # 全部剔除),给它采一条精确到 50 米的坐标与这条决令直接冲突。
            #
            # 在**源头**拒绝,而不是靠采完再清 —— 采了再清中间存在窗口,
            # 而且一旦 purge 那侧漏改,数据就永久留下了。清理那侧仍然保留,
            # 作为账号事后被加进免记录组时的兜底。
            if panai_conn is not None:
                try:
                    if m.group(1) in panai_conn._no_record_uuids():
                        return self._send(403, {
                            "detail": "该账号属于免记录组,按决令不留持久痕迹,"
                                      "因此不签发位置验证链接"})
                except Exception:
                    # 判不出来就不放行 —— 免记录是隐私承诺,失败必须关闭
                    return self._send(503, {"detail": "无法确认免记录归属,拒绝签发"})
            try:
                return self._send(200, panai_locfix.invite(m.group(1)))
            except Exception as e:
                return self._send(400, {"detail": str(e)})
        m = re.match(r"^/admin/loc_forget/([0-9a-fA-F-]{36})/$", p)
        if m:
            if panai_locfix is None:
                return self._send(503, {"detail": "定位模块未就绪"})
            try:
                return self._send(200, panai_locfix.forget(m.group(1)))
            except Exception as e:
                return self._send(400, {"detail": str(e)})
        if p == "/admin/user/":
            try:
                return self._send(200, add_user(self._body()))
            except Exception as e:
                return self._send(400, {"detail": str(e)})
        if p in ("/admin/block_ip/", "/admin/unblock_ip/"):
            if panai_admin is None:
                return self._send(503, {"detail": "管理层未就绪(缺 panai_admin.py)"})
            b = self._body()
            try:
                if p == "/admin/block_ip/":
                    return self._send(200, panai_admin.block_ip(
                        (b.get("ip") or "").strip(), b.get("reason", ""), uuid=b.get("uuid")))
                return self._send(200, panai_admin.unblock_ip((b.get("ip") or "").strip()))
            except Exception as e:
                return self._send(400, {"detail": str(e)})
        m = re.match(r"^/admin/kick/([0-9a-fA-F-]{36})/$", p)
        if m:
            if panai_admin is None:
                return self._send(503, {"detail": "管理层未就绪"})
            try:
                return self._send(200, panai_admin.kick(m.group(1)))
            except Exception as e:
                return self._send(400, {"detail": str(e)})
        m = re.match(r"^/admin/rotate_sub/([0-9a-fA-F-]{36}|pa1_[0-9a-f]{64})/$", p)
        if m:
            try:
                uid = m.group(1)
                if uid.startswith('pa1_'):
                    matches = [k for k, v in panai_conn.masked_refs(load_roster()).items() if v == uid]
                    if len(matches) != 1:
                        return self._send(404, {"detail": "账号不存在"})
                    uid = matches[0]
                return self._send(200, rotate_sub(uid))
            except Exception as e:
                return self._send(400, {"detail": str(e)})
        if p == "/admin/alert_test/":
            if panai_alert is None:
                return self._send(503, {"detail": "告警引擎未就绪"})
            try:
                result=panai_alert.test_alert()
                return self._send(202 if result.get('queued') else 200,result)
            except Exception as e:
                return self._send(400, {"detail": str(e)})
        if p == "/admin/bulk_register/":
            try:
                body = self._body()
                rows = body.get("rows") if isinstance(body, dict) else body
                return self._send(200, bulk_register(rows))
            except Exception as e:
                return self._send(400, {"detail": str(e)})
        if p == "/admin/alert_config/":
            if panai_alert is None:
                return self._send(503, {"detail": "告警引擎未就绪"})
            try:
                return self._send(200, panai_alert.set_settings(self._body()))
            except Exception as e:
                return self._send(400, {"detail": str(e)})
        if p == "/deploy/kiwivm/":
            if _state.enabled():return self._send(503,{'detail':'节点部署暂不可用，请稍后再试'})
            if deploy_core is None:
                return self._send(503, {"detail": "deploy 后端未就绪(缺 deploy_core/依赖)"})
            body = self._body()
            if not isinstance(body, dict):
                return self._send(400, {"detail": "部署请求格式错误"})
            for existing in all_nodes():
                if (str(body.get("node_code") or "").upper() == existing.get("code")
                        or (existing.get("address") and str(body.get("ip") or "").strip() == existing["address"])
                        or (existing.get("veid") and str(body.get("veid") or "").strip() == str(existing["veid"]))):
                    return self._send(409, {"detail": "目标已在节点清单中，禁止覆盖现有节点"})
            body["register"] = False   # 93 上不做本机 xray-client 登记(那是本机的事)
            try:
                job_id = deploy_core.start_deploy_job(body)
                return self._send(202, {"job_id": job_id, "status": "queued"})
            except deploy_core.DeployError as e:
                return self._send(400, {"detail": str(e)})
            except Exception as e:
                return self._send(500, {"detail": str(e)})
        return self._send(404, {"detail": "not found"})

    def _uuid_from_path(self):
        m = re.match(r"^/admin/user/([0-9a-fA-F-]{36})/$", self._path())
        return m.group(1) if m else None

    @_ha_request
    def do_PATCH(self):
        if not self._auth():
            return self._send(401, {"detail": "unauthorized"})
        uid = self._uuid_from_path()
        if uid:
            try:
                return self._send(200, update_user(uid, self._body()))
            except Exception as e:
                return self._send(400, {"detail": str(e)})
        return self._send(404, {"detail": "not found"})

    @_ha_request
    def do_DELETE(self):
        if not self._auth():
            return self._send(401, {"detail": "unauthorized"})
        reader = re.fullmatch(r"/admin/report_readers/([0-9a-f]{32})/", self._path())
        if reader:
            try:
                return self._send(200, _change_reader(self._admin(), {}, remove=reader[1]))
            except PermissionError:
                return self._send(403, {"detail": "无报表授权权限"})
            except ValueError:
                return self._send(404, {"detail": "授权不存在"})
        uid = self._uuid_from_path()
        if uid:
            try:
                return self._send(200, del_user(uid))
            except Exception as e:
                return self._send(400, {"detail": str(e)})
        return self._send(404, {"detail": "not found"})


def main():
    from panai_ha_gate import acquire_writer_lease
    _ha_lease = acquire_writer_lease()
    if not admin_records():
        raise SystemExit("config 缺管理员密钥")
    if not any(n.get("encryption") for n in all_nodes()):
        raise SystemExit("config 缺节点 encryption(nodes[].encryption 或 node.encryption)")
    if panai_admin is not None:
        try:
            panai_admin.init(CFG)
            if panai_safe.off():
                print("enforcement is off: startup firewall sync skipped")
            elif not _state.enabled():
                panai_admin.sync_all()       # Legacy startup applies local policy immediately.
            # Synchronous mode's collector commits and verifies node effects;
            # cross-node accounting must not prevent the API listener from starting.
            print("admin/firewall layer ready")
        except Exception as e:
            print("admin init failed:", e)
    if panai_alert is not None:
        try:
            panai_alert.init(CFG)
            print("alert engine ready")
        except Exception as e:
            print("alert init failed:", e)
    if panai_conn is not None:
        try:
            panai_conn.init(CFG)
        except Exception as e:
            print("conn collector init failed:", e)
    if panai_locfix is not None:
        try:
            panai_locfix.init(CFG)
            n = 0 if _state.enabled() else panai_locfix.purge_expired()
            print(f"location fix ready (purged {n} expired)")
        except Exception as e:
            print("locfix init failed:", e)
    srv = ThreadingHTTPServer((CFG["listen_host"], CFG["listen_port"]), H)
    if panai_conn is not None:
        panai_conn.start_collector()
        if panai_safe.manual_only():
            threading.Thread(target=_meter_loop, name="quota-observer", daemon=True).start()
        print("connection-intelligence collector started")
    print(f"PanAI-FreeVPN panel API on {CFG['listen_host']}:{CFG['listen_port']}")
    srv.serve_forever()


if __name__ == "__main__":
    main()
