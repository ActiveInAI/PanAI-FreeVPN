#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2021 PanAI
# PanAI-FreeVPN 连接画像采集器 —— 给面板补「每用户·每 IP·设备/客户端」精准视图。
# 数据来源(全部真实、无伪造):
#   1) 实时在线 IP + 末次时间  ← xray api statsonlineiplist(每节点)
#   2) 历史连接 IP            ← xray access.log(数据面,每条连接的 from <ip>)+ 各节点
#   3) 客户端软件/系统家族     ← nginx 订阅访问日志的 User-Agent(subid→uuid 由订阅文件解码得出)
#   4) IP 归属地/ISP/ASN      ← ip-api(stdlib urllib,永久缓存,best-effort)
# 物理不可得(诚实标注,绝不编造): MAC(二层地址,永不到达远端 VPS)、设备型号、系统精确版本。
#
# 零第三方依赖。被 panai-panel-api.py 以 init(CFG) + start_collector() 挂载;新增端点
# GET /admin/connections/ 返回合并后的每用户连接画像。
import base64
import glob
import gzip
import concurrent.futures
import json
import shlex
import os
import re
import subprocess
import threading
import time
import urllib.request
import urllib.error   # 显式导入:靠 request 间接带出 error 能跑但不可靠
from datetime import datetime, timedelta, timezone
from pathlib import Path

from node_policy import all_nodes as _policy_all_nodes
import panai_identity as _ident_mod
import panai_ha_state as _state
import panai_safe


def _ident():
    return _ident_mod


_LOGGED_ONCE = set()
_PUBLIC_ACCOUNT_IPS = set()
_PRIVATE_ACTIVE_IPS = set()


def private_active_ips():
    """短期内存状态：不能用共享IP配额限速连带限制免记录/不限量身份。"""
    return set(_PRIVATE_ACTIVE_IPS)


def recordable_ips():
    """只累计确认属于非免记录账号的来源，不推测未知IP归属。"""
    skip = _no_record_uuids()
    roster = _load_roster()
    history = _load("conn-history.json", {})
    known = {ip for uid, item in history.items() if uid in roster and uid not in skip
             for ip in item.get("ips", {})}
    return known | set(_PUBLIC_ACCOUNT_IPS)


def _log_once(key, msg):
    """同一种异常只吼一次。在线表每 15 秒重算一次,不去重会把日志刷爆,
    而刷爆的日志等于没有日志 —— 本项目 2026-09-07 已经被告警风暴教过一次。
    """
    if key in _LOGGED_ONCE:
        return
    _LOGGED_ONCE.add(key)
    try:
        print("[panai_conn] " + msg, flush=True)
    except Exception:
        pass

CFG = {}
_LOCK = threading.RLock()
_STARTED = False

# ---- 持久化存储(与 roster 同目录,默认 /etc/panai-panel) ----
def _store_dir():
    return Path(CFG.get("roster", "/etc/panai-panel/roster.json")).parent


def _p(name):
    return _store_dir() / name


_LOAD_CACHE = {}


audit_ref = _ident_mod.audit_ref


def masked_refs(roster=None):
    names = CFG.get('masked_subscription_accounts') or []
    if not names:
        return {}
    if roster is None:
        roster = _load_roster()
    matches = {uid: meta['name'] for uid, meta in roster.items() if meta.get('name') in names}
    if not isinstance(names, list) or sorted(matches.values()) != sorted(set(names)):
        raise ValueError('masked subscription roster missing or ambiguous')
    return {uid: audit_ref(uid) for uid in matches}


def _audit_storage(name, data, writing):
    """The collector joins by account ID in memory. Persist only audit references."""
    if name not in ('sub-audit.json', 'conn-history.json', 'sub-binding.json') or not data:
        return data
    refs = masked_refs()
    if not refs:
        return data
    mapping = refs if writing else {v: k for k, v in refs.items()}
    if name != 'sub-audit.json':
        result = {mapping.get(k, k): v for k, v in data.items()}
        if len(result) != len(data):
            raise ValueError('duplicate masked account key')
        return result
    events = []
    for row in data.get('events', []):
        key = row.get('uuid')
        if key in mapping:
            row = dict(row, uuid=mapping[key], sub=refs.get(key, key))
        events.append(row)
    return dict(data, events=events)


def _load(name, default):
    """按文件 mtime+size 缓存:文件没变就不重复解析。

    ip_summary() 每个用户都要读同样三个 JSON,229 个用户等于解析 687 遍 ——
    实测这一项占 list_users 的 4.7 秒。这里不用定时失效,因为面板里存在
    load→改→save 的写路径,定时缓存会把别人刚写进去的改动读丢。
    """
    if _state.enabled():return _audit_storage(name, _state.load(name,default), False)
    p = _p(name)
    try:
        st = p.stat()
        sig = (st.st_mtime_ns, st.st_size)
    except OSError:
        return default
    hit = _LOAD_CACHE.get(name)
    if hit and hit[0] == sig:
        return hit[1]
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return default
    data = _audit_storage(name, data, False)
    _LOAD_CACHE[name] = (sig, data)
    return data


def _save(name, obj):
    obj = _audit_storage(name, obj, True)
    if _state.enabled():return _state.save(name,obj)
    try:
        d = _store_dir()
        d.mkdir(parents=True, exist_ok=True)
        tmp = d / (name + ".tmp")
        tmp.write_text(json.dumps(obj, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, d / name)
    except Exception:
        pass


def init(cfg):
    global CFG
    CFG = cfg
    CFG.setdefault("inbound_tag", "vless-in")
    CFG.setdefault("xray_bin", "/usr/local/bin/xray")
    CFG.setdefault("xray_api", "127.0.0.1:10085")
    CFG.setdefault("xray_config", "/usr/local/etc/xray/config.json")
    CFG.setdefault("xray_access_log", "/var/log/xray/access.log")
    CFG.setdefault("nginx_access_log", "/var/log/nginx/access.log")
    CFG.setdefault("node_ssh_key", "/root/.ssh/id_ed25519")
    CFG.setdefault("sub_dir", "/var/www/sub")



# ---- 免记录分组 ----------------------------------------------------------
# 用户 2026-08-22 定:CTO / 全栈 / 架构 / AI / 管理专用的任何流量都不记录。
# 拦在**落盘前**而不是每个采集点各拦一次 —— 采集点有 xray 日志、nginx 日志、
# 在线快照好几处,漏一处就等于没做。内存里仍会短暂出现(在线视图要用),
# 但不会留下任何持久痕迹。
_NO_REC_DEFAULT = ["CTO专用", "全栈专用", "架构专用", "AI专用", "管理专用"]


def excluded_from_panel_statistics(meta, cfg=None):
    """展示层统计排除；与日志采集、配额、鉴权策略相互独立。"""
    cfg = CFG if cfg is None else cfg
    names = cfg.get("panel_statistics_excluded_names",
                    ["CTO专用-001", "全栈专用-001", "架构专用-001"])
    return ((meta or {}).get("name", "") in names or
            hidden_from_panel(meta, cfg))


def hidden_from_panel(meta, cfg=None):
    cfg = CFG if cfg is None else cfg
    name = (meta or {}).get("name", "")
    return any(name.startswith(group) for group in cfg.get("panel_hidden_groups", []))


def _no_record_uuids(include_future=True):
    groups = CFG.get("no_traffic_record_groups")
    if groups is None:
        groups = _NO_REC_DEFAULT
    if not groups and not (include_future and CFG.get('no_record_names')):
        return set()
    roster = _load_roster()
    out = set()
    for uid, m in roster.items():
        name = m.get("name") or ""
        if any(name.startswith(g) for g in groups) or (include_future and _ident().future_no_record(m, CFG)):
            out.add(uid)
    return out


def _purge_no_record(hist, audit, binding):
    """从三份持久库里剔除免记录账号。已经记下的历史一并清掉。"""
    skip = set(_no_record_uuids(include_future=False))
    extra = CFG.get("no_location_record_groups") or []
    if extra:                                  # 仅免登录地点/连接历史,不影响流量与配额统计
        for _uid, _m in _load_roster().items():
            _nm = (_m or {}).get("name") or ""
            if any(_nm.startswith(g) for g in extra):
                skip.add(_uid)
    if not skip:
        return 0
    n = 0
    for uid in list(hist or {}):
        if uid in skip:
            hist.pop(uid, None)
            n += 1
    for uid in list(binding or {}):
        if uid in skip:
            binding.pop(uid, None)
            n += 1
    ev = (audit or {}).get("events")
    if isinstance(ev, list):
        before = len(ev)
        audit["events"] = [e for e in ev if (e or {}).get("uuid") not in skip]
        n += before - len(audit["events"])

    # 自报坐标(panai_locfix)也是持久库,同样要剔除。
    # **这两个文件不由调用方传进来**,所以在这里自己读写 —— 漏掉它们的话,
    # 一个设计上"不留任何持久痕迹"的账号会留下一条精确到 50 米的位置记录,
    # 而那恰恰是这套免记录机制最不该漏的一类数据。
    for _fn in ("loc-fix.json", "loc-attempts.json"):
        _d = _load(_fn, {})
        _kept = {u: v for u, v in _d.items() if u not in skip}
        if len(_kept) != len(_d):
            _save(_fn, _kept)
            n += len(_d) - len(_kept)
    return n


# ---- 节点 ----
def _nodes():
    # 统一走 node_policy:nodes 缺失时返回空并告警,不再静默回落遗留单节点。
    return _policy_all_nodes(CFG)


def _node_code(n):
    return n.get("code") or n.get("label") or n.get("address") or "node"


def _own_node_ips():
    """已登记节点的公网地址。

    订阅更新可能经本系统的 TUN/代理出口发起；nginx 此时记录的是节点
    出口而不是真实终端来源。把它当作外部订阅访问者会污染画像并制造
    ``sub_leak`` 误报，因此仅保留审计，不参与用户行为判定。
    """
    return {str(n.get("address")) for n in _nodes() if n.get("address")}


# ---- 当前 xray 上的 uuid -> name/role(只展示在册用户) ----
def _server_users():
    out = {}
    try:
        c = json.loads(Path(CFG["xray_config"]).read_text(encoding="utf-8"))
        tag = CFG["inbound_tag"]
        ib = next((i for i in c["inbounds"] if i.get("tag") == tag), c["inbounds"][0])
        ids = [cl.get("id") for cl in ib["settings"].get("clients", [])]
    except Exception:
        ids = []
    roster = _load_roster()
    for uid in ids:
        meta = roster.get(uid, {})
        out[uid] = {
            "name": meta.get("name") or "（共享订阅·老用户合用）",
            "role": meta.get("role", ""),
            "comment": meta.get("comment", ""),
            "subid": meta.get("subid"),
        }
    return out


def _load_roster():
    if _state.enabled():return _state.load('roster.json',{})
    try:
        return json.loads(Path(CFG["roster"]).read_text(encoding="utf-8"))
    except Exception:
        return {}


# ---- subid -> {uuid...}(解码订阅文件,权威映射;含历史/合并订阅) ----
def _subid_map():
    m = {}
    try:
        d = Path(CFG.get("sub_dir", "/var/www/sub"))
        for f in d.iterdir():
            if not f.is_file():
                continue
            try:
                raw = f.read_text(encoding="utf-8").strip()
                dec = base64.b64decode(raw + "=" * (-len(raw) % 4)).decode("utf-8", "ignore")
                ids = set(re.findall(r"vless://([0-9a-fA-F-]{36})@", dec))
                if ids:
                    m[f.name] = ids
            except Exception:
                pass
    except Exception:
        pass
    return m


# ---- 增量读日志(本地按字节偏移;远端 ssh tail -c +N) ----
def _read_incremental(node, path, off_key, offsets):
    """返回 (新文本, 新偏移)。文件被截断/轮转时从 0 重读。"""
    off = int(offsets.get(off_key, 0))
    if node.get("local"):
        try:
            sz = os.path.getsize(path)
        except Exception:
            return "", off
        if off > sz:
            off = 0
        if off == sz:
            return "", off
        try:
            with open(path, "rb") as fh:
                fh.seek(off)
                data = fh.read()
            return data.decode("utf-8", "ignore"), off + len(data)
        except Exception:
            return "", off
    # 远端:一次 ssh 取 size + 自 off 起的字节
    key = CFG.get("node_ssh_key", "/root/.ssh/id_ed25519")
    cmd = (f'sz=$(stat -c%s {path} 2>/dev/null || echo 0); echo "$sz"; '
           f'st={off}; [ "$st" -gt "$sz" ] && st=0; '
           f'tail -c +$((st+1)) {path} 2>/dev/null')
    try:
        r = subprocess.run(
            ["ssh", "-i", key, "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=8",
             "-o", "BatchMode=yes", f"root@{node['address']}", cmd],
            capture_output=True, timeout=25)
        out = r.stdout.decode("utf-8", "ignore")
        nl = out.find("\n")
        if nl < 0:
            return "", off
        try:
            sz = int(out[:nl].strip() or "0")
        except Exception:
            sz = 0
        data = out[nl + 1:]
        base = 0 if off > sz else off
        return data, base + len(data.encode("utf-8", "ignore"))
    except Exception:
        return "", off


# ---- 解析 xray access.log:from <ip>:<port> ... email: <uuid> ----
_RE_XRAY = re.compile(
    r"^(?P<ts>\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2})"
    # 来源前面可能带 tcp:/udp: 前缀。xray 对 UDP 连接写的是
    # "from tcp:1.2.3.4:11541 accepted udp:..." —— 原正则要求 from 后面
    # 直接跟 IP,这类行全部漏掉。2026-09-09 实测:A1 漏 72 行、
    # A2 漏 147 行、NZL 漏 13 行,而漏掉的正是走 UDP 的那部分流量。
    r".*?\bfrom (?:tcp:|udp:)?(?P<ip>\[[0-9a-fA-F:]+\]|\d{1,3}(?:\.\d{1,3}){3}):\d+"
    r".*?\bemail:\s*(?P<email>\S+)")


def _xray_ts(s, code):
    """Xray timestamps use the forwarding host clock, independent of the HA writer."""
    offset = CFG.get("xray_log_offsets_minutes", {}).get(code, 480 if code == "USA-LAX-A1" else 0)
    if type(offset) is not int or not -840 <= offset <= 840:
        return None
    try:
        wall = datetime.strptime(s, "%Y/%m/%d %H:%M:%S")
        return int(wall.replace(tzinfo=timezone(timedelta(minutes=offset))).timestamp())
    except (ValueError, OverflowError):
        return None


def _ingest_xray(text, code, hist, index=None):
    """把 access.log 的连接记录并入 hist,**按 uuid 归集**。

    日志里的 email 从 2026-09-09 起是账号名而不是 uuid。hist 全库以 uuid
    为键(免记录清理、违规判定、面板展示都按 uuid 取),这里不映射就会
    在同一份库里混进以名字为键的记录 —— 同一个人被记成两个人,
    而两边都"看起来正常"。
    """
    unknown = set()
    skip = _no_record_uuids()
    for line in text.splitlines():
        m = _RE_XRAY.search(line)
        if not m:
            continue
        ip = m.group("ip").strip("[]")
        if not _is_public(ip):
            continue
        email = m.group("email")
        if index is not None:
            uid = _ident().uuid_for(email, index)
            if uid is None:
                unknown.add(email)
                continue
            email = uid
        if email in skip:
            continue
        ts = _xray_ts(m.group("ts"), code)
        if ts is None:
            continue
        u = hist.setdefault(email, {"ips": {}, "clients": {}})
        rec = u["ips"].setdefault(ip, {"first": ts, "last": ts, "count": 0, "nodes": [], "src": []})
        rec["first"] = min(rec["first"], ts)
        rec["last"] = max(rec["last"], ts)
        rec["count"] += 1
        if code not in rec["nodes"]:
            rec["nodes"].append(code)
        if "xray" not in rec.setdefault("src", []):
            rec["src"].append("xray")
    if unknown:
        _log_once("ingest_unknown_email",
                  "access.log 里有 %d 个 email 在名册中查不到,其连接记录未计入:%s"
                  % (len(unknown), "、".join(sorted(unknown)[:5])))


# ---- 解析 nginx combined 日志中的订阅抓取(含 UA)----
_RE_NGINX = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<t>[^\]]+)\] '
    r'"(?:GET|HEAD) /(?P<sub>[0-9a-zA-Z_]+)(?P<fmt>\.json)?(?:\?[^ ]*)? HTTP[^"]*" '
    r'(?P<st>\d{3}) \d+ "[^"]*" "(?P<ua>[^"]*)"')

AUDIT_MAX = 4000          # 审计事件保留条数(滚动)
VIOLATION_MAX = 50        # 每订阅保留的违规记录条数


def _audit_add(audit, ev):
    """追加一条订阅拉取事件(滚动保留最近 AUDIT_MAX 条)。"""
    if audit is None:
        return
    evs = audit.setdefault("events", [])
    evs.append(ev)
    if len(evs) > AUDIT_MAX:
        del evs[:len(evs) - AUDIT_MAX]


LEARN_WINDOW = 86400      # 首次拉取后 24 小时为学习期,期间出现的国家/客户端计入基线


def _binding_check(binding, uid, ts, ip, app, cc):
    """首用绑定:学习期内建立画像,学习期后偏离画像的拉取记为违规。

    按国家与客户端家族判定,不按 IP —— 手机在 4G/5G/WiFi 间漫游时 IP 时刻变化,
    按 IP 硬绑会天天误杀真实用户,与"绝不断流"直接冲突。
    严重度:换国家=high(订阅疑似落到他人手中);换客户端=medium(多为本人换设备)。
    """
    if binding is None:
        return []
    b = binding.setdefault(uid, {"first_ts": ts, "countries": {}, "apps": {},
                                 "violations": []})
    b.setdefault("first_ts", ts)
    learning = (ts - b["first_ts"]) <= LEARN_WINDOW or not b["countries"]
    reasons = []
    if not learning:
        if cc and cc not in b["countries"]:
            reasons.append({"level": "high", "text":
                            f"异地拉取:{cc}(基线 {'/'.join(sorted(b['countries']))})"})
        if app and app not in b["apps"]:
            reasons.append({"level": "medium", "text":
                            f"客户端变更:{app}(基线 {'/'.join(sorted(b['apps']))})"})
    if cc:
        b["countries"][cc] = b["countries"].get(cc, 0) + 1
    if app:
        b["apps"][app] = b["apps"].get(app, 0) + 1
    if reasons:
        b["violations"].append({"ts": ts, "ip": ip, "cc": cc, "app": app,
                                "reasons": reasons})
        b["violations"] = b["violations"][-VIOLATION_MAX:]
    return reasons


def _nginx_ts(s):
    try:
        return int(datetime.strptime(s, "%d/%b/%Y:%H:%M:%S %z").timestamp())
    except (ValueError, OverflowError):
        return None


def _ingest_nginx(text, submap, hist, code="", audit=None, binding=None, geo=None):
    own_node_ips = _own_node_ips()
    skip = _no_record_uuids()
    refs = masked_refs()
    allowed = {ref: uid for uid, ref in refs.items() if uid not in skip}
    for line in text.splitlines():
        masked = line.startswith('PANAI-AUDIT/1 ')
        m = _RE_NGINX.search(line.removeprefix('PANAI-AUDIT/1 '))
        if not m:
            continue
        sub = m.group("sub")
        if masked:
            if sub not in allowed:
                continue
            uuids = {allowed[sub]}
        else:
            uuids = set(submap.get(sub) or ()) - skip - refs.keys()
        if not uuids:
            continue
        ua = m.group("ua")
        ip = m.group("ip")
        if not _is_public(ip):
            continue
        own_node = ip in own_node_ips
        ts = _nginx_ts(m.group("t"))
        if ts is None:
            continue
        info = parse_ua(ua)
        shared = len(uuids) > 1
        status = int(m.group("st") or 0)
        fmt = "xray-config" if m.group("fmt") else "vless-links"
        cc = ((geo or {}).get(ip) or {}).get("cc")
        for uid in uuids:
            ev = {"ts": ts, "sub": sub, "uuid": uid, "ip": ip, "cc": cc,
                  "ua": ua, "app": info["app"], "os": info["os"],
                  # 版本号解析出来了就要存下来 —— 排查设备是否被他人使用时,
                  # 客户端版本往往比系统版本更有区分度。
                  "app_version": info.get("version"),
                  "os_version": info.get("os_version"),
                  "kind": info["kind"], "node": code, "status": status, "fmt": fmt}
            if status == 304:
                # 条件请求命中客户端缓存，没有传输新订阅，也没有被拒绝。
                ev["blocked"] = False
                ev["cache_not_modified"] = True
                _audit_add(audit, ev)
            elif status != 200:
                # 206 等成功响应不代表完整订阅下载；不更新客户端画像。
                ev["blocked"] = not 200 <= status < 300
                _audit_add(audit, ev)
            else:
                if own_node:
                    # 订阅经自有节点出口拉取时 nginx 只能看到节点 IP。
                    # 该记录对审计仍有价值，但不能作为该用户的来源画像。
                    ev["own_node"] = True
                    ev["violations"] = []
                else:
                    ev["violations"] = _binding_check(binding, uid, ts, ip, info["app"], cc)
                _audit_add(audit, ev)
        if status != 200 or own_node:
            continue
        for uid in uuids:
            u = hist.setdefault(uid, {"ips": {}, "clients": {}})
            c = u["clients"].setdefault(ua, {
                "ua": ua, "app": info["app"], "os": info["os"],
                "version": info["version"], "os_version": info.get("os_version"),
                "kind": info["kind"],
                "first": ts, "last": ts, "count": 0, "ips": [], "shared": shared,
            })
            c["first"] = min(c["first"], ts)
            c["last"] = max(c["last"], ts)
            c["count"] += 1
            c["shared"] = shared
            if ip not in c["ips"]:
                c["ips"].append(ip)
                c["ips"] = c["ips"][-12:]
            # 订阅抓取也是该用户从此 IP 发起的真实连接 → 计入历史 IP(标注来源=sub)
            rec = u["ips"].setdefault(ip, {"first": ts, "last": ts, "count": 0, "nodes": [], "src": []})
            rec["first"] = min(rec["first"], ts)
            rec["last"] = max(rec["last"], ts)
            rec["count"] += 1
            if code and code not in rec["nodes"]:
                rec["nodes"].append(code)
            if "sub" not in rec.setdefault("src", []):
                rec["src"].append("sub")


# ---- User-Agent 解析:已知翻墙客户端 → app/os/version/kind ----
# kind: client(真实代理客户端) / browser / scanner / other
_OS_TOK = {"windows": "Windows", "win": "Windows", "ios": "iOS", "iphone": "iOS",
           "ipados": "iPadOS", "android": "Android", "macos": "macOS", "mac": "macOS",
           "osx": "macOS", "linux": "Linux", "harmony": "HarmonyOS", "tvos": "tvOS"}
_SINGBOX = {"SFA": "Android", "SFI": "iOS", "SFM": "macOS", "SFT": "tvOS", "SFW": "Windows"}
# (正则, app, 默认os)  —— 命中即 client
_CLIENTS = [
    (r"v2raytun/(\w+)", "V2RayTun", None),
    (r"v2rayNG/?([\d.]+)?", "v2rayNG", "Android"),
    (r"v2rayN/?([\d.]+)?", "v2rayN", "Windows"),
    (r"HiddifyNext/?([\d.]+)?", "Hiddify", None),
    (r"[Hh]iddify/?([\d.]+)?", "Hiddify", None),
    (r"Shadowrocket/?([\d.]+)?", "Shadowrocket", "iOS"),
    # 2026-09-17 起 iOS 首选客户端由 V2RayTun 改为 Streisand(Xray 内核)。
    # 不认它的话,新装的 iOS 设备会落进"未知客户端",而"未知"正是排查时
    # 最没用的那一格 —— 分不清是没上报、还是我们没认出来。
    # UA 的确切形态尚未在真实请求里见过,故写得宽松:带不带版本号都收。
    # 第一台设备接入后按 sub-audit 里的原始 UA 复核一次。
    (r"[Ss]treisand/?([\d.]+)?", "Streisand", "iOS"),
    (r"(SFA|SFI|SFM|SFT|SFW)/?([\d.]+)?", "sing-box", None),
    (r"sing-box/?([\d.]+)?", "sing-box", None),
    (r"ClashMetaForAndroid/?([\d.]+)?", "Clash.Meta", "Android"),
    (r"clash-verge(?:-rev)?/?([\d.]+)?", "Clash Verge", None),
    (r"ClashX/?([\d.]+)?", "ClashX", "macOS"),
    (r"FlClash/?([\d.]+)?", "FlClash", None),
    (r"[Mm]ihomo/?([\d.]+)?", "mihomo", None),
    (r"Clash[.\w]*/?([\d.]+)?", "Clash", None),
    (r"Stash/?([\d.]+)?", "Stash", "iOS"),
    (r"Surge[\w/]*?([\d.]+)?", "Surge", None),
    (r"Quantumult ?X?/?([\d.]+)?", "Quantumult X", "iOS"),
    (r"Loon/?([\d.]+)?", "Loon", "iOS"),
    (r"Streisand/?([\d.]+)?", "Streisand", "iOS"),
    (r"Karing/?([\d.]+)?", "Karing", None),
    (r"[Nn]eko[Bb]ox/?([\d.]+)?", "NekoBox", "Android"),
    (r"[Nn]ekoray/?([\d.]+)?", "Nekoray", None),
    (r"v2box/?([\d.]+)?", "v2Box", None),
    (r"OneClick/?([\d.]+)?", "OneClick", None),
    (r"i2Ray/?([\d.]+)?", "i2Ray", "iOS"),
    (r"Kitsunebi/?([\d.]+)?", "Kitsunebi", None),
    (r"BifrostV/?([\d.]+)?", "BifrostV", "Android"),
    (r"Pharos/?([\d.]+)?", "Pharos", None),
    (r"throne/?([\d.]+)?", "Throne", None),
]
_SCANNER = re.compile(r"censys|zgrab|internet-measurement|paloalto|masscan|shodan|"
                      r"netsystems|stretchoid|leakix|aboutsecurity|expanse", re.I)


def _os_from_text(ua):
    m = re.search(r"Android[ /]?(\d+(?:\.\d+)*)", ua)
    if m:
        return "Android", m.group(1)
    m = re.search(r"(?:iPhone|iPad)[^;]*?OS (\d+[_\d]*)", ua)
    if m:
        return "iOS", m.group(1).replace("_", ".")
    m = re.search(r"Mac OS X (\d+[_\.\d]*)", ua)
    if m:
        return "macOS", m.group(1).replace("_", ".")
    if re.search(r"Windows NT", ua):
        v = {"10.0": "10/11", "6.1": "7", "6.3": "8.1"}.get(
            (re.search(r"Windows NT ([\d.]+)", ua) or [None, ""])[1], "")
        return "Windows", v
    if "Macintosh" in ua:
        return "macOS", ""
    if "Linux" in ua:
        return "Linux", ""
    return None, None


def parse_ua(ua):
    ua = (ua or "").strip()
    if not ua or ua == "-":
        return {"app": "未知", "os": None, "version": None,
                "kind": "other", "os_version": None}
    for pat, app, defos in _CLIENTS:
        m = re.search(pat, ua)
        if not m:
            continue
        os_name, ver = defos, None
        groups = [g for g in m.groups() if g]
        if app == "V2RayTun" and groups:
            os_name = _OS_TOK.get(groups[0].lower(), groups[0])
        elif app == "sing-box" and groups:
            if groups[0] in _SINGBOX:
                os_name = _SINGBOX[groups[0]]
                ver = groups[1] if len(groups) > 1 else None
            else:
                ver = groups[0]
        else:
            for g in groups:
                if re.match(r"^[\d.]+$", g):
                    ver = g
                    break
        # UA 里若另带系统串,用它补全 os/版本
        ot, ov = _os_from_text(ua)
        if ot and (os_name is None):
            os_name = ot
        if ov and not ver and app in ("V2RayTun",):
            pass
        return {"app": app, "os": os_name, "version": ver, "kind": "client",
                "os_version": (ov or None)}
    if _SCANNER.search(ua):
        return {"app": "扫描器/爬虫", "os": None, "version": None, "kind": "scanner"}
    if re.match(r"^(curl|Wget|python|Go-http|Java|okhttp|httpx|libcurl|PostmanRuntime)", ua, re.I):
        return {"app": ua.split("/")[0], "os": None, "version": None, "kind": "tool"}
    if ua.startswith("Mozilla"):
        ot, ov = _os_from_text(ua)
        return {"app": "浏览器", "os": ot, "version": None, "kind": "browser", "os_version": ov}
    return {"app": ua[:40], "os": None, "version": None, "kind": "other"}


# ---- GeoIP(ip-api,stdlib,永久缓存,best-effort)----
def _is_public(ip):
    if ":" in ip:
        return not (ip.startswith("fe80") or ip.startswith("fc") or ip.startswith("fd") or ip == "::1")
    try:
        a, b, *_ = (int(x) for x in ip.split("."))
    except Exception:
        return False
    if a in (10, 127, 0):
        return False
    if a == 192 and b == 168:
        return False
    if a == 172 and 16 <= b <= 31:
        return False
    if a == 169 and b == 254:
        return False
    if a == 100 and 64 <= b <= 127:
        return False
    return True


# 本地离线归属地库:ip2region(中国大陆省市) + IPtoASN(ASN/机构) +
# DB-IP City Lite(境外城市)。缺文件时优雅降级为不补全 —— 不回落到
# 外部接口,那正是要停掉的东西。
try:
    import panai_geo as _GEO
except Exception:
    _GEO = None


def _geo_enrich(ips, geo):
    """用本地库补全归属地。

    原实现走 http://ip-api.com/batch:明文 HTTP、把同事真实 IP 全量外发、
    有速率限制、字段随时可能变。本地库把这四件事一次解决,代价是三个
    离线文件(共 64MB)和每月/每日一次更新。
    """
    if _GEO is None:
        return
    # 未缓存的要查;**schema 落后的也要重查**。
    # 本地库是离线的,重查一次几乎不要钱,而不重查的代价是:新字段只对新出现的
    # IP 生效,老 IP 永远停在旧结论上 —— 于是"归属地精度提高了"这句话
    # 对现有账号全是假的。
    #
    # 判据一开始写的是"缺 net_type 就重查",结果紧接着加 lat/lon 时又不重查了 ——
    # 按**具体字段**判,每加一个字段都要改一次判据,漏改就静默失效。
    # 按 schema 版本判则一次到位。
    want = getattr(_GEO, "SCHEMA", 1)
    todo = [ip for ip in ips
            if _is_public(ip)
            and int((geo.get(ip) or {}).get("schema") or 0) < want]
    for ip in todo:
        try:
            g = _GEO.lookup(ip)
        except Exception:
            g = None
        # 查不到就写空壳标记"已尝试",避免每轮重查;字段留 None 不猜
        geo[ip] = g or {"country": None, "cc": None, "region": None,
                        "city": None, "isp": None, "as": None}


def _geo_enrich_remote_disabled(ips, geo):
    # 未缓存 或 旧缓存缺 lat(不可能旅行判断需要经纬度)→ 补/回填
    todo = [ip for ip in ips if _is_public(ip) and (ip not in geo or "lat" not in (geo.get(ip) or {}))]
    if not todo:
        return
    for i in range(0, len(todo), 90):
        batch = todo[i:i + 90]
        body = json.dumps([{"query": ip, "fields": "status,country,countryCode,regionName,city,isp,as,lat,lon,query"}
                           for ip in batch]).encode()
        try:
            req = urllib.request.Request("http://ip-api.com/batch", data=body,
                                         headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=8) as r:
                arr = json.loads(r.read().decode("utf-8", "ignore"))
            for item in arr:
                q = item.get("query")
                if not q:
                    continue
                if item.get("status") == "success":
                    geo[q] = {"country": item.get("country"), "cc": item.get("countryCode"),
                              "region": item.get("regionName"), "city": item.get("city"),
                              "isp": item.get("isp"), "as": item.get("as"),
                              "lat": item.get("lat"), "lon": item.get("lon")}
                else:
                    geo[q] = {"country": None, "lat": None}  # 标记已尝试,避免每轮重查
        except Exception:
            break  # 限流/网络问题:下轮再补


@_state.atomic
def _alert_sub_violations(binding, audit):
    """把本轮新出现的绑定违规推给告警引擎(冷却与路由沿用引擎既有策略)。"""
    if _state.enabled():
        binding=_load('sub-binding.json',{})
        audit=_load('sub-audit.json',{'events':[]})
    try:
        import panai_alert as _AL
    except Exception:
        return 0
    since = int(audit.get("last_alert_scan") or 0)
    newest = since
    roster = _load_roster()
    refs = masked_refs(roster)
    events = []
    for uid, rec in (binding or {}).items():
        for v in rec.get("violations", []):
            ts = int(v.get("ts") or 0)
            if ts <= since:
                continue
            newest = max(newest, ts)
            # 旧版已把经自有节点出口的订阅拉取写入违规库。即使升级后
            # 不再新建这类记录，也必须在告警层拦住历史数据，避免它们
            # 随扫描/重启再次变成 sub_leak。
            if v.get("ip") in _own_node_ips():
                continue
            texts = [r.get("text", "") for r in v.get("reasons", [])]
            high = any(r.get("level") == "high" for r in v.get("reasons", []))
            if not high:
                continue                      # 中危(换客户端)只入库不打扰,避免告警疲劳
            name = (roster.get(uid) or {}).get("name", uid[:8])
            events.append(_AL._ev(
                "sub_leak", refs.get(uid, uid), name,
                # 正文必须带账号:其余告警都以「账号」开头,这条以前没有,收到的人
                # 只看到一个境外 IP,得回面板翻审计才知道是谁(2026-09-23 实际发生)。
                f"账号「{name}」订阅疑似外泄:{'；'.join(texts)};来源 {v.get('ip')}",
                [v.get("ip")], f"{v.get('cc')}:{v.get('app')}"))
    audit["last_alert_scan"] = max(newest, since)
    if not events:
        _save("sub-audit.json", audit)
        return 0
    try:
        sent = _AL.dispatch(events)
    except Exception:
        sent = 0
    # collect_once 此前已把本轮审计落盘；扫描游标在那之后才更新，
    # 必须再保存一次，否则旧违规会在每轮重载后被重复扫描。
    _save("sub-audit.json", audit)
    return sent


# ---- 采集一轮 ----
@_state.atomic
def _collect_log_state():
    with _LOCK:
        hist = _load("conn-history.json", {})
        offs = _load("conn-offsets.json", {})
        geo = _load("geo-cache.json", {})
        audit = _load("sub-audit.json", {"events": []})
        binding = _load("sub-binding.json", {})
    submap = _subid_map()
    for n in _nodes():
        code = _node_code(n)
        xt, xo = _read_incremental(n, CFG["xray_access_log"], f"{code}:xray", offs)
        if xt:
            _ingest_xray(xt, code, hist, _ident().build_index(_load_roster()))
        offs[f"{code}:xray"] = xo
        nt, no = _read_incremental(n, CFG["nginx_access_log"], f"{code}:nginx", offs)
        if nt:
            _ingest_nginx(nt, submap, hist, code, audit, binding, geo)
        offs[f"{code}:nginx"] = no
    # geo 补全(所有已知 IP)
    # 在地理富化和任何写入之前排除免记录账号。
    _purge_no_record(hist, audit, binding)
    allips = set()
    skip_future = _no_record_uuids()
    for uid, u in hist.items():
        if uid in skip_future:
            continue
        allips.update(u.get("ips", {}).keys())
        for c in u.get("clients", {}).values():
            allips.update(c.get("ips", []))
    _geo_enrich(sorted(allips), geo)
    with _LOCK:
        _purge_no_record(hist, audit, binding)
        _save("conn-history.json", hist)
        _save("conn-offsets.json", offs)
        _save("geo-cache.json", geo)
        _save("sub-audit.json", audit)
        _save("sub-binding.json", binding)
    return hist,audit,binding,geo


def collect_once():
    # Release the state transaction before enforcement may PATCH this API itself.
    hist,audit,binding,geo=_collect_log_state()
    _alert_sub_violations(binding, audit)
    # 管理层:每账号最大IP自动封 + 防火墙建表/同步黑名单/读每IP流量(三节点)+ 异常告警
    try:
        import panai_admin as _A
        online = online_ip_map()
        roster = _load_roster()
        # 并发超限:enforce_max_ips 只判定,落地在这里。
        # 处置从"封掉多出来的 IP"改成"封号"(用户 2026-09-07 定)——
        # 封 IP 治不了共用账号:被封的人换个网络就回来了,账号仍在多处同时用。
        over_ips = _A.enforce_max_ips(online, hist, roster)
        _A.sync_all()
        try:
            import panai_alert as _AL
            # 处置已关时不封号:判定照做(上面),落地整段跳过。
            for _it in ([] if panai_safe.off() else over_ips):
                if _AL.never_auto_disable(_it["name"]):
                    continue          # 不限制组永不自动封号(它们 max_ips=0,本不该走到这)
                if not ban_account(_it["uuid"], roster,
                                   f"并发超限封号 {len(_it['ips'])}>{_it['max_ips']}",
                                   _it["ips"]):
                    continue          # 没封成就不发"已封号"的假通知
                _AL.dispatch([_AL.ban_event(
                    _it["uuid"], _it["name"],
                    f"并发 IP 数 {len(_it['ips'])} 超过上限 {_it['max_ips']}"
                    f"(只计 {_A.ACTIVE_WINDOW} 秒内活跃的 IP)",
                    "　来源 IP:" + "、".join(_it["ips"][:8]) + "\n",
                    _it["ips"])])
            # auto_block 那条告警对应的是"自动封 IP",该处置已经不存在了,
            # 传空列表 —— 留着旧变量会发出一条描述已废弃行为的通知。
            _AL.tick(online, hist, geo, roster, [])
            # 入网网络限制:非授权网络登录 → 告警;命中次数达阈值且配置为 kick → 断开
            try:
                vio = _AL.network_violations(online, geo, roster)
                if vio:
                    _AL.dispatch(_AL.network_events(vio, roster, online))
                if panai_safe.off():
                    # 处置已关:下面两段(账号级限速重算、入网违规处置)整段跳过。
                    return hist, geo

                # 下面这段**每轮都要跑**,不能挂在"本轮有入网违规"里面。
                # 原先它整段写在 if vio: 内,后果是配额/到期限速只在恰好有人
                # 违规入网的那一轮才落地 —— 而那两件事跟别人违不违规毫无关系。
                # 绝大多数轮次没有违规,于是限速名单既不下发也不解除:
                # 处置看起来改成了"限速",实际什么都没发生。
                #
                # 本轮仍应限速的 IP 全集;不在其中的说明理由已消失,要解除 ——
                # 否则会变成"惩罚不结束"。
                live_thr = {v["ip"] for v in (vio or []) if v.get("throttle")}
                # 账号级限速(配额/到期)的 IP 会变,每轮按当前在线 IP 重算:
                # 换了网络就换了 IP,名单不跟着走等于限速自动失效。
                try:
                    for uid, d in (_A.load_account_throttle() or {}).items():
                        for ip in list((online.get(uid) or {}).get("ips") or {}):
                            live_thr.add(ip)
                            # 档次必须一起传下来。只传 nodes 的话,总量用尽的
                            # 账号会被按 soft 档下发,10KB/s 的处置静默降级成 1MB/s。
                            _A.set_throttle(ip, True, d.get("reason") or "账号限速",
                                            d.get("nodes"), tier=d.get("tier") or "soft",
                                            hard_nodes=d.get("hard_nodes"))
                except Exception:
                    pass
                try:
                    for ip in list(_A.load_throttle()):
                        if ip not in live_thr:
                            _A.set_throttle(ip, False)
                except Exception:
                    pass

                if vio:
                    for v in vio:
                        # 二次代理:封号。断开对它无效 —— 同一条链路下一秒就能连回来。
                        if v.get("disable"):
                            _disable_account(v, roster)
                            continue
                        if v.get("throttle"):
                            try:
                                _A.set_throttle(v["ip"], True,
                                                f"{v.get('kind')} · {v.get('name')}")
                            except Exception:
                                pass
                            continue
                        if v.get("kick"):
                            try:
                                _A.kick(v["uuid"])
                            except Exception:
                                pass
            except Exception:
                pass
        except Exception:
            pass
    except Exception:
        pass
    return hist, geo



def ban_account(uuid, roster, mark, ips=()):
    """封号:停用账号。停用会把 uuid 从四台节点的准入里一并移除,
    因此"禁止连接任何节点"是停用的自然结果,不需要另外逐节点处理。

    两条来路共用这一个函数 —— 二次代理与并发超限。处置完全相同,
    分开写两份迟早会漂移出两种行为。

    已停用的直接跳过 —— 否则每轮巡检都会打一次接口,并把 comment 越写越长。
    返回 True 表示这一轮真的把它封掉了(用于决定要不要发通知)。
    """
    if panai_safe.off():panai_safe.refuse('ban_account')
    meta = (roster or {}).get(uuid) or {}
    if not uuid or not meta.get("enable", True):
        return False
    stamp = time.strftime("%Y-%m-%d %H:%M")
    note = (meta.get("comment") or "")
    note = (note + f" [{mark} {stamp}]").strip()
    body = json.dumps({"enable": False, "auto": True,
                       "comment": note[:300]}).encode()
    try:
        req = urllib.request.Request(
            f"http://127.0.0.1:9009/admin/user/{uuid}/", data=body, method="PATCH",
            headers={"Content-Type": "application/json",
                     "Hiddify-API-Key": CFG.get("admin_key", "")})
        urllib.request.urlopen(req, timeout=180).read()
    except urllib.error.HTTPError as e:
        # 400 = 被"无限量号永不自动封号"守卫挡下,属预期,不是故障。
        # 关键是**回报没封成**,否则调用方会发一条"已封号"的假通知。
        return False
    except Exception:
        return False
    meta["enable"] = False           # 本轮内存副本同步,避免同一轮里重复处置
    return True


def _disable_account(v, roster):
    """入网违规封号。留痕要写清**是哪一类**,不能一律写"二次代理" ——
    机房接入与二次代理是两回事,事后翻 comment 的人分不出来就无从判断。
    """
    kind = "二次代理" if v.get("chain") else (v.get("kind") or "入网违规")
    return ban_account(v.get("uuid"), roster,
                       f"{kind}封号 来源{v.get('ip')}", [v.get("ip")])


# ---- 实时在线 IP(statsonlineiplist,每节点)----
def _xray_api(node, args):
    key = CFG.get("node_ssh_key", "/root/.ssh/id_ed25519")
    xbin, api = CFG["xray_bin"], CFG["xray_api"]
    try:
        if node.get("local"):
            r = subprocess.run([xbin, "api", *args, "-s", api],
                               capture_output=True, text=True, timeout=12)
        else:
            r = subprocess.run(
                ["ssh", "-i", key, "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=8",
                 "-o", "BatchMode=yes", f"root@{node['address']}",
                 f"{xbin} api {' '.join(args)} -s {api}"],
                capture_output=True, text=True, timeout=18)
        return r.stdout if r.returncode == 0 else ""
    except Exception:
        return ""


# TTL 必须显著大于一次计算耗时,否则缓存等于不存在:229 个用户的遍历跑到一半
# 缓存就过期,同一次请求内反复重算全舰队 SSH —— 这是 /admin/user/ 曾经
# 400 秒不返回的直接原因。一次批量计算约 3~5 秒,90 秒留足余量。
_ONLINE_TTL = 90
_ONLINE = {"ts": 0.0, "data": {}}
_ONLINE_LOCK = threading.Lock()


class _OnlineRows(dict):
    complete = True


def _online_ips_one_node(n):
    """一条 SSH 拿全本节点所有在线用户的 IP。

    原实现是每个在线用户单独开一条 SSH。建连本身就要一秒多,而真正的数据量
    微不足道 —— 四节点一轮 18 条 SSH 实测 21 秒,其中绝大部分花在握手上。

    手法与面板 API 的 online_map() 一致:先要在线名单,再把每个人的查询拼成
    一个远端脚本一次跑完,用 @@@email 分隔各段输出。
    """
    out = {}
    try:
        data = json.loads(_xray_api(n, ["statsgetallonlineusers"]))
        if not isinstance(data, dict) or not isinstance(data.get("users", []), list):
            return None
    except Exception:
        return None
    emails = []
    for s in data.get("users", []) or []:
        parts = str(s).split(">>>")
        emails.append(parts[1] if len(parts) >= 2 else str(s))
    if not emails:
        return out

    xbin, api = CFG["xray_bin"], CFG["xray_api"]
    key = CFG.get("node_ssh_key", "/root/.ssh/id_ed25519")
    script = "; ".join(
        f'echo "@@@{e}"; {xbin} api statsonlineiplist -email {shlex.quote(e)} '
        f'-s {api} 2>/dev/null'
        for e in emails)
    try:
        if n.get("local"):
            r = subprocess.run(["bash", "-c", script], capture_output=True,
                               text=True, timeout=40)
        else:
            r = subprocess.run(
                ["ssh", "-i", key, "-o", "StrictHostKeyChecking=yes",
                 "-o", "ConnectTimeout=8", "-o", "BatchMode=yes",
                 f"root@{n['address']}", script],
                capture_output=True, text=True, timeout=60)
        raw = r.stdout or ""
    except Exception:
        return None

    # 按 @@@ 切段。JSON 是多行的,所以要累积到下一个 @@@ 才解析。
    cur, buf = None, []

    def flush():
        if cur is None:
            return
        try:
            out[cur] = json.loads("".join(buf)).get("ips", {}) or {}
        except Exception:
            return

    for line in raw.splitlines():
        if line.startswith("@@@"):
            flush()
            cur, buf = line[3:].strip(), []
        elif cur is not None:
            buf.append(line)
    flush()
    if r.returncode or set(out) != set(emails):
        partial = _OnlineRows(out)
        partial.complete = False
        return partial
    return out


def online_ip_map():
    global _PUBLIC_ACCOUNT_IPS, _PRIVATE_ACTIVE_IPS
    now = time.time()
    if _ONLINE["ts"] > 0 and now - _ONLINE["ts"] < _ONLINE_TTL:
        return _ONLINE["data"]
    # 并发未命中时只算一次:没有这把锁,N 个并发请求会各扫一遍舰队,
    # 越忙越慢,是个正反馈。拿到锁后再查一次缓存 —— 等锁期间别人可能已经算好了。
    with _ONLINE_LOCK:
        if _ONLINE["ts"] > 0 and now - _ONLINE["ts"] < _ONLINE_TTL:
            return _ONLINE["data"]
        m = {}
        nodes = list(_nodes())
        # 节点之间没有依赖,串行纯属浪费:实测串行 11 秒,其中 NZL 5.2 秒
        # 是跨洲握手。并行后总耗时等于最慢的那一台。
        # 用线程不用进程:等的是网络,不是 CPU。
        results = []
        if nodes:
            with concurrent.futures.ThreadPoolExecutor(max_workers=len(nodes)) as ex:
                futs = {ex.submit(_online_ips_one_node, n): n for n in nodes}
                for f in concurrent.futures.as_completed(futs):
                    n = futs[f]
                    try:
                        results.append((_node_code(n), f.result()))
                    except Exception:
                        # 某台不通不该让整张表都拿不到 —— 在线信息是尽力而为的,
                        # 少一台的数据远好过一条都没有。
                        results.append((_node_code(n), None))
        # 节点回报的键是 email。2026-09-09 起 email 是账号名而不是 uuid,
        # 而**所有调用方都按 uuid 取**(enforce_max_ips、面板在线数…)。
        # 不在这里归一,迁移之后 online.get(uuid) 对所有人返回空 ——
        # 并发超限检测看到零个 IP,于是永不封号,且毫无报错。
        # 唯一会封号的那条规则被静默关掉,是这次迁移最大的风险点。
        index = _ident().build_index(_load_roster())
        skip = _no_record_uuids()
        other_ips, private_ips = set(), set()
        unknown = set()
        for code, per_node in results:
            for email, ips in (per_node or {}).items():
                uid = _ident().uuid_for(email, index)
                if uid is None:
                    unknown.add(email)   # 归属不明:宁可漏也要先看得见
                    continue
                if uid in skip:
                    private_ips.update(ip for ip, last in (ips or {}).items()
                                       if last and now - int(last) <= 300)
                    continue
                other_ips.update((ips or {}).keys())
                slot = m.setdefault(uid, {"nodes": [], "ips": {}})
                if code not in slot["nodes"]:
                    slot["nodes"].append(code)
                for ip, ts in (ips or {}).items():
                    prev = slot["ips"].get(ip)
                    slot["ips"][ip] = {"node": code,
                                       "last": max(int(ts or 0), (prev or {}).get("last", 0))}
        if unknown:
            _log_once("online_unknown_email",
                      "在线用户里有 %d 个 email 在名册中查不到,其在线记录未计入:%s"
                      % (len(unknown), "、".join(sorted(unknown)[:5])))
        _ONLINE.update(ts=time.time(), data=m,
                       complete=bool(nodes) and all(row is not None and getattr(row, "complete", True)
                                                    for _, row in results))
        _PUBLIC_ACCOUNT_IPS.update(other_ips)
        _PRIVATE_ACTIVE_IPS = private_ips
        return m


# ---- 给现有「用户管理」表的 备注 列用的一行 IP 摘要 ----
def _fmt_bytes(n):
    if not n or n < 0:
        return "0"
    u = ["B", "K", "M", "G", "T"]
    i = 0
    v = float(n)
    while v >= 1024 and i < len(u) - 1:
        v /= 1024
        i += 1
    return (f"{v:.1f}" if v < 10 and i > 0 else f"{v:.0f}") + u[i]


def ip_summary(uuid, max_show=2):
    try:
        hist = _load("conn-history.json", {})
        geo = _load("geo-cache.json", {})
        traf = _load("ip-traffic.json", {})
        on = online_ip_map().get(uuid, {})
    except Exception:
        return ""

    def loc(ip):
        g = geo.get(ip) or {}
        return g.get("city") or g.get("country") or ""

    parts = []
    cur = list(on.get("ips", {}).keys())
    if cur:
        shown = [ip + ("·" + loc(ip) if loc(ip) else "") for ip in cur[:max_show]]
        more = f" 等{len(cur)}个" if len(cur) > max_show else ""
        parts.append("🟢在线 " + ", ".join(shown) + more)
    allips = (hist.get(uuid, {}) or {}).get("ips", {})
    if allips:
        parts.append(f"历史IP {len(allips)}个")
    # 该账号总流量(其所有 IP 的内核计量之和)
    up = down = 0
    for ip in set(allips.keys()) | set(cur):
        t = traf.get(ip) or {}
        up += int(t.get("up", 0))
        down += int(t.get("down", 0))
    if up or down:
        parts.append(f"流量 ↑{_fmt_bytes(up)}↓{_fmt_bytes(down)}")
    return " ｜ ".join(parts)


def _geo_display(geo):
    """给界面用的归属地视图:补上清洗过的机构名 isp_short。

    SCHEMA 升到 8 之后 _geo_enrich 会把所有历史 IP 重查一遍并带上 isp_short,
    但那要等下一个采集周期。中间这段窗口如果不兜底,界面上的运营商列会**整列
    空掉** —— 一个"升级之后反而变差"的中间态,比慢一点补上难看得多。

    **不原地改 _load 返回的对象**:它是按 mtime 缓存的共享对象,原地写会把
    派生字段渗进别的读取方,而那些读取方要的是库里的原始值。
    """
    if _GEO is None:
        return geo
    out = {}
    for ip, g in geo.items():
        if not isinstance(g, dict) or not (g.get("isp_short") or g.get("isp")):
            out[ip] = g
            continue
        d = dict(g)
        d["isp_short"] = _GEO.clean_org(g.get("isp_short") or g.get("isp"))
        out[ip] = d
    return out


# ---- 合并视图:GET /admin/connections/ ----
def connections_view():
    hist = _load("conn-history.json", {})
    geo = _geo_display(_load("geo-cache.json", {}))
    blocks = _load("ip-blocklist.json", {})
    traf = _load("ip-traffic.json", {})
    alerts = _load("alert-log.json", [])[:20]
    # 设备自报坐标。直接读同目录的文件,不 import panai_locfix ——
    # 这里只是读展示用的值,没必要把采集模块的依赖拉进画像模块。
    locfix = _load("loc-fix.json", {})
    # 未达标的尝试。**必须一起读**:少了它,"客户从没点过链接"和"客户点了
    # 但只拿到 ±800m"在面板上长得一模一样,而前者要催、后者要教他改授权档位。
    locatt = _load("loc-attempts.json", {})
    roster = _load_roster()
    online = online_ip_map()
    users = _server_users()
    # 台账补全:roster 有、但本地 xray 无的号(如只发到其他节点的设备号)也纳入,避免在面板"隐身"
    for _uid, _m in roster.items():
        if _uid not in users:
            users[_uid] = {"name": _m.get("name", _uid[:8]),
                           "role": _m.get("role", ""), "comment": _m.get("comment", "")}

    def enrich(ip):
        return {"traffic": traf.get(ip), "blocked": ip in blocks, "block": blocks.get(ip),
                "own_node": ip in _own_node_ips()}

    out = []
    for uid, su in users.items():
        if excluded_from_panel_statistics(roster.get(uid) or su):
            continue
        h = hist.get(uid, {"ips": {}, "clients": {}})
        on = online.get(uid, {"nodes": [], "ips": {}})
        # IP→客户端/系统 映射(同一 IP 配最近一次抓订阅的客户端)
        ip2client = {}
        for c in sorted(h.get("clients", {}).values(), key=lambda c: c.get("last") or 0):
            if c.get("kind") != "client":
                continue
            for ip in c.get("ips", []):
                ip2client[ip] = {"app": c.get("app"), "os": c.get("os"),
                                 "version": c.get("version")}
        cur = []
        for ip, info in on.get("ips", {}).items():
            cur.append({"ip": ip, "node": info.get("node"), "last": info.get("last"),
                        "geo": geo.get(ip), "client": ip2client.get(ip), **enrich(ip)})
        cur.sort(key=lambda x: x.get("last") or 0, reverse=True)
        hips = []
        for ip, rec in h.get("ips", {}).items():
            hips.append({"ip": ip, "first": rec.get("first"), "last": rec.get("last"),
                         "count": rec.get("count", 0), "nodes": rec.get("nodes", []),
                         "src": rec.get("src", []), "geo": geo.get(ip),
                         "client": ip2client.get(ip),
                         "online": ip in on.get("ips", {}), **enrich(ip)})
        hips.sort(key=lambda x: x.get("last") or 0, reverse=True)
        clients = sorted(h.get("clients", {}).values(),
                         key=lambda c: c.get("last") or 0, reverse=True)
        real_clients = [c for c in clients if c.get("kind") == "client"]
        ipset = set(h.get("ips", {}).keys()) | set(on.get("ips", {}).keys())
        rmeta = roster.get(uid, {})
        out.append({
            "uuid": uid, "name": su["name"], "role": su["role"], "comment": su["comment"],
            "owner": rmeta.get("owner", ""),           # 归属人(空=未分组)
            "device": rmeta.get("device", ""),         # 设备标签
            "kind": rmeta.get("kind", "shared"),       # device / shared(旧共用号)
            "online": bool(on.get("ips")) or bool(on.get("nodes")),
            "online_count": len(on.get("ips", {})),
            "online_nodes": on.get("nodes", []),
            "enable": rmeta.get("enable", True),
            "max_ips": int(rmeta.get("max_ips") or 0),
            "current": cur,
            "history": hips,
            "clients": clients,
            "ip_total": len(ipset),
            "device_count": len({(c.get("app"), c.get("os")) for c in real_clients}),
            # 设备自报的真实坐标(GNSS 签到)。与 geo 是**两个来源**,不能混:
            # geo 是 IP 反查(城市级 ±5~50km),loc_fix 是设备自己报的(可到 ±10m)。
            # 没签到过就是 None —— 不用 geo 顶替,那会把城市级伪装成米级。
            "loc_fix": locfix.get(uid),
            "loc_attempt": locatt.get(uid),
        })
    out.sort(key=lambda u: (not u["online"], -u["ip_total"]))
    return {
        "generated": int(time.time()),
        "users": out,
        "blocks": blocks,
        "alerts": alerts,
        "unavailable": {
            "mac": "VPN 服务端无法获取客户端 MAC：MAC 是二层(链路层)地址，过任一路由即被改写，永不随公网流量到达远端 VPS。",
            "device_model": "VLESS/Reality 协议不传输设备型号；仅当客户端 UA 显式携带时才有(多数不带)。",
            "os_version": "协议不传输系统精确版本；仅能从订阅 User-Agent 推断系统【家族】(Windows/iOS/Android…)，版本号多数客户端不提供。",
            "note": "以上为物理/协议限制，非配置缺失。已尽采真实可得项:实时在线 IP、历史连接 IP、归属地/ISP、客户端软件、系统家族。",
        },
    }


# ---- 流量报表:长期累计 + 按日 + 按用户/按IP(GET /admin/traffic_report/)----
def traffic_report(days=14):
    total = _load("ip-traffic-total.json", {})
    daily = _load("ip-traffic-daily.json", {})
    geo = _load("geo-cache.json", {})
    hist = _load("conn-history.json", {})
    users = _server_users()
    roster = _load_roster()
    users = {uid: user for uid, user in users.items()
             if not excluded_from_panel_statistics(roster.get(uid) or user)}
    ip2u = {}
    for uid, h in hist.items():
        for ip in (h.get("ips", {}) or {}):
            ip2u.setdefault(ip, set()).add(uid)
    excluded_ids = {uid for uid, meta in roster.items()
                    if excluded_from_panel_statistics(meta)}
    # 只能扣除明确仅属于排除账号的 IP；共享或未知归属不能冒充可拆分流量。
    excluded_ips = {ip for ip, owners in ip2u.items()
                    if owners and owners <= excluded_ids}
    total = {ip: value for ip, value in total.items() if ip not in excluded_ips}
    daily = {date: {ip: value for ip, value in values.items() if ip not in excluded_ips}
             for date, values in daily.items()}
    per_user = {uid: {"uuid": uid, "name": su["name"], "up": 0, "down": 0, "ips": 0}
                for uid, su in users.items()}
    top_ips = []
    for ip, t in total.items():
        owners = [users[u]["name"] for u in ip2u.get(ip, ()) if u in users]
        top_ips.append({"ip": ip, "up": t.get("up", 0), "down": t.get("down", 0),
                        "geo": geo.get(ip), "first": t.get("first"), "last": t.get("last"),
                        "users": owners})
        for u in ip2u.get(ip, ()):
            if u in per_user:
                per_user[u]["up"] += t.get("up", 0)
                per_user[u]["down"] += t.get("down", 0)
                per_user[u]["ips"] += 1
    top_ips.sort(key=lambda x: -(x["up"] + x["down"]))
    dates = sorted(daily.keys())[-int(days):]
    series = [{"date": d,
               "up": sum(v.get("up", 0) for v in daily[d].values()),
               "down": sum(v.get("down", 0) for v in daily[d].values())} for d in dates]
    return {"generated": int(time.time()),
            "per_user": sorted(per_user.values(), key=lambda x: -(x["up"] + x["down"])),
            "top_ips": top_ips[:60], "daily": series,
            "grand": {"up": sum(t.get("up", 0) for t in total.values()),
                      "down": sum(t.get("down", 0) for t in total.values()),
                      "ips": len(total)}}


# ---- 一次性历史回填(已轮转的 nginx 日志 .1 / .gz)----
def _read_rotated_nginx(node):
    path = CFG["nginx_access_log"]
    if node.get("local"):
        texts = []
        p1 = path + ".1"
        try:
            if os.path.exists(p1):
                texts.append(open(p1, encoding="utf-8", errors="ignore").read())
        except Exception:
            pass
        for gz in sorted(glob.glob(path + ".*.gz")):
            try:
                texts.append(gzip.open(gz, "rt", encoding="utf-8", errors="ignore").read())
            except Exception:
                pass
        return "\n".join(texts)
    key = CFG.get("node_ssh_key", "/root/.ssh/id_ed25519")
    cmd = f"cat {path}.1 2>/dev/null; zcat {path}.*.gz 2>/dev/null"
    try:
        r = subprocess.run(
            ["ssh", "-i", key, "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=8",
             "-o", "BatchMode=yes", f"root@{node['address']}", cmd],
            capture_output=True, timeout=30)
        return r.stdout.decode("utf-8", "ignore")
    except Exception:
        return ""


@_state.atomic
def backfill_once():
    marker = _p("conn-backfill.done")
    if _state.enabled():
        offsets=_load('conn-offsets.json',{})
        if offsets.get('_backfill_done'):return
        if marker.exists():
            offsets['_backfill_done']=int(time.time());_save('conn-offsets.json',offsets);return
    if marker.exists():
        return
    with _LOCK:
        hist = _load("conn-history.json", {})
    submap = _subid_map()
    for n in _nodes():
        try:
            txt = _read_rotated_nginx(n)
            if txt:
                _ingest_nginx(txt, submap, hist, _node_code(n))
        except Exception:
            pass
    with _LOCK:
        _purge_no_record(hist, {}, {})
        _save("conn-history.json", hist)
    if _state.enabled():
        offsets=_load('conn-offsets.json',{});offsets['_backfill_done']=int(time.time())
        _save('conn-offsets.json',offsets)
    else:
        try:marker.write_text(str(int(time.time())))
        except Exception:pass


# ---- 后台采集线程 ----
def _loop():
    next_rejoin_poll=0
    try:
        backfill_once()
    except _state.StateBlocked:
        pass
    except Exception:
        pass
    while True:
        try:
            backend=_state.get_backend()
            if backend is not None and backend.pending.exists():backend.reconcile()
            if backend is not None:
                import panai_locfix
                panai_locfix.init(CFG)
                panai_locfix.purge_expired()
            if backend is not None and time.monotonic()>=next_rejoin_poll:
                next_rejoin_poll=time.monotonic()+300
                backend.poll_rejoins()
            collect_once()
            if backend is not None:
                import panai_alert,panai_ha_notifications
                panai_ha_notifications.deliver_pending(panai_alert)
        except _state.StateBlocked:
            pass  # Preserve original pending identities; next round only reconciles receipts.
        except Exception:
            pass
        time.sleep(int(CFG.get("conn_collect_interval", 25)))


def start_collector():
    global _STARTED
    if _STARTED:
        return
    _STARTED = True
    t = threading.Thread(target=_loop, daemon=True)
    t.start()
