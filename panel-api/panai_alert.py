#!/usr/bin/env python3
# Arch-GPT-VPN 异常告警引擎。检测 → 去重/冷却 → 多渠道推送(飞书App / 企业微信webhook)+ 落库。
# 触发(用户全选):多国IP同现 / 在线IP超阈值 / 出现全新IP / 异地登陆 / 每次自动封。
# 渠道配置在 /etc/panai-panel/config.json 的 "alerts" 块;缺凭证则只落库+面板红条,不报错。
# 诚实:个人微信无官方推送 API,这里"微信"=企业微信群机器人 webhook(官方可行)。
import json
import math
import os
import time
import urllib.request
from pathlib import Path

CFG = {}
_TOK = {"v": "", "exp": 0.0}

TYPE_LABEL = {
    "multi_country": "🌍 多国IP同现", "over_limit": "🔢 在线IP超阈值",
    "new_ip": "🆕 出现全新IP", "impossible_travel": "✈️ 不可能旅行(异地)",
    "geo_anomaly": "✈️ 异地登陆", "auto_block": "🚫 自动封禁",
}

SEV_RANK = {"low": 0, "medium": 1, "high": 2}
SEV_LABEL = {"high": "🔴高危", "medium": "🟠中", "low": "🟡低"}

# 面板可调默认值;config.json alerts 覆盖默认,alert-settings.json(面板写)再覆盖。
DEFAULTS = {
    "enabled": True, "ip_threshold": 3, "cooldown_sec": 21600,
    "impossible_speed_kmh": 1000,  # 超过商用客机巡航(~900)才算"不可能旅行"
    "impossible_min_km": 300,       # 两地至少相距这么远才判断(避免同城 IP 抖动)
    "types": {"multi_country": True, "over_limit": True, "new_ip": True,
              "impossible_travel": True, "auto_block": True},
    "high_at_all": False,           # 高危告警是否 @所有人(飞书/企业微信)
    "severity": {"impossible_travel": "high", "multi_country": "high",
                 "over_limit": "medium", "auto_block": "medium", "new_ip": "low"},
    # 多群/分级路由(可选,不配则合成单飞书主群);每条 {channel, chat_id|webhook, min_severity, at:[open_id|"all"]}
    "routes": [],
}


def init(cfg):
    global CFG
    CFG = cfg
    CFG.setdefault("roster", "/etc/panai-panel/roster.json")


def _dir():
    return Path(CFG.get("roster", "/etc/panai-panel/roster.json")).parent


def _load(n, d):
    try:
        return json.loads((_dir() / n).read_text(encoding="utf-8"))
    except Exception:
        return d


def _save(n, o):
    try:
        d = _dir()
        d.mkdir(parents=True, exist_ok=True)
        t = d / (n + ".tmp")
        t.write_text(json.dumps(o, ensure_ascii=False), encoding="utf-8")
        os.replace(t, d / n)
    except Exception:
        pass


def _acfg():
    a = dict(DEFAULTS)
    a["types"] = dict(DEFAULTS["types"])
    a["severity"] = dict(DEFAULTS["severity"])
    for src in (CFG.get("alerts", {}) or {}, _load("alert-settings.json", {})):
        for k, v in src.items():
            if k in ("types", "severity") and isinstance(v, dict):
                a[k].update(v)
            else:
                a[k] = v
    return a


def _severity(typ):
    return _acfg().get("severity", {}).get(typ, "medium")


def get_settings():
    a = _acfg()
    return {k: a.get(k) for k in ("enabled", "ip_threshold", "cooldown_sec",
                                  "impossible_speed_kmh", "impossible_min_km",
                                  "types", "high_at_all", "severity")} | {
        "feishu_configured": bool((a.get("feishu") or {}).get("app_secret") and (a.get("feishu") or {}).get("chat_id")),
        "wecom_configured": bool(a.get("wecom_webhook")),
        "routes_count": len(a.get("routes") or []),
    }


def set_settings(body):
    save = _load("alert-settings.json", {})
    for k in ("enabled", "ip_threshold", "cooldown_sec", "impossible_speed_kmh",
              "impossible_min_km", "high_at_all"):
        if k in body:
            save[k] = body[k]
    for nested in ("types", "severity"):
        if isinstance(body.get(nested), dict):
            t = save.get(nested, {})
            t.update(body[nested])
            save[nested] = t
    _save("alert-settings.json", save)
    return get_settings()


# 路由:显式 routes 优先;否则用飞书主群(+可选企业微信)合成一条全等级路由。
def _routes():
    a = _acfg()
    routes = a.get("routes")
    if isinstance(routes, list) and routes:
        return routes
    r = []
    f = a.get("feishu") or {}
    if f.get("chat_id"):
        r.append({"channel": "feishu", "chat_id": f["chat_id"], "min_severity": "low", "at": []})
    if a.get("wecom_webhook"):
        r.append({"channel": "wecom", "webhook": a["wecom_webhook"], "min_severity": "low", "at": []})
    return r


def _haversine(lat1, lon1, lat2, lon2):
    try:
        r = 6371.0
        p1, p2 = math.radians(lat1), math.radians(lat2)
        dp = math.radians(lat2 - lat1)
        dl = math.radians(lon2 - lon1)
        x = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
        return 2 * r * math.asin(min(1.0, math.sqrt(x)))
    except Exception:
        return 0.0


# ---------- 账号常用国家(历史 IP 里出现最多的国家) ----------
def _home_country(uuid, history, geo):
    cnt = {}
    for ip in (history.get(uuid, {}) or {}).get("ips", {}):
        cc = (geo.get(ip) or {}).get("country")
        if cc:
            cnt[cc] = cnt.get(cc, 0) + 1
    return max(cnt, key=cnt.get) if cnt else None


def _ev(typ, uuid, name, msg, ips, key):
    return {"type": typ, "uuid": uuid, "name": name, "msg": msg,
            "ips": ips, "key": key, "ts": int(time.time())}


# ---------- 检测 ----------
def detect(online, history, geo, roster, auto_blocked=None):
    a = _acfg()
    thr = int(a.get("ip_threshold", 3))
    T = a.get("types", {})
    max_speed = float(a.get("impossible_speed_kmh", 1000))
    min_km = float(a.get("impossible_min_km", 300))
    now = int(time.time())
    state = _load("alert-state.json", {})
    seen = state.setdefault("seen", {})
    lastloc = state.setdefault("lastloc", {})
    events = []
    for uuid, on in (online or {}).items():
        ipmap = on.get("ips", {}) or {}
        ips = list(ipmap.keys())
        if not ips:
            continue
        name = (roster.get(uuid, {}) or {}).get("name") or uuid[:8]
        ordered = sorted(ips, key=lambda ip: (ipmap[ip] or {}).get("last") or now)  # 按末次活动时间
        countries = {}
        for ip in ips:
            cc = (geo.get(ip) or {}).get("country")
            if cc:
                countries.setdefault(cc, []).append(ip)
        if T.get("multi_country", True) and len(countries) >= 2:
            events.append(_ev("multi_country", uuid, name,
                              f"账号「{name}」同时在 {len(countries)} 个国家/地区在线: " + "、".join(countries),
                              ips, "|".join(sorted(countries))))
        umx = int((roster.get(uuid, {}) or {}).get("max_ips") or 0) or thr
        if T.get("over_limit", True) and len(ips) > umx:
            events.append(_ev("over_limit", uuid, name,
                              f"账号「{name}」同时在线 {len(ips)} 个 IP(阈值 {umx})", ips, str(len(ips))))
        first_time = uuid not in seen   # 首次见此账号:用历史+在线做基线,不报"新IP"(否则启动即误报)
        known = set(seen.get(uuid, []))
        if first_time:
            known |= set((history.get(uuid, {}) or {}).get("ips", {}).keys())
        for ip in ordered:
            g = geo.get(ip) or {}
            cc, city, isp = g.get("country"), g.get("city"), g.get("isp")
            lat, lon = g.get("lat"), g.get("lon")
            ipts = int((ipmap[ip] or {}).get("last") or now)
            tail = f"({cc}{'·' + city if city else ''}{' / ' + isp if isp else ''})" if cc else ""
            if T.get("new_ip", True) and not first_time and ip not in known:
                events.append(_ev("new_ip", uuid, name,
                                  f"账号「{name}」出现全新 IP {ip} {tail}", [ip], ip))
            # 不可能旅行:与该账号上一处位置算距离÷时间=时速,超过飞机速度才报(正常出差不误报)
            if T.get("impossible_travel", True) and lat is not None and lon is not None:
                prev = lastloc.get(uuid)
                if prev and prev.get("lat") is not None and prev.get("ip") != ip:
                    dist = _haversine(prev["lat"], prev["lon"], lat, lon)
                    dt_h = max(60, ipts - int(prev.get("ts", ipts))) / 3600.0
                    speed = dist / dt_h
                    if dist >= min_km and speed > max_speed:
                        pcc = prev.get("cc") or "?"
                        events.append(_ev("impossible_travel", uuid, name,
                                          f"账号「{name}」疑似异地共用:{int(dt_h * 60)} 分钟内从 {pcc} 到 "
                                          f"{cc or '?'}{'·' + city if city else ''}(相距 {int(dist)}km,折合时速 {int(speed)}km/h,超过飞机)",
                                          [prev.get("ip"), ip], f"{pcc}->{cc}:{ip}"))
                if lat is not None:
                    lastloc[uuid] = {"ip": ip, "lat": lat, "lon": lon, "cc": cc, "ts": ipts}
        seen[uuid] = sorted(known | set(ips))
    if T.get("auto_block", True):
        for ip in (auto_blocked or []):
            events.append(_ev("auto_block", "", "",
                              f"自动封禁 IP {ip}(超过账号最大并发 IP 数)", [ip], "auto:" + ip))
    _save("alert-state.json", state)
    return events


# ---------- 去重/冷却 + 分发 + 落库 ----------
def dispatch(events):
    if not events:
        return 0
    a = _acfg()
    cooldown = int(a.get("cooldown_sec", 21600))
    state = _load("alert-state.json", {})
    fired = state.setdefault("fired", {})
    log = _load("alert-log.json", [])
    now = int(time.time())
    sent = 0
    for e in events:
        sig = f"{e['type']}:{e['uuid']}:{e['key']}"
        if now - int(fired.get(sig, 0)) < cooldown:
            continue
        fired[sig] = now
        e["label"] = TYPE_LABEL.get(e["type"], e["type"])
        e["severity"] = _severity(e["type"])
        e["channels"] = _push_event(e)
        log.insert(0, e)
        sent += 1
    state["fired"] = {k: v for k, v in fired.items() if now - v < cooldown * 4}
    _save("alert-state.json", state)
    _save("alert-log.json", log[:200])
    return sent


def tick(online, history, geo, roster, auto_blocked=None):
    if not _acfg().get("enabled", True):
        return 0
    try:
        return dispatch(detect(online, history, geo, roster, auto_blocked))
    except Exception:
        return 0


# ---------- 渠道:飞书 App + 企业微信 webhook(stdlib) ----------
def _http_json(url, payload, headers=None, timeout=10):
    data = json.dumps(payload).encode()
    h = {"Content-Type": "application/json"}
    h.update(headers or {})
    req = urllib.request.Request(url, data=data, headers=h)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8", "ignore"))


def _feishu_token(f):
    now = time.time()
    if _TOK["v"] and now < _TOK["exp"]:
        return _TOK["v"]
    base = f.get("base", "https://open.feishu.cn")
    try:
        r = _http_json(base + "/open-apis/auth/v3/tenant_access_token/internal",
                       {"app_id": f.get("app_id"), "app_secret": f.get("app_secret")})
        tok = r.get("tenant_access_token")
        if tok:
            _TOK["v"] = tok
            _TOK["exp"] = now + int(r.get("expire", 7000)) - 120
            return tok
    except Exception:
        pass
    return ""


def _msg_text(e):
    sev = SEV_LABEL.get(e.get("severity", ""), "")
    return (f"{sev} {e.get('label', '')} · Arch-GPT-VPN\n{e['msg']}\n"
            f"时间: {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(e['ts']))}")


def _send_feishu(e, chat_id, at):
    f = _acfg().get("feishu") or {}
    if not (f.get("app_secret") and f.get("app_id") and chat_id):
        return False
    tok = _feishu_token(f)
    if not tok:
        return False
    base = f.get("base", "https://open.feishu.cn")
    ats = "".join(f'<at user_id="{u}"></at>' for u in (at or []))
    text = (ats + " " if ats else "") + _msg_text(e)
    try:
        r = _http_json(
            base + "/open-apis/im/v1/messages?receive_id_type=chat_id",
            {"receive_id": chat_id, "msg_type": "text",
             "content": json.dumps({"text": text}, ensure_ascii=False)},
            headers={"Authorization": "Bearer " + tok})
        return r.get("code") == 0
    except Exception:
        return False


def _send_wecom(e, url, at):
    if not url:
        return False
    body = {"msgtype": "text", "text": {"content": _msg_text(e)}}
    if "all" in (at or []):
        body["text"]["mentioned_list"] = ["@all"]
    try:
        r = _http_json(url, body)
        return r.get("errcode") == 0
    except Exception:
        return False


# 按路由分发:只发严重度 ≥ 路由 min_severity 的;高危且(路由 at 或 high_at_all)则 @人。
def _push_event(e):
    a = _acfg()
    rank = SEV_RANK.get(e.get("severity", "medium"), 1)
    high_at_all = a.get("high_at_all")
    channels = []
    for rt in _routes():
        if rank < SEV_RANK.get(rt.get("min_severity", "low"), 0):
            continue
        at = list(rt.get("at") or [])
        if e.get("severity") == "high" and high_at_all and "all" not in at:
            at.append("all")
        if e.get("severity") != "high":
            at = []  # 只有高危才 @
        if rt.get("channel") == "feishu" and _send_feishu(e, rt.get("chat_id"), at):
            channels.append("feishu")
        elif rt.get("channel") == "wecom" and _send_wecom(e, rt.get("webhook"), at):
            channels.append("wecom")
    return channels


# ---------- 给面板用:最近告警 ----------
def recent(n=20):
    return _load("alert-log.json", [])[:n]


# ---------- 自检:发一条测试告警(端点用) ----------
def test_alert():
    e = _ev("new_ip", "", "测试", "🔔 这是一条 Arch-GPT-VPN 告警自检消息(走全部已配路由)", [], "selftest")
    e["label"] = "🔔 自检"
    e["severity"] = "high"   # 自检用高危,顺带验证 @人
    ch = _push_event(e)
    a = _acfg()
    return {"sent_channels": ch, "routes": len(_routes()),
            "feishu_configured": bool((a.get("feishu") or {}).get("app_secret")),
            "wecom_configured": bool(a.get("wecom_webhook"))}
