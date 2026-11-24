#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2021 PanAI
# PanAI-FreeVPN 异常告警引擎。检测 → 去重/冷却 → 多渠道推送(飞书App / 企业微信webhook)+ 落库。
# 触发(用户全选):多国IP同现 / 在线IP超阈值 / 出现全新IP / 异地登陆 / 每次自动封。
# 渠道配置在 /etc/panai-panel/config.json 的 "alerts" 块;缺凭证则只落库+面板红条,不报错。
# 诚实:个人微信无官方推送 API,这里"微信"=企业微信群机器人 webhook(官方可行)。
import json
import hashlib
import re
import math
import os
import time
import urllib.request
from pathlib import Path
import panai_ha_state as _state
import panai_safe

CFG = {}
_TOK = {"v": "", "exp": 0.0,'key':None}

TYPE_LABEL = {
    "multi_country": "🌍 多国IP同现", "over_limit": "🔢 在线IP超阈值",
    "new_ip": "🆕 出现全新IP", "impossible_travel": "✈️ 不可能旅行(异地)",
    "geo_anomaly": "✈️ 异地登陆", "auto_block": "🚫 自动封禁",
    "offsite_login": "🛂 异地登录(受监控账号)",
    "network_violation": "🚧 非授权网络登录",
    "account_ban": "⛔ 账号封停",
}

# 限速档次的对外文案。速率是 panai_admin 的事实源,这里只借来写字 ——
# 两边各写一遍字面量,就一定会出现"消息说 100KB、内核跑 1MB"的那天。
try:
    import importlib.util as _iu
    _spec = _iu.spec_from_file_location("_padm", "/opt/panai-panel/panai_admin.py")
    _padm = _iu.module_from_spec(_spec)
    _spec.loader.exec_module(_padm)
    _RATE_SOFT_TEXT = _padm.RATE_SOFT.replace("mbytes/second", "MB/s") \
                                     .replace("kbytes/second", "KB/s")
    _RATE_HARD_TEXT = _padm.RATE_HARD.replace("mbytes/second", "MB/s") \
                                     .replace("kbytes/second", "KB/s")
except Exception:                      # 开发机上取不到就退回字面量,不让告警模块起不来
    _RATE_SOFT_TEXT, _RATE_HARD_TEXT = "1 MB/s", "10 KB/s"

SEV_RANK = {"low": 0, "medium": 1, "high": 2}
SEV_LABEL = {"high": "🔴高危", "medium": "🟠中", "low": "🟡低"}

# 面板可调默认值;config.json alerts 覆盖默认,alert-settings.json(面板写)再覆盖。
DEFAULTS = {
    "enabled": True, "exempt_accounts": [], "ip_threshold": 3, "cooldown_sec": 21600,
    "impossible_speed_kmh": 1000,  # 超过商用客机巡航(~900)才算"不可能旅行"
    "impossible_min_km": 300,       # 两地至少相距这么远才判断(避免同城 IP 抖动)
    "types": {"multi_country": True, "over_limit": True, "new_ip": True,
              "impossible_travel": True, "auto_block": True,
              "sub_leak": True, "offsite_login": True, "network_violation": True,
              "account_ban": True},
    "high_at_all": False,           # 高危告警是否 @所有人(飞书/企业微信)
    "severity": {"impossible_travel": "high", "multi_country": "high",
                 "over_limit": "medium", "auto_block": "medium", "new_ip": "low",
                 "sub_leak": "high", "offsite_login": "high",
                 "network_violation": "high", "account_ban": "high"},
    # 多群/分级路由(可选,不配则合成单飞书主群);每条 {channel, chat_id|webhook, min_severity, at:[open_id|"all"]}
    "routes": [],
    # 封号通知的**额外**收件人:群 chat_id 与私聊 open_id。
    # 刻意不走 routes —— 一旦 routes 有了显式条目,_routes() 就不再合成主群路由,
    # 会把其余所有告警的投递面一起改掉。这里只做"在既有路由之外再发一份"。
    "ban_notify": {"chat_ids": [], "dm": []},
}


def init(cfg):
    global CFG
    CFG = cfg
    CFG.setdefault("roster", "/etc/panai-panel/roster.json")


def _no_record_name(name):
    groups = CFG.get("no_traffic_record_groups") or []
    return name in CFG.get('no_record_names', []) or any((name or "").startswith(group) for group in groups)


def _dir():
    return Path(CFG.get("roster", "/etc/panai-panel/roster.json")).parent


def _load(n, d):
    if _state.enabled():return _state.load(n,d)
    try:
        return json.loads((_dir() / n).read_text(encoding="utf-8"))
    except Exception:
        return d


def _save(n, o):
    if _state.enabled():return _state.save(n,o)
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
            # network_watch / offsite_watch 必须按嵌套合并。整体覆盖的话,
            # 面板只写一个 action 就会把 patterns 与 require 冲掉 ——
            # 策略范围被清空,而界面上看不出任何异常。
            if k in ("types", "severity", "network_watch", "offsite_watch",
                     "ban_notify") and isinstance(v, dict):
                base = dict(a.get(k) or {})
                base.update(v)
                a[k] = base
            else:
                a[k] = v
    # 面板可调的三个键若两层都没有,用兜底值补齐 —— 让"没配置"有确定行为,
    # 而不是让下游各自猜 None 意味着什么。
    for w in ("network_watch", "offsite_watch"):
        if isinstance(a.get(w), dict):
            for k, v in WATCH_DEFAULTS.items():
                a[w].setdefault(k, v)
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
        # 作用范围与判据要可见,否则没人能复核"仅电信"究竟管着谁。
        # 只回配置本身,飞书 open_id 之类的收件人只回个数。
        "network_watch": _watch_view(a.get("network_watch")),
        "offsite_watch": _watch_view(a.get("offsite_watch")),
    }


def _watch_view(w):
    if not isinstance(w, dict):
        return None
    return {
        "patterns": list(w.get("patterns") or []),
        "groups": len(w.get("patterns") or []),
        "require": w.get("require"),
        "warn_if": w.get("warn_if"),
        "strikes": w.get("strikes"),
        "action": w.get("action"),
        "enabled": w.get("enabled", True),
        "at_count": len(w.get("at") or []),
        "dm_count": len(w.get("dm") or []),
    }


# 面板可改的只有这三项:抓到之后怎么处置、连续几次才处置、这条监控开不开。
# patterns(管哪些组)与 require(判据是什么)不在其中 —— 那是策略本身,
# 改它意味着改变"谁受约束",不该混在运营开关里。
# 覆盖层缺失时的兜底。取 alert 而不是 kick:配置丢失时应当退到
# "不影响任何人"的状态,而不是"开始断人" —— 安全默认的方向是少做,不是多做。
WATCH_DEFAULTS = {"action": "alert", "strikes": 3, "enabled": True}

WATCH_WRITABLE = ("action", "strikes", "enabled")


@_state.atomic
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
    for watch in ("network_watch", "offsite_watch"):
        v = body.get(watch)
        if not isinstance(v, dict):
            continue
        cur = dict(save.get(watch) or {})
        for k in WATCH_WRITABLE:
            if k not in v:
                continue
            if k == "action":
                if v[k] not in ("kick", "alert"):
                    raise ValueError(f"{watch}.action 只能是 kick 或 alert")
                cur[k] = v[k]
            elif k == "strikes":
                n = int(v[k])
                if not 1 <= n <= 20:
                    raise ValueError(f"{watch}.strikes 应在 1~20 之间")
                cur[k] = n
            else:
                cur[k] = bool(v[k])
        save[watch] = cur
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


# ---------- 封号通知 ----------
# 解封步骤写进消息正文本身。收到封号通知的人未必手边有文档,而"怎么解开"
# 恰恰是他此刻唯一需要知道的事。刻意不写 admin_key,只说去哪里取 ——
# 飞书消息会被转发,凭据一旦进了正文就等于公开了。
UNBAN_STEPS = (
    "【手动解封步骤】\n"
    "1. 面板 →「连接画像」看板 → 找到该账号 → 点「✅ 启用账号」\n"
    "2. 或在面板机上执行(KEY 取 /etc/panai-panel/config.json 的 admin_key,勿外传):\n"
    "   curl -X PATCH -H \"Hiddify-API-Key: $KEY\" -H \"Content-Type: application/json\" \\\n"
    "        -d '{\"enable\":true}' http://127.0.0.1:9009/admin/user/__UUID__/\n"
    "3. 启用后面板会自动把该账号重新下发四台节点。核验:\n"
    "   python3 ~/dev/PanAI-FreeVPN/scripts/selftest.py --only D\n"
    "4. 若疑似误封(例如宽带重拨导致旧会话残留),\n"
    "   顺手确认 panai_admin.ACTIVE_WINDOW 仍为 300 秒。"
)


def never_auto_disable(name):
    """该账号是否属于"永不自动封号"的组。

    判据与面板 update_user 的中心守卫同源(按 name 去掉 -NNN 后缀比组名),
    必须一致 —— 不一致的后果是通知说"已封号"而守卫其实拒绝了,
    收到消息的人会去解一个根本没被封的号,然后开始怀疑面板。
    """
    grp = re.sub(r"-\d+$", "", name or "")
    return grp in set(CFG.get("never_auto_disable_groups") or [])


def ban_event(uuid, name, reason, detail, ips):
    """构造一条封号告警。reason=并发超限/二次代理;detail=补充说明行。

    走的是与其它告警同一条 dispatch 管道(冷却、去重、落库都复用),
    额外之处只有两点:severity 固定 high,以及带上 ban_notify 的收件人。
    """
    a = _acfg()
    bn = a.get("ban_notify") or {}
    msg = (f"账号「{name}」已被系统封停\n"
           f"　原因:{reason}\n"
           f"{detail}"
           f"　影响:四台节点准入已一并移除,该账号全部设备立即断网\n\n"
           + UNBAN_STEPS.replace("__UUID__", uuid or "<uuid>"))
    e = _ev("account_ban", uuid, name, msg, list(ips or []), f"ban:{uuid}")
    e["chat_ids"] = list(bn.get("chat_ids") or [])
    e["dm"] = list(bn.get("dm") or [])
    return e



# ---------- 入网网络限制(受监控账号只准从指定网络登录) ----------
# 深圳各区在公开 geo 库里常被单列为"城市",一并视为深圳。
SHENZHEN_ALIASES = {
    "shenzhen", "xixiang", "baoan", "bao'an", "nanshan", "futian", "luohu",
    "yantian", "longgang", "longhua", "pingshan", "guangming", "dapeng", "shekou",
}


def _net_ok(g, rule):
    """geo 记录是否满足网络要求;数据不足一律判 True(无证据不处置)。"""
    if not g:
        return True
    cc = (g.get("cc") or "").upper()
    city = (g.get("city") or "").strip().lower()
    region = (g.get("region") or "").strip().lower()
    blob = ((g.get("isp") or "") + " " + (g.get("as") or "")).lower()
    if not (cc and (city or blob)):
        return True
    if rule.get("cc") and cc != rule["cc"].upper():
        return False
    if rule.get("region") and region and region != rule["region"].strip().lower():
        return False
    cities = {c.strip().lower() for c in (rule.get("cities") or [])}
    if cities and city and city not in cities and not any(c in blob for c in cities):
        return False
    kws = [k.lower() for k in (rule.get("isp_keywords") or [])]
    if kws and not any(k in blob for k in kws):
        return False
    return True


def _own_node_ips():
    """我方全部节点的公网 IP。来源 IP 命中即说明客户端已经过了一层我方节点。"""
    return {str(n.get("address")) for n in (CFG.get("nodes") or []) if n.get("address")}


@_state.atomic
def network_violations(online, geo, roster):
    """受监控账号的入网检查。

    返回 [{uuid,name,ip,geo,level,strikes,kick}],level:
        violation —— 不满足 require(网络非电信):计数到阈值即断线;
        warn      —— 满足 require 但不满足 warn_if(如不在深圳):只告警,永不断线。
    """
    a = _acfg()
    watch = a.get("network_watch") or {}
    patterns = watch.get("patterns") or []
    require = watch.get("require") or {}
    warn_if = watch.get("warn_if") or {}
    if not (patterns and (require or warn_if)
            and a.get("types", {}).get("network_violation", True)):
        return []
    strikes_need = int(watch.get("strikes", 3))
    state = _load("alert-state.json", {})
    strikes = state.setdefault("net_strikes", {})
    out = []
    live = set()
    for uuid, on in (online or {}).items():
        if _no_record_name((roster.get(uuid) or {}).get("name")):
            continue
        name = (roster.get(uuid, {}) or {}).get("name") or uuid[:8]
        if name in (a.get("exempt_accounts") or ()):   # 豁免账号:不做入网违规检查
            continue
        if not any(name.startswith(p) for p in patterns):
            continue
        for ip in (on.get("ips") or {}):
            g = geo.get(ip) or {}
            k = f"{uuid}:{ip}"
            if ip in _own_node_ips():          # 来源是我方节点 = 自代理信号
                live.add(k)
                strikes[k] = int(strikes.get(k, 0)) + 1
                # **只提示,不封号**(用户 2026-09-08 定)。
                #
                # 这个信号会被我方自己的流量触发,不只是账号方的转发。
                # 2026-08-25 就误封过一次:方案专用某号被判二次代理封停,
                # 4 小时后人工核实"触发源确认为运维排障流量误经我方
                # 节点自代理,非账号方二次代理",只能人工恢复。
                # 一个会把运维自己的排障流量算到用户头上的判据,不该有封号权。
                #
                # 真正的防护在内核:四台的 nft node4 集合按治理决令丢弃
                # 节点间 443 互访(实测两个方向都不通;2026-09-23 起 LAX 因托管
                # arch-gpt.com 改由 nginx stream 层按 SNI 执行同一策略),经自有节点串联这条路
                # 本来就走不通。检测保留,是为了在那道防护失效时能被看见。
                out.append({"uuid": uuid, "name": name, "ip": ip, "geo": g,
                            "level": "violation", "chain": True, "strikes": strikes[k],
                            "disable": False, "kick": False})
                continue
            if require and not _net_ok(g, require):
                live.add(k)
                strikes[k] = int(strikes.get(k, 0)) + 1
                kind = _violation_kind(g, require)
                # 登录地点/线路一律**只提示,不处置**(用户 2026-09-07 定:
                # 所有账号允许全球网络登录,非深圳电信只通过飞书提示)。
                #
                # 处置开关仍然读 action,但默认是 alert —— 也就是说想恢复限速
                # 或断线,得显式把 action 改成 throttle / kick,而不是像从前那样
                # 由代码里写死的 `kind in ("外网登录","异地登录")` 决定。
                # 那一行是这条规则以前绕不过去的原因:面板把 action 调成 alert,
                # 外网登录照样被限速,因为那个分支根本不看 action。
                act = str(watch.get("action") or "alert").lower()
                # 「登录地点」与「账号跑在服务器上」是两件事,处置也分开配。
                #   action              —— 管地点(出境/异地/非电信),现行口径 alert
                #   server_source_action —— 管机房与第三方代理接入
                # 合成一个开关的后果:要么为了拦二次代理而把出差的人一起限速,
                # 要么为了让人全球能连而把架在服务器上的账号一并放行。
                if kind in ("机房接入", "第三方代理接入"):
                    act = str(watch.get("server_source_action") or "alert").lower()
                item = {"uuid": uuid, "name": name, "ip": ip, "geo": g,
                        "level": "violation", "strikes": strikes[k], "kind": kind,
                        "throttle": (act == "throttle"),
                        "kick": (act == "kick" and strikes[k] >= strikes_need)}
                if act == "ban" and kind in ("机房接入", "第三方代理接入"):
                    # 封号仍要过面板的中心守卫(auto=true 对不限制组一律拒绝),
                    # 所以这里只表达意图,落地与否由那道守卫决定。
                    item["disable"] = True
                out.append(item)
                continue
            strikes.pop(k, None)
            if warn_if and not _net_ok(g, warn_if):
                out.append({"uuid": uuid, "name": name, "ip": ip, "geo": g,
                            "level": "warn", "strikes": 0, "kick": False})
    for k in [k for k in strikes if k not in live]:
        strikes.pop(k, None)
    state["net_strikes"] = strikes
    _save("alert-state.json", state)
    return out



# 三大运营商:判断这个 IP 是不是消费级网络。不在其中的多为机房、云主机、
# VPN 出口 —— 那意味着账号跑在服务器上,而不是在人手里。
_BIG3 = ("chinanet", "china telecom", "chinatelecom", "unicom", "chinaunicom",
         "china169", "cncgroup", "china mobile", "chinamobile", "cmnet",
         "china tietong", "chinatietong")


def _violation_kind(g, require):
    """按严重性归类,一条只归最先命中的那一类。

    网络类型优先用 panai_geo 算好的 net_type,而不是在这里重新用关键词猜。
    两处各判一遍必然漂移:geo 那边把腾讯云判成 datacenter,这边靠
    `_BIG3` 关键词却可能因为机构名里没有运营商字样而落进"外网登录",
    或者反过来 —— 同一个 IP,画像页和告警说的不是一回事。
    net_type 缺失(老缓存)时才回退到关键词,保证升级不丢判定。
    """
    nt = g.get("net_type")
    # 机房 / 第三方代理 = **账号跑在服务器上,不在人手里**。
    # 这不是"登录地点"问题,与"所有账号允许全球网络登录"的决令不冲突 ——
    # 那条说的是人在哪都可以连,不是"账号可以架在服务器上对外转发"。
    # 两者混为一谈的后果:要么把出差的人误伤,要么把二次代理放行。
    if nt == "proxy":
        return "第三方代理接入"
    if nt == "datacenter":
        return "机房接入"
    if nt == "carrier_idc":
        # 运营商 IDC 段同时装着云主机与企业专线,单凭它下不了"跑在服务器上"
        # 的结论 —— 实测公司自己的机房专线就在这类段里。只提示,继续按地点判。
        pass
    if nt in ("mobile", "broadband", "edu", "carrier_idc"):
        pass                       # 消费级网络,继续按地点判
    else:
        blob = ((g.get("isp") or "") + " " + (g.get("as") or "")).lower()
        if blob and not any(k in blob for k in _BIG3):
            return "外网登录"
    cc = (g.get("cc") or "").upper()
    if require.get("cc") and cc and cc != require["cc"].upper():
        return "出境登录"
    if require.get("region") and (g.get("region") or "") != require["region"]:
        return "异地登录"
    return "非电信网络"



def _device_context(uuid, roster, online=None):
    """把该账号能查到的设备与登记信息拼成一行。

    客户端与系统取自订阅拉取时的 User-Agent —— VLESS 连接本身不携带任何
    设备标识,所以这是唯一能知道"对方用什么"的途径。它反映的是最近一次
    取订阅的设备,不保证就是此刻在连的那台,措辞上要如实说明。
    """
    bits = []
    meta = (roster or {}).get(uuid) or {}
    owner = (meta.get("owner") or "").strip()
    dev = (meta.get("device") or "").strip()
    if owner and owner != re.sub(r"-\d+$", "", meta.get("name") or ""):
        bits.append(f"登记持有人 {owner}")
    if dev:
        bits.append(f"登记设备 {dev}")
    else:
        bits.append("名册未登记设备")

    try:
        ev = (_load("sub-audit.json", {}).get("events") or [])
        mine = [e for e in ev if e.get("uuid") == uuid]
        if mine:
            last = mine[-1]
            when = time.strftime("%m-%d %H:%M", time.localtime(last.get("ts") or 0))
            app = last.get("app") or last.get("ua") or "未知客户端"
            av = last.get("app_version")
            osn = last.get("os") or "系统未知"
            ov = last.get("os_version")
            # 系统版本只有浏览器类 UA 才带;V2RayTun/v2rayN 等客户端 UA 形如
            # "v2raytun/windows",天然没有版本号,缺失属正常,不在告警里注释。
            bits.append(
                f"最近取订阅 {app}{'/' + av if av else ''}"
                f" · {osn}{' ' + ov if ov else ''}({when})")
            apps = sorted({e.get("app") for e in mine if e.get("app")})
            oss = sorted({e.get("os") for e in mine if e.get("os")})
            if len(apps) > 1 or len(oss) > 1:
                bits.append(f"该号历史用过 {'/'.join(apps)} · {'/'.join(oss)}")
    except Exception:
        pass

    if online:
        ips = list((online.get(uuid) or {}).get("ips") or {})
        if len(ips) > 1:
            bits.append(f"同时在线 {len(ips)} 个 IP:{'、'.join(ips[:4])}")
    return "；".join(bits)


def _net_name(g):
    """具体是什么网络。不再只说"非电信" —— 收告警的人需要知道是联通、移动,
    还是某家云厂商的机房。"""
    isp = (g.get("isp") or "").strip()
    asn = (g.get("as") or "").strip()
    blob = (isp + " " + asn).lower()
    for key, cn in (("chinanet", "中国电信"), ("chinatelecom", "中国电信"),
                    ("china telecom", "中国电信"),
                    ("unicom", "中国联通"), ("china169", "中国联通"),
                    ("cncgroup", "中国联通"),
                    ("cmnet", "中国移动"), ("chinamobile", "中国移动"),
                    ("china mobile", "中国移动"),
                    ("tietong", "中国铁通")):
        if key in blob:
            return f"{cn}({asn.split()[0] if asn else '?'})"
    return f"{isp or '未知运营商'}({asn.split()[0] if asn else '?'})"


def network_events(violations, roster=None, online=None):
    """把入网检查结果转成告警事件(自带 @ 与私发名单),交给 dispatch 投递。"""
    watch = _acfg().get("network_watch") or {}
    at = list(watch.get("at") or [])
    dm = list(watch.get("dm") or [])
    evs = []
    for v in violations:
        g = v["geo"] or {}
        where = "、".join(x for x in (g.get("country") or g.get("cc"),
                                     g.get("region"), g.get("city")) if x) or "未知归属"
        net = _net_name(g)
        ctx = _device_context(v.get("uuid"), roster, online)
        if v.get("chain"):
            # 二次代理是本项目唯一由"位置类"判据触发封号的情形 ——
            # 登录地点一律只提示,但把服务再转发出去是另一回事。
            # 注意不要在这里写"影响" —— ban_event 自己会写一行"影响:四台准入已移除"。
            # 两处各写一行,正文里就会出现两个"影响",读的人会以为漏了什么。
            base = (f"账号「{v['name']}」二次代理\n"
                    f"　来源:{v['ip']} —— 这是我方节点地址,说明该设备先连了一层节点再接入\n"
                    f"　设备:{ctx}\n"
                    f"　后果:审计链断裂、同一份流量在两个节点各计一次\n")
            # 自代理一律只提示。这个信号会被我方自己的运维流量触发 ——
            # 2026-08-25 真的因此误封过一个账号,4 小时后才人工核实并恢复。
            e = _ev("network_violation", v["uuid"], v["name"],
                    base + "　处置:仅提示,不封号 —— 该信号会被我方自身流量触发"
                           "(2026-08-25 曾误封一次);真正的阻断在节点内核的"
                           "node4 集合(LAX 为 nginx stream 层按 SNI 拦),节点间 443 互访已被丢弃。\n"
                           "　请人工核实:是账号方转发,还是我方运维流量经节点自代理。",
                    [v["ip"]], f"chain:{v['ip']}")
            e["at"] = at
            e["dm"] = sorted(set(list(e.get("dm") or []) + dm))
            evs.append(e)
            continue
        if v.get("level") == "warn":
            msg = (f"账号「{v['name']}」在非常用地点登录\n"
                   f"　网络:{net}(合规)\n"
                   f"　地址:{v['ip']} · {where}\n"
                   f"　设备:{ctx}\n"
                   f"　处置:仅提示,不断线")
            key = f"netwarn:{v['ip']}"
        else:
            kind = v.get("kind") or "非授权网络"
            if v.get("disable") and not never_auto_disable(v["name"]):
                # 机房/第三方代理接入且配置为封号。与二次代理走同一条通知模板,
                # 收到的人需要的信息完全一样(尤其是解封步骤)。
                e = ban_event(v["uuid"], v["name"], kind,
                              f"　网络:{net}\n　地址:{v['ip']} · {where}\n"
                              f"　设备:{ctx}\n", [v["ip"]])
                e["at"] = at
                e["dm"] = sorted(set(list(e.get("dm") or []) + dm))
                evs.append(e)
                continue
            if v.get("throttle"):
                act = f",已限速至 {_RATE_SOFT_TEXT}(不断线)"
            elif v.get("kick"):
                act = ",已断开该账号连接"
            elif v.get("disable"):
                act = ",该组由中心守卫豁免自动停用,仅告警;如需停用请在面板手工操作"
            else:
                act = ",仅提示不处置(全球网络均允许登录)"
            msg = (f"账号「{v['name']}」{kind}\n"
                   f"　网络:{net}\n"
                   f"　地址:{v['ip']} · {where}\n"
                   f"　设备:{ctx}\n"
                   f"　处置:第 {v['strikes']} 次{act}")
            key = f"net:{v['ip']}"
        e = _ev("network_violation", v["uuid"], v["name"], msg, [v["ip"]], key)
        if (v.get("kind") in ("非电信网络", "出境登录", "异地登录")
                and never_auto_disable(v["name"])
                and bool(g.get("isp"))
                and not _net_ok(g, {"isp_keywords": ["chinanet", "china telecom", "chinatelecom"]})
                and not any(v.get(flag) for flag in ("disable", "kick", "throttle"))):
            e["network_notice"] = True
        e["at"] = at
        e["dm"] = dm
        evs.append(e)
    return evs

# ---------- 检测 ----------
@_state.atomic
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
        if _no_record_name((roster.get(uuid) or {}).get("name")):
            continue
        ipmap = on.get("ips", {}) or {}
        ips = list(ipmap.keys())
        if not ips:
            continue
        name = (roster.get(uuid, {}) or {}).get("name") or uuid[:8]
        if name in (a.get("exempt_accounts") or ()):   # 豁免账号:不做登录地点/IP违规检测与统计
            continue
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
        # 异地登录:受监控账号出现"非常驻国家"的登录即报,并 @ 指定负责人
        watch = a.get("offsite_watch") or {}
        patterns = watch.get("patterns") or []
        if T.get("offsite_login", True) and patterns and any(name.startswith(p) for p in patterns):
            home = _home_country(uuid, history, geo)
            if home:
                for cc, cips in countries.items():
                    if cc == home:
                        continue
                    ev = _ev("offsite_login", uuid, name,
                             f"账号「{name}」在非常驻地登录:{cc}(常驻 {home}),IP " + "、".join(cips[:3]),
                             cips, f"offsite:{cc}")
                    ev["at"] = list(watch.get("at") or [])
                    ev["dm"] = list(watch.get("dm") or watch.get("at") or [])
                    events.append(ev)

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
            #
            # 但**只对位置可信的 IP 做**。移动蜂窝是运营商级 NAT,出口 IP 对应
            # 省级网关而不是任何一个基站:同一个人不动地方,一分钟内也能从
            # 深圳"跳"到南京。2026-09-07 主群里那条"1 分钟内从 China 到
            # China·Nanjing、相距 1154km、折合时速 69291km/h"就是这么来的 ——
            # 人没动,动的是 NAT 出口。这类告警多了,真的异地共用反而没人看。
            # 机房/云主机同理:位置是机房所在地,与使用者无关。
            geo_ok = g.get("geo_reliable")
            if geo_ok is None:            # 老缓存没有这个字段,退回原行为,不静默丢告警
                geo_ok = True
            if T.get("impossible_travel", True) and geo_ok \
                    and lat is not None and lon is not None:
                prev = lastloc.get(uuid)
                if prev and prev.get("lat") is not None and prev.get("ip") != ip \
                        and prev.get("geo_reliable", True):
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
                    lastloc[uuid] = {"ip": ip, "lat": lat, "lon": lon, "cc": cc,
                                     "ts": ipts, "geo_reliable": geo_ok}
        seen[uuid] = sorted(known | set(ips))
    if T.get("auto_block", True):
        for ip in (auto_blocked or []):
            events.append(_ev("auto_block", "", "",
                              f"自动封禁 IP {ip}(超过账号最大并发 IP 数)", [ip], "auto:" + ip))
    _save("alert-state.json", state)
    return events


# ---------- 去重/冷却 + 分发 + 落库 ----------
@_state.atomic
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
        if _no_record_name(e.get("name")):
            continue
        sig = f"{e['type']}:{e['uuid']}:{e['key']}"
        if now - int(fired.get(sig, 0)) < cooldown:
            continue
        fired[sig] = now
        notice = (e["type"] == "network_violation" and e.get("network_notice") is True
                  and never_auto_disable(e.get("name")))
        e["label"] = "🌐 非电信网络登录提示" if notice else TYPE_LABEL.get(e["type"], e["type"])
        e["severity"] = "low" if notice else _severity(e["type"])
        if _state.enabled():
            import panai_ha_notifications
            e['channels']=[];panai_ha_notifications.queue(__import__(__name__),e)
        else:e["channels"] = _push_event(e)
        log.insert(0, e)
        sent += 1
    state["fired"] = {k: v for k, v in fired.items() if now - v < cooldown * 4}
    _save("alert-state.json", state)
    _save("alert-log.json", log[:200])
    return sent


@_state.atomic
def tick(online, history, geo, roster, auto_blocked=None):
    if not _acfg().get("enabled", True):
        return 0
    try:
        return dispatch(detect(online, history, geo, roster, auto_blocked))
    except Exception:
        return 0


# ---------- 渠道:飞书 App + 企业微信 webhook(stdlib) ----------
def _http_json(url, payload, headers=None, timeout=10):
    # 飞书与企业微信都从这里出去。处置已关时不发任何请求;调用方把它当成
    # 一次普通的发送失败,事件照常写进本地告警日志。
    if panai_safe.off():panai_safe.refuse('external notification')
    data = json.dumps(payload).encode()
    h = {"Content-Type": "application/json"}
    h.update(headers or {})
    req = urllib.request.Request(url, data=data, headers=h)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8", "ignore"))


def _feishu_token(f):
    now = time.time()
    key=hashlib.sha256(json.dumps({field:f.get(field) for field in ('base','app_id','app_secret')},sort_keys=True).encode()).hexdigest()
    if _TOK["v"] and now < _TOK["exp"] and _TOK.get('key')==key:
        return _TOK["v"]
    base = f.get("base", "https://open.feishu.cn")
    try:
        r = _http_json(base + "/open-apis/auth/v3/tenant_access_token/internal",
                       {"app_id": f.get("app_id"), "app_secret": f.get("app_secret")})
        tok = r.get("tenant_access_token")
        if tok:
            _TOK["v"] = tok
            _TOK['key']=key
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

def _send_feishu_dm(e, open_id):
    """私发给个人(receive_id_type=open_id)。与群发共用应用凭据。"""
    f = _acfg().get("feishu") or {}
    if not (f.get("app_id") and f.get("app_secret") and open_id):
        return False
    tok = _feishu_token(f)
    if not tok:
        return False
    base = f.get("base", "https://open.feishu.cn")
    try:
        r = _http_json(
            base + "/open-apis/im/v1/messages?receive_id_type=open_id",
            {"receive_id": open_id, "msg_type": "text",
             "content": json.dumps({"text": _msg_text(e)}, ensure_ascii=False)},
            headers={"Authorization": "Bearer " + tok})
        ok = r.get("code") == 0
        cid = (r.get("data") or {}).get("chat_id") if ok else None
        if cid:
            _remember_p2p(open_id, cid)
        return ok
    except Exception:
        return False


P2P_CACHE = "feishu-p2p.json"


def _remember_p2p(open_id, chat_id):
    """记住 open_id ↔ 私聊会话 chat_id。

    飞书私聊也有 oc_ 开头的 chat_id。配置里把管理员的私聊当"主群"填进
    feishu.chat_id 时,路由与 dm 会把同一条告警往同一个会话发两遍 ——
    2026-09-22 16:11:06 实测两条一字不差,一条带 @ 一条不带。
    open_id→私聊 chat_id 没有查询接口,只能从发送回执 data.chat_id 里学。
    """
    cache = _load(P2P_CACHE, {})
    if cache.get(open_id) != chat_id:
        cache[open_id] = chat_id
        _save(P2P_CACHE, cache)


def _push_event(e):
    if _no_record_name(e.get("name")):
        return []
    a = _acfg()
    rank = SEV_RANK.get(e.get("severity", "medium"), 1)
    high_at_all = a.get("high_at_all")
    channels = []
    for rt in _routes():
        if rank < SEV_RANK.get(rt.get("min_severity", "low"), 0):
            continue
        at = list(rt.get("at") or [])
        for who in (e.get("at") or []):          # 事件自带的 @ 名单(如异地登录的负责人)
            if who not in at:
                at.append(who)
        if e.get("severity") == "high" and high_at_all and "all" not in at:
            at.append("all")
        if e.get("severity") != "high":
            at = []  # 只有高危才 @
        if rt.get("channel") == "feishu" and _send_feishu(e, rt.get("chat_id"), at):
            channels.append("feishu")
        elif rt.get("channel") == "wecom" and _send_wecom(e, rt.get("webhook"), at):
            channels.append("wecom")
    # 事件自带的额外群(目前只有封号通知用)。放在路由之外单独投,
    # 是为了不动 _routes() —— 那里一旦出现显式条目,主群路由就不再被合成,
    # 其余所有告警会跟着改变投递面。
    sent_chats = {rt.get("chat_id") for rt in _routes() if rt.get("chat_id")}
    for cid in (e.get("chat_ids") or []):
        if cid in sent_chats:
            continue                          # 已经由路由发过,别在同一个群发两遍
        if _send_feishu(e, cid, []):
            channels.append("feishu-group")
            sent_chats.add(cid)
    p2p = _load(P2P_CACHE, {})
    for who in (e.get("dm") or []):          # 关键告警同时私发本人,避免被群消息淹没
        if p2p.get(who) in sent_chats:
            channels.append("feishu-dm-dedup")   # 路由已经发进了这个人的私聊,不再发第二遍
            continue
        if _send_feishu_dm(e, who):
            channels.append("feishu-dm")
    return channels


# ---------- 给面板用:最近告警 ----------
def recent(n=20):
    return _load("alert-log.json", [])[:n]


# ---------- 自检:发一条测试告警(端点用) ----------
def _sample_device_line():
    """用最近一次取订阅的账号渲染一遍真实的"设备:"行。

    自检顺带证明 _device_context 在**线上进程**里的实际输出,不用等下一条
    真告警才知道文案改没改对(2026-09-22 去掉"不上报系统版本"括号时的需要)。
    """
    try:
        ev = (_load("sub-audit.json", {}).get("events") or [])
        if not ev:
            return ""
        roster = _state.load('roster.json',{}) if _state.enabled() else json.loads(Path(CFG.get("roster")).read_text(encoding="utf-8"))
        eligible=[event for event in ev if not _no_record_name((roster.get(event.get('uuid')) or {}).get('name'))]
        if not eligible:return ''
        u = eligible[-1].get("uuid") or ""
        name = (roster.get(u) or {}).get("name") or u[:8]
        return f"账号「{name}」→ {_device_context(u, roster)}"
    except Exception:
        return ""


@_state.atomic
def test_alert():
    """投递自检。**只私发管理员,不进任何群。**

    2026-09-07 我用真实群验过一次投递,三条自检消息落进了部门群与告警主群,
    只能逐条撤回。验证投递通不通是运维的事,不该占用同事的消息流 ——
    而且一条写着"这是测试"的高危红字,比不测更容易让人以后忽略真的告警。
    群路由只在**真事件**发生时才用。
    """
    a = _acfg()
    sample = _sample_device_line()
    e = _ev("new_ip", "", "自检", "🔔 Arch-GPT-VPN 告警投递自检(仅私发,未进任何群)"
            + (f"\n　设备行样例:{sample}" if sample else ""),
            [], "selftest")
    e["label"] = "🔔 自检"
    e["severity"] = "high"
    dm = list((a.get("ban_notify") or {}).get("dm") or [])
    for w in ("network_watch", "offsite_watch"):
        dm += list((a.get(w) or {}).get("dm") or [])
    if _state.enabled():
        import panai_ha_notifications
        count=panai_ha_notifications.private_test(e,dm)
        return {'queued':True,'queued_recipients':count,'sent_channels':[],
                'routes':len(_routes()),'feishu_configured':bool((a.get('feishu') or {}).get('app_secret')),
                'wecom_configured':bool(a.get('wecom_webhook'))}
    ch = []
    for who in dict.fromkeys(dm):
        if _send_feishu_dm(e, who):
            ch.append("feishu-dm")
    if not dm:
        ch.append("(未配置私发收件人,无处可发 —— 请先配 alerts.ban_notify.dm)")
    a = _acfg()
    return {"sent_channels": ch, "routes": len(_routes()),
            "feishu_configured": bool((a.get("feishu") or {}).get("app_secret")),
            "wecom_configured": bool(a.get("wecom_webhook"))}
