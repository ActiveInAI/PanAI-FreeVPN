#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2021 PanAI
"""设备自报的真实坐标(GNSS 签到)。

## 业务前提:客户遍布全球

账号持有者是**客户**,经常跨国出差,随时在换网络(酒店 WiFi、机场、
漫游、二次代理)。这正是「所有账号允许全球网络登录」这条决令的由来,
也决定了两件事:

1. **IP 反查对这类账号毫无参考价值。** 一个在东京出差的客户,IP 可能落在
   新加坡机房。panai_geo 的城市级 ±5~50km 在这里不是"精度不够",是"答案
   本身就是错的"。
2. **因此位置要么是米级真定位,要么就不该存在。** 存一个 ±3km 的坐标,
   面板上会出现一个看起来精确、实则连城市都可能错的点,比空着更糟。

所以本模块的核心不是"收集位置",而是 :data:`ACCEPT_MAX_M` 这道**硬门槛**:
**超过 ±50m 一律不入库**,只记一笔"未达标"并告诉客户怎么做才能达标。

## 为什么是网页而不是客户端

现役客户端是第三方 App(V2RayTun / Shadowrocket / v2rayNG …),我们不控制
它们;VLESS 协议里也没有位置字段。所以采集点只能是一个**客户主动打开的
网页** —— 浏览器的 Geolocation API 在手机上直接读 GNSS 芯片,室外
accuracy 常见 5~20m。GNSS 是全球星座(GPS/GLONASS/Galileo/北斗),
客户在哪个国家都一样能定到 ±50m 内,这一点不受出差影响。

代价必须说清楚,它们是设计的一部分,不是缺陷:

1. **是快照,不是持续跟踪。** 网页只在打开的那几十秒能定位。持续定位必须
   自研客户端 —— 现在没有。
2. **精度是设备自报,不可验证。** ``coords.accuracy`` 是浏览器说的,
   模拟定位 App 能伪造。所以它是「客户配合时真 50m」,不是「可信 50m」。
3. **必须客户本人主动授权。** 不点的就是没有。

## 达不到 50m 的三种成因,处置完全不同

不能合并成一句"定位失败" —— 客户在地球另一端,他没法猜我们要什么:

======================  ==================================================
``approximate`` ≥1km    系统只授予「大致位置」(iOS 14+/Android 12+ 的
                        approximate 档)。**再等多久都不会变好**,必须去
                        系统设置改成「精确位置」。这一条最常见也最容易被
                        误判成"信号差"而让客户白等。
``no_gnss`` >500m       走的是网络定位,压根没用卫星 —— 台式机/有线网络
                        的典型形态。要换手机。
``converging`` >50m     已经在用卫星但还没收敛。走到开阔处再等十几秒即可。
======================  ==================================================

## 这个字段绝不进处置判据

既有决令:**所有账号允许全球网络登录**(2026-09-07 定),位置本来就不是
处置依据;而这里的坐标还是**可伪造的自报值**。把它接进封号链等于给了
伪造者一个开关。:func:`assert_not_enforcement` 就是拦这件事的中心守卫,
仿 ``update_user`` 拦 ``auto=true`` 的做法。

## 最容易犯、这里专门拦住的那个错

浏览器在**没有 GPS 的台式机**上一样会返回坐标 —— 它走 WiFi/IP 定位,
accuracy 可能是 30000m。如果因为「这是从定位页面来的」就统一标成
「GNSS 50 米」,那正是本项目 CLAUDE.md 列的那类缺陷:**做了,但验的
不是那件事**。

所以来源标签**由 accuracy 反推,而不是由入口反推**;而且分级只用于
如实标注与提示,**入不入库单看 ACCEPT_MAX_M 这一条**。
"""

import json
import os
import re
import secrets
import time
from pathlib import Path
import panai_ha_state as _state

CFG = {}

# ── 精度门槛(米)───────────────────────────────────────────────────
# **ACCEPT_MAX_M 是硬门槛,不是标签。** 超过它的坐标一律不入库。
#
# 业务前提:客户遍布全球且经常出差,换国家、换网络是常态。对这种账号,
# IP 反查给出的位置毫无意义(酒店 WiFi / 漫游出口 / 二次代理),所以
# 位置要么是米级的真定位,要么就不该存在 —— 一个 ±3km 的坐标会被下游
# 当成"知道他在哪",而它连城市都可能是错的。宁可显示"未达标"。
ACCEPT_MAX_M = 50.0
# 分级仅用于**如实标注**已接受的坐标,以及告诉客户当前差多远。
SAT_MAX_M = 50.0
NET_MAX_M = 500.0
# 手机系统给的"大致位置"(iOS 14+ / Android 12+ 的 approximate location)
# 典型就是 1~3km。落在这一档说明**授权档位不对**,再等多久都收敛不到 50m ——
# 必须让客户去改授权,而不是让他对着页面干等。
APPROX_MIN_M = 1000.0

SRC_GNSS = "gnss"
SRC_WIFI = "wifi"
SRC_COARSE = "coarse"

# 授权链接有效期。**24 小时**:客户在全球各时区,链接多半经邮件/IM 送达,
# 收到时往往已经过去几小时。原来的 15 分钟对跨时区客户等于必然失效。
#
# 放长的代价要说清:这个 token 能让持有者**以该账号的名义提交一个位置**。
# 它不泄露任何已有数据,风险是**投毒**(别人替他报一个假位置)——
# 而自报坐标本来就不可验证,这个风险是这套方案固有的,不因 TTL 变化。
INVITE_TTL = 86400
# 坐标保留期。到期自动清,不留"忘了删"的历史包袱。
RETAIN_DAYS = 90
# 免鉴权端点的防滥用上限
MAX_BODY = 4096           # 上报体最大字节
RATE_WINDOW = 60          # 秒
RATE_MAX = 20             # 同一源 IP 每窗口最多几次

INVITES = "loc-invites.json"
FIXES = "loc-fix.json"
# 未达标的尝试单独记一笔。**不记的话,"客户从没点过"和"客户点了但只到
# ±800m"在面板上长得一模一样**,而这两件事的处置完全不同:前者要催,
# 后者要教他去室外/改授权档位。
ATTEMPTS = "loc-attempts.json"

UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}"
                     r"-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
TOKEN_RE = re.compile(r"^[0-9a-f]{32}$")

_RATE = {}


def init(cfg):
    global CFG
    CFG = cfg or {}


# ── 存储(与 roster 同目录,沿用 panai_conn 的原子写法)──────────────
def _store_dir():
    return Path(CFG.get("roster", "/etc/panai-panel/roster.json")).parent


def _load(name, default):
    if _state.enabled():return _state.load(name,default)
    try:
        return json.loads((_store_dir() / name).read_text(encoding="utf-8"))
    except Exception:
        return default


def _save(name, obj):
    if _state.enabled():return _state.save(name,obj)
    d = _store_dir()
    d.mkdir(parents=True, exist_ok=True)
    tmp = d / (name + ".tmp")
    tmp.write_text(json.dumps(obj, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, d / name)


# ── 中心守卫 ────────────────────────────────────────────────────────
class EnforcementRefused(Exception):
    """有人想拿自报坐标做处置判据。"""


def assert_not_enforcement(purpose):
    """自报坐标只能用于展示/审计。

    ``purpose`` 由调用方显式声明。任何与处置(封号/限速/断线)沾边的用途
    一律抛错 —— 决令是「所有账号允许全球网络登录」,而这个字段还可伪造。
    守卫写在这里而不是靠人记,因为靠人记的规则会在第二个调用点失效。
    """
    bad = ("ban", "block", "disable", "enable", "quota", "limit",
           "throttle", "kick", "封", "限速", "停用", "断线", "处置")
    p = str(purpose or "").lower()
    if not p:
        raise EnforcementRefused("必须显式声明用途")
    if any(k in p for k in bad):
        raise EnforcementRefused(
            "自报坐标不得用于处置(用途=%s)。决令:所有账号允许全球网络登录;"
            "且该值由设备自报、可伪造" % purpose)
    return True


# ── 签发 ────────────────────────────────────────────────────────────
@_state.atomic
def invite(uuid, ttl=INVITE_TTL):
    """给一个账号签一条一次性定位链接。

    **不复用 subid。** subid 是长期订阅凭据,泄漏即账号泄漏;定位签到是
    一次性的低价值动作,不该共用一个高价值凭据。
    """
    if not UUID_RE.match(str(uuid or "")):
        raise ValueError("uuid 格式不对")
    now = int(time.time())
    inv = _load(INVITES, {})
    # 顺手清过期的,免得文件无限长
    inv = {t: v for t, v in inv.items() if int(v.get("exp") or 0) > now}
    token = secrets.token_hex(16)
    inv[token] = {"uuid": uuid, "exp": now + int(ttl), "issued": now}
    _save(INVITES, inv)
    base = (CFG.get("sub_base") or "").rstrip("/")
    return {"uuid": uuid, "token": token, "expires": now + int(ttl),
            "ttl": int(ttl),
            "url": f"{base}/loc/{token}" if base else None}


def _take_invite(token):
    """校验并**消费**token(一次性)。返回 uuid,失败返回 None。"""
    if not TOKEN_RE.match(str(token or "")):
        return None
    now = int(time.time())
    inv = _load(INVITES, {})
    rec = inv.get(token)
    if not rec or int(rec.get("exp") or 0) <= now:
        return None
    return rec.get("uuid")


def _burn_invite(token):
    inv = _load(INVITES, {})
    if inv.pop(token, None) is not None:
        _save(INVITES, inv)


def peek_invite(token):
    """只看不消费 —— 渲染页面时用,真正消费在上报那一步。"""
    return _take_invite(token)


# ── 分级与上报 ──────────────────────────────────────────────────────
def classify(accuracy_m):
    """由 accuracy 反推来源。accuracy 不可用时回 None(拒收)。

    **顺序不能反。** 由入口反推来源(「从定位页来的就是 GNSS」)会把台式机
    的 30km WiFi 定位标成卫星级,而那正是这个模块要防的错。
    """
    try:
        a = float(accuracy_m)
    except (TypeError, ValueError):
        return None
    if a <= 0 or a != a or a == float("inf"):   # 0/负/NaN/inf 都不是精度
        return None
    if a <= SAT_MAX_M:
        return SRC_GNSS
    if a <= NET_MAX_M:
        return SRC_WIFI
    return SRC_COARSE


def _rate_ok(ip):
    now = time.time()
    hits = [t for t in _RATE.get(ip, ()) if now - t < RATE_WINDOW]
    if len(hits) >= RATE_MAX:
        _RATE[ip] = hits
        return False
    hits.append(now)
    _RATE[ip] = hits
    return True


class NotAccurateEnough(ValueError):
    """拿到了坐标,但没达到 ACCEPT_MAX_M。**不是出错,是没达标。**

    调用方要据此给出**可执行的下一步**(去室外 / 改授权档位 / 换手机),
    而不是一句"失败了" —— 客户在地球另一端,他没法猜我们要什么。
    """

    def __init__(self, msg, accuracy_m=None, hint_key=None):
        super().__init__(msg)
        self.accuracy_m = accuracy_m
        self.hint_key = hint_key


def _hint_for(acc):
    """未达标时该让客户做什么。三种成因,处置完全不同,不能合成一句话。"""
    if acc >= APPROX_MIN_M:
        # 这一档不是"信号差",是**授权档位不对**。再等也不会变好。
        return ("approximate",
                "系统只授予了「大致位置」,再等也收敛不到 50 米。请为浏览器开启"
                "「精确位置」后重试(iOS:设置→隐私与安全性→定位服务→对应浏览器→"
                "打开「精确位置」;Android:设置→应用→浏览器→权限→位置→"
                "选「使用精确位置」)。")
    if acc > NET_MAX_M:
        return ("no_gnss",
                "当前是网络定位,没有用到卫星。请改用手机,到室外或窗边重试;"
                "台式机与有线网络拿不到卫星定位。")
    return ("converging",
            "已经用上卫星,但还没收敛到 %d 米。请走到开阔处(避开高楼、车库、"
            "地下室),保持页面打开再等十几秒。" % int(ACCEPT_MAX_M))


def _record_attempt(uuid, acc, hint_key, ua, src_ip, now):
    """记一笔未达标尝试。**不消费 token** —— 客户走到室外还要用同一条链接重试。"""
    att = _load(ATTEMPTS, {})
    rec = att.get(uuid) or {"count": 0, "best_accuracy_m": None}
    rec["count"] = int(rec.get("count") or 0) + 1
    best = rec.get("best_accuracy_m")
    rec["best_accuracy_m"] = acc if best is None else min(float(best), acc)
    rec["last_accuracy_m"] = acc
    rec["last_ts"] = now
    rec["reason"] = hint_key
    rec["ua"] = str(ua or "")[:200]
    rec["report_ip"] = str(src_ip or "")[:45]
    att[uuid] = rec
    _save(ATTEMPTS, att)


def _store_fix(uuid, payload, ua, src_ip):
    """校验 → 门槛 → 落盘。**两条采集路径(网页 / 客户端)共用这一份。**

    分成两套实现的话,迟早有一条悄悄放行不合格的坐标,而且不会报错。
    """
    roster = _load('roster.json', {})
    if (roster.get(uuid) or {}).get('name', '') in CFG.get('no_record_names', []):
        raise ValueError('该账号不采集位置')
    if not isinstance(payload, dict):
        raise ValueError("上报体格式不对")
    try:
        lat = float(payload.get("lat"))
        lon = float(payload.get("lon"))
    except (TypeError, ValueError):
        raise ValueError("缺少坐标")
    if not (-90 <= lat <= 90 and -180 <= lon <= 180):
        raise ValueError("坐标超出地球范围")
    source = classify(payload.get("accuracy"))
    if source is None:
        # 没给精度 = 我们不知道这个坐标多准。存下来只会被下游当成准的。
        raise ValueError("设备未提供可用的定位精度,拒收")
    acc = round(float(payload.get("accuracy")), 1)
    now = int(time.time())

    # ── 硬门槛:达不到就不入库 ────────────────────────────────────
    # 客户满世界跑,IP 位置本来就没有参考价值;这时再存一个 ±3km 的坐标,
    # 面板上就会出现一个**看起来精确、实则连城市都可能错**的点。
    if acc > ACCEPT_MAX_M:
        hint_key, hint = _hint_for(acc)
        _record_attempt(uuid, acc, hint_key, ua, src_ip, now)
        # %d 会把 50.1 截成 50,消息变成"±50 米未达到 ±50 米要求"这种自相矛盾的话
        shown = ("%.1f" % acc).rstrip("0").rstrip(".")
        raise NotAccurateEnough(
            "当前精度 ±%s 米,未达到 ±%d 米要求。%s" % (shown, int(ACCEPT_MAX_M), hint),
            accuracy_m=acc, hint_key=hint_key)

    fixes = _load(FIXES, {})
    fixes[uuid] = {
        "lat": lat, "lon": lon,
        "accuracy_m": acc,
        "source": source,
        "ts": now,
        "ua": str(ua or "")[:200],
        "report_ip": str(src_ip or "")[:45],
        # 设备自报,且不可验证 —— 这个标记要一路跟到界面上
        "self_reported": True,
    }
    _save(FIXES, _purge(fixes, now))
    # 达标后清掉历史失败尝试,免得面板同时显示"已达标"和"未达标"
    att = _load(ATTEMPTS, {})
    if att.pop(uuid, None) is not None:
        _save(ATTEMPTS, att)
    return {"ok": True, "source": source, "accuracy_m": acc, "ts": now}


@_state.atomic(commit_on=(NotAccurateEnough,))
def report(token, payload, ua="", src_ip=""):
    """收一次上报。

    **只有达到 ACCEPT_MAX_M 才入库,也只有这时才消费 token。**
    没达标的记一笔尝试、保留链接,让客户换个地方再试 —— 一条只能用一次的
    链接配上"室内必然失败",等于要求管理员为每个客户反复补发。

    返回 {ok, source, accuracy_m}。未达标抛 NotAccurateEnough(带可执行提示),
    其余不合格抛 ValueError —— **不静默落一条残缺记录**。
    """
    if src_ip and not _rate_ok(src_ip):
        raise ValueError("请求过于频繁")
    uuid = _take_invite(token)
    if not uuid:
        raise ValueError("链接无效或已过期,请向管理员重新索取")
    r = _store_fix(uuid, payload, ua, src_ip)
    _burn_invite(token)          # 只有达标才走到这里 —— 未达标在 _store_fix 里抛出
    return r


@_state.atomic(commit_on=(NotAccurateEnough,))
def report_auto(uuid, payload, ua="", src_ip=""):
    """客户端在**连接成功时**自动上报,无需一次性链接。

    与 :func:`report` 的唯一区别是**凭什么信这条上报**:
      report      —— 一次性 token(网页,客户手里没有账号凭据)
      report_auto —— 账号 UUID 本身(我们自己的客户端,它本来就持有该凭据)

    UUID 就是 VLESS 凭据本体;能拿出它的人本来就能用这个账号连 VPN,
    所以按它认证不会放大攻击面。**但这不等于数据可信** —— 坐标依旧是
    设备自报、可被模拟定位伪造,self_reported 标记照打,
    :func:`assert_not_enforcement` 的中心守卫照拦。

    精度门槛、存储、保留期、未达标留痕全部与 report() 共用同一套实现 ——
    两条采集路径分叉出两套判定,迟早会有一条悄悄放行不合格的坐标。
    """
    if not UUID_RE.match(str(uuid or "")):
        raise ValueError("uuid 格式不对")
    return _store_fix(uuid, payload, ua, src_ip)


def attempt_for(uuid):
    """某账号的未达标尝试。没有回 None。"""
    return _load(ATTEMPTS, {}).get(uuid)


def all_attempts():
    return _load(ATTEMPTS, {})


def _purge(fixes, now=None):
    now = now or int(time.time())
    cut = now - RETAIN_DAYS * 86400
    return {u: f for u, f in fixes.items() if int(f.get("ts") or 0) > cut}


@_state.atomic
def purge_expired():
    """保留期清理。定时调用;返回清掉几条。

    **两个文件都要清。** 未达标尝试里同样带着客户的 IP 与 UA,而且
    "试过 3 次没成功"这件事在半年后毫无价值 —— 只清坐标、放任尝试记录
    无限累积,等于给自己留了一份没人记得、也没人承诺过保留期的个人数据。
    """
    n = 0
    fixes = _load(FIXES, {})
    kept = _purge(fixes)
    if len(kept) != len(fixes):
        _save(FIXES, kept)
        n += len(fixes) - len(kept)

    att = _load(ATTEMPTS, {})
    cut = int(time.time()) - RETAIN_DAYS * 86400
    katt = {u: a for u, a in att.items() if int(a.get("last_ts") or 0) > cut}
    if len(katt) != len(att):
        _save(ATTEMPTS, katt)
        n += len(att) - len(katt)
    return n


@_state.atomic
def forget(uuid):
    """删掉某个账号的位置数据(客户要求撤回时)。

    坐标和尝试记录**一起删**。只删坐标会留下一条带 IP/UA 的尝试记录,
    而客户要求的是"删掉我的位置数据",不是"删掉其中一部分"。
    """
    removed = False
    fixes = _load(FIXES, {})
    if fixes.pop(uuid, None) is not None:
        _save(FIXES, fixes)
        removed = True
    att = _load(ATTEMPTS, {})
    if att.pop(uuid, None) is not None:
        _save(ATTEMPTS, att)
        removed = True
    return {"uuid": uuid, "removed": removed}


def fix_for(uuid):
    """取某账号最新的自报坐标;没有回 None。"""
    return _load(FIXES, {}).get(uuid)


def all_fixes():
    return _purge(_load(FIXES, {}))


# ── 授权页 ──────────────────────────────────────────────────────────
# 页面必须自己说清采集什么、谁看得到、存多久 —— 浏览器的授权弹窗只说
# "允许获取位置",不说用途,用途得我们自己讲。
PAGE = r"""<!doctype html>
<html lang="zh-CN"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>位置验证 / Location Check</title>
<style>
 :root{color-scheme:light dark}
 body{margin:0 auto;padding:24px;max-width:560px;
      font:16px/1.7 -apple-system,BlinkMacSystemFont,"PingFang SC","Microsoft YaHei",sans-serif}
 h1{font-size:20px;margin:0 0 4px} .en{color:#8889;font-size:14px}
 .box{border:1px solid #8883;border-radius:10px;padding:16px;margin:16px 0}
 ul{margin:8px 0;padding-left:20px} li{margin:4px 0}
 button{width:100%;padding:14px;font-size:17px;border:0;border-radius:10px;
        background:#2563eb;color:#fff;cursor:pointer}
 button:disabled{background:#8886;cursor:default}
 #meter{margin-top:16px;padding:14px;border-radius:10px;background:#8881;display:none}
 #bar{height:8px;border-radius:4px;background:#8883;overflow:hidden;margin:10px 0}
 #fill{height:100%;width:0;background:#2563eb;transition:width .4s}
 #acc{font-size:28px;font-weight:800;font-variant-numeric:tabular-nums}
 #msg{margin-top:10px;white-space:pre-wrap;font-size:15px}
 .err{color:#dc2626} .ok{color:#16a34a}
 small{color:#8889}
</style></head><body>
<h1>位置验证</h1>
<div class="en">Location verification</div>

<div class="box">
  <b>需要什么 / What we need</b>
  <ul>
    <li>一次<b>精确到 __ACCEPT__ 米以内</b>的卫星定位<br>
        <span class="en">One satellite fix accurate to within __ACCEPT__ m</span></li>
    <li>请用<b>手机</b>,在<b>室外或窗边</b>打开本页<br>
        <span class="en">Use a phone, outdoors or by a window</span></li>
  </ul>
  <b>会记录 / What is stored</b>
  <ul>
    <li>经纬度与定位精度、浏览器型号、本次访问 IP<br>
        <span class="en">Coordinates + accuracy, browser type, your IP</span></li>
    <li>仅用于账号归属核对,<b>不作为停用/限速依据</b><br>
        <span class="en">Used only to verify account ownership; never to suspend or throttle</span></li>
    <li>保存 __RETAIN__ 天后自动删除,可随时要求提前删除<br>
        <span class="en">Auto-deleted after __RETAIN__ days; removal on request</span></li>
    <li>精度不达标的坐标<b>不会被保存</b><br>
        <span class="en">Fixes that miss the accuracy target are not stored</span></li>
  </ul>
  <small>不同意请直接关闭本页,不影响正常使用。<br>
  <span class="en">If you do not agree, just close this page. Your service is unaffected.</span></small>
</div>

<button id="go">开始定位 / Start</button>

<div id="meter">
  <div>当前精度 / Current accuracy</div>
  <div id="acc">—</div>
  <div id="bar"><div id="fill"></div></div>
  <div id="msg"></div>
</div>

<script>
var TOKEN = "__TOKEN__", TARGET = __ACCEPT__, APPROX = __APPROX__, NETMAX = __NETMAX__;
var btn = document.getElementById('go'), meter = document.getElementById('meter');
var accEl = document.getElementById('acc'), fill = document.getElementById('fill');
var msgEl = document.getElementById('msg');

function say(t, cls){ msgEl.className = cls || ''; msgEl.textContent = t; }
function showMeter(){ meter.style.display = 'block'; }
function paint(a){
  accEl.textContent = '±' + Math.round(a) + ' m';
  // 进度按"离目标还有多远"画,对数刻度 —— 从 3000m 收到 50m 的过程里,
  // 线性刻度几乎看不出动静,客户会以为卡死了然后关掉页面。
  var p = Math.max(0, Math.min(1, (Math.log(3000) - Math.log(Math.max(a, TARGET)))
                                  / (Math.log(3000) - Math.log(TARGET))));
  fill.style.width = (p * 100).toFixed(0) + '%';
}

// 非安全上下文里 navigator.geolocation 会被浏览器直接掐掉。必须显式报出来 ——
// 静默失败会让客户以为"点了就报上去了",而后台一条记录都没有。
if (!window.isSecureContext || !navigator.geolocation) {
  btn.disabled = true; showMeter();
  say('此页面未运行在 HTTPS 安全环境下,浏览器禁止定位。请用 https:// 链接打开。\n'
    + 'This page is not on HTTPS, so the browser blocks geolocation. Open the https:// link.', 'err');
}

btn.onclick = function () {
  btn.disabled = true; showMeter();
  say('正在搜索卫星…首次定位可能需要 20-40 秒,请保持页面打开。\n'
    + 'Acquiring satellites - the first fix can take 20-40 s. Keep this page open.');

  // 只调一次 getCurrentPosition 拿到的往往是**缓存的粗定位**(几百米到几公里),
  // GNSS 要十几秒到几十秒才收敛。所以用 watchPosition 持续收、留最好的一个,
  // 达标即提交 —— 这一步就是 50 米和 3000 米的区别。
  var best = null, watch = null, done = false, DEADLINE = 60000;
  // 手机的**第一个**读数常常是 1-3km 的网络粗定位,GPS 随后才锁上并收敛。
  // 所以不能一见到 >=APPROX 就判"授权档位不对" —— 那会把本该成功的正常流程
  // 掐死在第一秒。必须给它一段观察期:熬过 GRACE 还纹丝不动,才是授权问题。
  var T0 = Date.now(), GRACE = 25000, lastErr = null;

  function stop(){ if (watch !== null) { navigator.geolocation.clearWatch(watch); watch = null; } }
  function retryable(text){
    stop(); done = true;
    say(text, 'err');
    btn.disabled = false;
    btn.textContent = '换个位置再试 / Try again';
  }

  watch = navigator.geolocation.watchPosition(
    function (pos) {
      if (done) return;
      if (!best || pos.coords.accuracy < best.coords.accuracy) best = pos;
      paint(best.coords.accuracy);
      var a = best.coords.accuracy;
      if (a > TARGET) {
        say(a >= APPROX
              ? '首个读数来自网络定位,正在等待卫星锁定…\nFirst fix is network-based; waiting for satellites...'
          : a > NETMAX
              ? '仍是网络定位,尚未用上卫星。请到室外或窗边。\nStill network-based, no satellites yet. Move outdoors or by a window.'
              : '卫星已锁定,正在收敛到 ' + TARGET + ' 米…\nSatellites locked, converging to ' + TARGET + ' m...');
      }

      if (best.coords.accuracy >= APPROX && Date.now() - T0 > GRACE) {
        // 熬过观察期仍在 1km 以上 = 系统只给了"大致位置"。这不是信号问题,
        // 再等也不会变好 —— 停下来让客户去改授权,别白等满一分钟。
        return retryable(
          '系统只授予了「大致位置」,再等也无法收敛到 ' + TARGET + ' 米。\n'
        + '请开启「精确位置」后重试:\n'
        + '  iOS: 设置 → 隐私与安全性 → 定位服务 → 选择本浏览器 → 打开「精确位置」\n'
        + '  Android: 设置 → 应用 → 本浏览器 → 权限 → 位置 → 选「使用精确位置」\n\n'
        + 'Your system granted APPROXIMATE location only; it will never reach '
        + TARGET + ' m. Enable Precise Location for this browser, then try again.');
      }
      if (best.coords.accuracy <= TARGET) { stop(); done = true; send(best); }
    },
    function (err) {
      if (done) return;
      lastErr = err;
      // **只有"用户拒绝"才立刻终止。** 其余一律继续等到 DEADLINE ——
      // Android 在 GPS 还没锁上时会先抛 POSITION_UNAVAILABLE(code 2),
      // 十几秒后才给出定位。一收到就放弃,等于在 GPS 正要工作的瞬间
      // 把自己掐断,客户看到的是"设备取不到位置"而其实再等等就有了。
      // 规范上 watchPosition 的错误回调本来就可以反复触发。
      if (err.code === 1) return retryable(
        '你拒绝了定位授权。请在地址栏的权限图标(或浏览器设置)里允许"位置",然后重试。\n'
      + 'Location permission denied. Allow it from the address-bar permission icon, then retry.');
      // code 2/3 视为**暂时**失败:继续等,只更新提示让客户知道还在试
      say('尚未取得定位,仍在继续尝试…请到室外或窗边,保持页面打开。\n'
        + 'No fix yet, still trying - move outdoors or by a window and keep this page open.');
    },
    { enableHighAccuracy: true, timeout: DEADLINE, maximumAge: 0 }
  );

  // 观察期到点时**主动**判一次,不依赖浏览器继续推送位置。
  // approximate 的判定原本只写在 watchPosition 回调里 —— 设备若只报一次
  // 粗定位就再也不回调,客户会白等满 60 秒才拿到提示,而我们在第 25 秒
  // 就已经能断定"这是授权档位问题,再等也没用"。
  setTimeout(function () {
    if (done || !best) return;
    if (best.coords.accuracy >= APPROX) {
      retryable(
        '系统只授予了「大致位置」,再等也无法收敛到 ' + TARGET + ' 米。\n'
      + '请开启「精确位置」后重试:\n'
      + '  iOS: 设置 → 隐私与安全性 → 定位服务 → 选择本浏览器 → 打开「精确位置」\n'
      + '  Android: 设置 → 应用 → 本浏览器 → 权限 → 位置 → 选「使用精确位置」\n\n'
      + 'Your system granted APPROXIMATE location only; it will never reach '
      + TARGET + ' m. Enable Precise Location for this browser, then try again.');
    }
  }, GRACE + 500);

  setTimeout(function () {
    if (done) return;
    if (best && best.coords.accuracy <= TARGET) { stop(); done = true; return send(best); }
    if (best) { stop(); done = true; return send(best); }  // 交给服务端判定并给出提示
    // 一次定位都没拿到。把**真实原因**说出来 —— 笼统一句"取不到位置"
    // 既不能指导客户,也让远端无法诊断。
    var why = {2: '设备取不到位置(定位服务未开启,或室内无卫星信号)',
               3: '定位超时(信号弱)'}[lastErr && lastErr.code]
              || '未能取得定位';
    var en  = {2: 'Position unavailable (location services off, or indoors)',
               3: 'Timed out (weak signal)'}[lastErr && lastErr.code]
              || 'No fix obtained';
    var tail = '\n\n请依次检查:\n'
             + '  1. 系统「定位服务」总开关已打开\n'
             + '  2. 本浏览器的位置权限为「允许」且是「精确位置」\n'
             + '  3. 人在室外或窗边,保持页面打开 30 秒以上';
    if (navigator.permissions && navigator.permissions.query) {
      navigator.permissions.query({name: 'geolocation'}).then(function (st) {
        retryable(why + '(err=' + (lastErr ? lastErr.code : 'none')
                + ', 权限=' + st.state + ')' + tail + '\n\n' + en);
      }).catch(function () { retryable(why + tail + '\n\n' + en); });
    } else {
      retryable(why + tail + '\n\n' + en);
    }
  }, DEADLINE);

  function send(pos) {
    say('已取得 ±' + Math.round(pos.coords.accuracy) + ' 米,正在提交…\n'
      + 'Got ±' + Math.round(pos.coords.accuracy) + ' m, submitting...');
    fetch('/loc/report', {
      method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({ token: TOKEN, lat: pos.coords.latitude,
        lon: pos.coords.longitude, accuracy: pos.coords.accuracy })
    }).then(function (r) { return r.json().then(function (j) { return {s: r.status, j: j}; }); })
      .then(function (x) {
        if (x.s === 200) {
          stop(); done = true;
          btn.style.display = 'none';
          say('✓ 验证完成,精度 ±' + x.j.accuracy_m + ' 米。可以关闭本页了。\n'
            + '✓ Verified at ±' + x.j.accuracy_m + ' m. You may close this page.', 'ok');
        } else if (x.s === 422) {
          // 未达标。链接**没有被消耗**,客户换个地方还能用同一条链接重试。
          retryable((x.j.detail || '精度不足') + '\n\n本链接仍然有效,可直接重试。\n'
            + 'This link is still valid - you can retry.');
        } else {
          retryable('提交失败:' + (x.j.detail || x.s));
        }
      })
      .catch(function (e) { retryable('提交失败 / Submit failed: ' + e.message); });
  }
};
</script></body></html>
"""


def page_html(token):
    """渲染授权页。token 无效时也回一个页面(说明失效),不回裸 404 ——
    客户看不懂 404,而这条链接多半是隔了几小时才从邮件里点开的。"""
    if not peek_invite(token):
        return ("<!doctype html><meta charset=utf-8>"
                "<meta name=viewport content='width=device-width,initial-scale=1'>"
                "<div style='font:16px/1.7 -apple-system,sans-serif;padding:24px;"
                "max-width:560px;margin:0 auto'>"
                "<h1 style='font-size:20px'>链接已失效 / Link expired</h1>"
                "<p>位置验证链接有效期 %d 小时,验证成功后即失效。"
                "请联系管理员重新获取。</p>"
                "<p style='color:#888;font-size:14px'>This location link is valid for "
                "%d hours and expires once used. Please request a new one.</p>"
                "</div>" % (INVITE_TTL // 3600, INVITE_TTL // 3600))
    return (PAGE.replace("__TOKEN__", token)
                .replace("__RETAIN__", str(RETAIN_DAYS))
                .replace("__ACCEPT__", str(int(ACCEPT_MAX_M)))
                .replace("__APPROX__", str(int(APPROX_MIN_M)))
                .replace("__NETMAX__", str(int(NET_MAX_M))))
