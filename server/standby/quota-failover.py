#!/usr/bin/env python3
"""PanAI-FreeVPN 额度链式故障转移。

链条(配置在 /etc/panai-freevpn/failover.json 的 chain):
    USA-LAX-A1 -> USA-LAX-A2 -> NZL-AKL-A1 -> NLD-AMS-A1

让位判据(任一成立即切走当前节点):
    a) 月流量用量 >= switch_threshold_pct(默认 95%)
    b) 厂商侧已暂停服务(suspended)
    c) 出口连续 probe_failures_before_switch 次探测失败

选择目标:沿链条顺序取第一个"可用"节点 —— 用量 <= return_threshold_pct(默认 90%,
迟滞区间防止在阈值上抖动)、未暂停、出口探测通过。链条靠前者优先,因此某节点额度
重置后会自动回到它,无需人工。

额度来源:KiwiVM getServiceInfo。注意必须带浏览器 UA —— Cloudflare 对
Python-urllib 的默认 UA 返回 403(error 1010)。无凭据的节点用量记为未知:
它仍可作为切换目标(靠探测保证可用),但不会因额度被主动切走。
"""
from __future__ import annotations

import calendar
import json
import os
import pathlib
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

CONFIG_PATH = os.environ.get("FAILOVER_CONFIG", "/etc/panai-freevpn/failover.json")
STATE_PATH = os.environ.get("FAILOVER_STATE", "/var/lib/panai-freevpn/failover-state.json")
# 多机部署(2026-09-23 起笔记本 WSL 也跑一份)时用户名不同,路径由单元的 Environment 指定
SWITCH_SCRIPT = os.environ.get("FAILOVER_SWITCH_SCRIPT",
                               "/home/insome/.local/share/panai-freevpn/switch-node.py")
XRAY_CONFIG = os.environ.get("XRAY_CONFIG_PATH", "/etc/xray-client/config.json")
DRY_RUN = os.environ.get("FAILOVER_DRY_RUN") == "1"
BROWSER_UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
QUOTA_CACHE_SECONDS = 900
QUOTA_FAILURE_CACHE_SECONDS = 120
GIB = 1024 ** 3


def log(msg: str) -> None:
    print(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {msg}", flush=True)


def load_json(path, default=None):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {} if default is None else default


def save_state(state: dict) -> None:
    os.makedirs(os.path.dirname(STATE_PATH), exist_ok=True)
    tmp = STATE_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(state, f, ensure_ascii=False, indent=2)
    os.replace(tmp, STATE_PATH)
    os.chmod(STATE_PATH, 0o600)


# —— 额度 ——
def kiwivm_usage(node: dict):
    """返回 {pct, used_gib, plan_gib, suspended, next_reset};无凭据/失败返回 None。"""
    veid, key = node.get("veid"), node.get("api_key")
    if not (veid and key):
        return None
    query = urllib.parse.urlencode({"veid": veid, "api_key": key})
    req = urllib.request.Request(
        "https://api.64clouds.com/v1/getServiceInfo?" + query,
        headers={"User-Agent": BROWSER_UA, "Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=25) as resp:
            data = json.load(resp)
    except Exception as exc:
        log(f"  额度查询失败({type(exc).__name__});本轮按未知处理")
        return None
    plan = data.get("plan_monthly_data") or 0
    if not plan:
        return None
    mult = data.get("monthly_data_multiplier") or 1
    used = (data.get("data_counter") or 0) * mult
    return {
        "pct": used / plan * 100,
        "used_gib": used / GIB,
        "plan_gib": plan / GIB,
        # 搬瓦工按 1024 进制(API 实测 plan=2000×1024³ 字节)但控制台标"GB";
        # 标签跟厂商控制台一致,读的人对照后台不用换算。
        "unit": "GB",
        "suspended": bool(data.get("suspended")),
        "next_reset": data.get("data_next_reset"),
    }


def _today():
    return time.localtime()


def cycle_start(cycle_day: int, today=None):
    """当前计费期的起始日 (year, month, day)。

    每台机器的购买日不同(AKL 每月 3 日、IAD 每月 16 日结算),按自然月读
    vnstat 会让前半个月的读数偏低,极端情况下漏过 95% 让位。结算日大于当月
    天数时(如 31 日遇 2 月)取该月最后一天,与厂商的处理一致。
    """
    t = today or _today()
    y, m = t.tm_year, t.tm_mon
    if t.tm_mday < cycle_day:
        m -= 1
        if m == 0:
            y, m = y - 1, 12
    return (y, m, min(int(cycle_day), calendar.monthrange(y, m)[1]))


def _ymd(entry):
    d = entry.get("date") or {}
    return (d.get("year", 0), d.get("month", 0), d.get("day", 1))


def vnstat_usage(node: dict):
    """节点自计量:经 SSH 读 vnstat 当期用量,叠加基线补偿。

    配了 cycle_day 时读**日**数据,只累加本计费期(自 cycle_start 起)的天;
    没配则退回自然月读数(旧口径,与 vnstat -m 一致)。
    vnstat 是在计费周期中途才装上的,之前的用量它不知道,故用 baseline_gb 补偿:
        实际用量 = baseline_gb + vnstat 本期计数
    baseline_period 标明该基线属于哪个计费期(cycle_day 模式下形如 2026-09-16,
    否则 2026-09),跨期后自动作废。
    口径:rx+tx 合计,与 Kuroit 控制台 TOTAL 一致;单位按二进制(1024³)对齐控制台 ——
    控制台标"GB"实为 GiB(2026-11-17 用控制台读数与同一时刻的 vnstat 逐项核对:
    711.85/745.51 对 711.61/745.30 GiB)。此前按 1e9 换算会把占比抬高约 7%。
    quota_gb 与 baseline_gb 都按控制台上的数字原样填写。
    """
    conf = node.get("vnstat") or {}
    host, iface = conf.get("host"), conf.get("iface", "ens3")
    plan_gb = conf.get("quota_gb")
    cycle_day = conf.get("cycle_day")
    if not (host and plan_gb):
        return None
    # 守护以 root 运行,不依赖 ssh-agent,直接指定密钥文件(root 可读)
    cmd = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
           "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=accept-new"]
    key = conf.get("ssh_key")
    if key:
        cmd += ["-i", key]
    cmd += [f"root@{host}", f"vnstat -i {iface} --json {'d' if cycle_day else 'm'}"]
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=40)
        data = json.loads(out.stdout)
    except Exception as exc:
        log(f"  vnstat 读取失败({type(exc).__name__});本轮按未知处理")
        return None
    try:
        traffic = data["interfaces"][0]["traffic"]
        if cycle_day:
            start = cycle_start(int(cycle_day))
            days = sorted(traffic["day"], key=_ymd)
            period = "%d-%02d-%02d" % start
            counted = sum(d.get("rx", 0) + d.get("tx", 0)
                          for d in days if _ymd(d) >= start) / GIB
            if days and _ymd(days[0]) > start:
                # vnstat 日数据比计费期起点晚(装得晚或保留天数不够):
                # 这段缺口只能靠 baseline_gb 补,读的人得知道数字偏低。
                log(f"  {host} vnstat 日数据自 {'%d-%02d-%02d' % _ymd(days[0])} 起,"
                    f"计费期 {period} 之前的用量未计")
        else:
            cur = traffic["month"][-1]
            period = f"{cur['date']['year']}-{cur['date']['month']:02d}"
            counted = (cur.get("rx", 0) + cur.get("tx", 0)) / GIB
    except Exception:
        log("  vnstat 返回结构异常,本轮按未知处理")
        return None
    if conf.get("baseline_period") == period:
        counted += conf.get("baseline_gb", 0)
    return {
        "pct": counted / plan_gb * 100,
        "used_gib": counted,                        # 二进制,显示为控制台的"GB"
        "plan_gib": plan_gb,
        "unit": "GB",
        "suspended": False,                         # Kuroit 超额是限速而非停机,无此状态
        "next_reset": None,
    }


def provider_usage(node: dict):
    provider = node.get("provider") or ("kiwivm" if node.get("veid") else "")
    if provider == "kiwivm":
        return kiwivm_usage(node)
    if node.get("vnstat"):
        return vnstat_usage(node)
    return None


def node_signature(node: dict) -> str:
    """节点取数方式的指纹:配置一变(换厂商/加凭据/改配额),旧缓存立即作废。"""
    keys = ("provider", "veid", "vnstat", "kuroit_token_file")
    return json.dumps({k: node.get(k) for k in keys}, sort_keys=True, default=str)


def quota_for(code: str, node: dict, cache: dict):
    hit = cache.get(code)
    if hit and hit.get("sig") == node_signature(node):
        age = time.time() - hit.get("fetched_at", 0)
        # 取数失败(None)只缓存 QUOTA_FAILURE_CACHE_SECONDS,避免一次网络抖动让判据瞎 15 分钟
        ttl = QUOTA_CACHE_SECONDS if hit.get("value") else QUOTA_FAILURE_CACHE_SECONDS
        if age < ttl:
            return hit.get("value")
    value = provider_usage(node)
    cache[code] = {"fetched_at": time.time(), "value": value,
                   "sig": node_signature(node)}
    return value


# —— 出口探测 ——
def egress_ok(code: str, node: dict) -> bool:
    """经该节点专用 socks 口访问外网,并核对出口 IP 确为该节点。"""
    port = node.get("socks")
    if not port:
        return False
    try:
        out = subprocess.run(
            ["curl", "--silent", "--max-time", "12",
             "--socks5-hostname", f"127.0.0.1:{port}", "https://api.ipify.org"],
            capture_output=True, text=True, timeout=20,
        ).stdout.strip()
    except Exception:
        return False
    if not out:
        return False
    if node.get("ip") and out != node["ip"]:
        log(f"  {code} 出口 IP 为 {out},与登记的 {node['ip']} 不符(路由可能串味)")
        return False
    return True


# —— 当前节点 ——
XRAY_BIN = "/usr/local/bin/xray"
XRAY_API = os.environ.get("XRAY_API", "127.0.0.1:10855")
BALANCER_TAG = "auto"


def balancer_state(chain):
    """经运行时 API 读取 balancer 现状,返回 (被覆盖钉住的节点, 当前实际选中的节点)。

    未启用 balancer(或 API 不可达)时返回 (None, None),调用方回落到读配置文件。
    """
    try:
        r = subprocess.run([XRAY_BIN, "api", "bi", f"-s={XRAY_API}", BALANCER_TAG],
                           capture_output=True, text=True, timeout=10)
    except Exception:
        return None, None
    if r.returncode != 0:
        return None, None
    override = selected = None
    section = ""
    for line in (r.stdout or "").splitlines():
        low = line.strip().lower()
        if low.startswith("- selecting override"):
            section = "override"
            continue
        if low.startswith("- selects"):
            section = "selects"
            continue
        # 认**任意**规范节点码,不再只认 chain 里的 —— 2026-09-17:用户在托盘
        # 钉了 USA-IAD-A1,而它当时不在链条里,于是 override 被解析成 None,
        # 守护据此认定"无人工干预"、执行回归,把钉住覆盖掉。钉在链条外的
        # 节点同样是人工意图,看不见它就等于替人做主。
        m = re.search(r"\b([A-Z]{3}-[A-Z0-9]{3}-A[0-9]+)\b", line)
        if m:
            if section == "override":
                override = m.group(1)
            elif section == "selects" and selected is None:
                selected = m.group(1)
    return override, selected



PIN_PATH = os.environ.get("FAILOVER_PIN", "/home/insome/.local/share/panai-freevpn/pinned-node.json")


def read_pin():
    """用户在托盘手动选定的节点;没有则 None。

    读不到、格式不对、内容不像节点码 —— 一律当作"没有钉住",而不是报错
    中止:这个守护的本职是保证出口可用,不能因为一个可选的偏好文件坏了
    就停止工作。但也绝不猜:只认规范节点码。
    """
    try:
        code = (json.loads(pathlib.Path(PIN_PATH).read_text(encoding="utf-8"))
                or {}).get("node")
    except Exception:
        return None
    if isinstance(code, str) and re.fullmatch(r"[A-Z]{3}-[A-Z0-9]{3}-A[0-9]+", code):
        return code
    return None


def clear_pin(reason: str):
    """删除手动钉住记录。删不掉要吼 —— 留着它会让守护和自己打架。"""
    try:
        pathlib.Path(PIN_PATH).unlink(missing_ok=True)
        log(f"已释放手动钉住({reason})")
        return True
    except Exception as exc:
        log(f"! 手动钉住记录删不掉({type(exc).__name__}),"
            f"守护下一轮会再次把它补回,可能来回抖:{PIN_PATH}")
        return False


def validate_pin(code, chain, reachable, fails=None, max_fail=1):
    """校验手动钉住。返回 (pinned, restore_ok)。

    pinned     仍有效的钉住节点码;已释放或不存在则 None。
    restore_ok 本轮可否把它补回运行时 override;探测失败但未达阈值时 False。

    关键顺序：先探测，再补回运行时 override。否则一台已经失效的持久化
    节点会被先切回、再被判定为故障；下一轮又会被补回，形成每分钟抖动。

    释放阈值与链条切换一致(probe_failures_before_switch,默认 3 次连续失败)。
    2026-09-23 12:08 实测:ipify 一次抖动就把用户钉的 IAD 清掉并回切 LAX-A1,
    而同样的抖动在自动链条里要连续三次才会动手 —— 单次失败只保留钉住、
    不补回,把判断交给既有的连续失败计数。
    """
    if not code:
        return None, False
    if code not in chain:
        clear_pin(f"{code} 已不在当前节点链条")
        return None, False
    if not reachable.get(code, False):
        n = (fails or {}).get(code, 0) + 1          # 本轮这次也算
        if n >= max_fail:
            clear_pin(f"{code} 出口连续 {n} 次探测失败")
            return None, False
        log(f"手动钉住 {code} 本轮探测失败({n}/{max_fail}),保留钉住,暂不补回运行时状态")
        return code, False
    return code, True


def current_node(chain=()):
    """当前出口:优先看 balancer(内核实时状态),否则回落到配置文件里的兜底规则。"""
    override, selected = balancer_state(chain) if chain else (None, None)
    if override or selected:
        return override or selected
    cfg = load_json(XRAY_CONFIG)
    for rule in cfg.get("routing", {}).get("rules", []):
        if rule.get("port") == "0-65535":
            return rule.get("outboundTag")
    return None


def switch_to(code: str) -> bool:
    """只走内核热切换。绝不重启 xray —— 重启会打断全部在建连接,是断网源头。

    热切换失败时宁可保持现状并告警,由人决定,也不自作主张重启。
    """
    if DRY_RUN:
        log(f"[试运行] 本应切换到 {code},未实际执行")
        return True
    hot = subprocess.run([XRAY_BIN, "api", "bo", f"-s={XRAY_API}",
                          f"-b={BALANCER_TAG}", code],
                         capture_output=True, text=True, timeout=15)
    if hot.returncode == 0:
        log(f"已热切换到 {code}(未重启)")
        return True
    log(f"热切换失败({(hot.stderr or hot.stdout).strip()[-120:]});"
        f"按不断网原则不回退到重启,保持现状")
    return False


def _switch_via_script(code: str) -> bool:
    try:
        r = subprocess.run([sys.executable, SWITCH_SCRIPT, code],
                           capture_output=True, text=True, timeout=60)
    except Exception as exc:
        log(f"切换调用异常:{exc}")
        return False
    if r.returncode != 0:
        log(f"切换失败:{(r.stderr or r.stdout).strip()[-300:]}")
        return False
    log(f"已切换到 {code}")
    return True


# —— 通知 ——
def feishu(conf: dict, text: str) -> None:
    """走飞书机器人应用的 IM 接口,与 A2 的 panai-monitor 同一个群、同一套凭据。

    conf.host_label(如"[笔记本]")会加在正文最前面:spark02 与笔记本各跑一份守护、
    同一个机器人发消息,不标来源就分不清是哪台在切换。
    """
    if not conf or not conf.get("app_id"):
        return
    label = (conf.get("host_label") or "").strip()
    if label:
        text = f"{label} {text}"
    base = conf.get("base", "https://open.feishu.cn")
    try:
        token_req = urllib.request.Request(
            base + "/open-apis/auth/v3/tenant_access_token/internal",
            data=json.dumps({"app_id": conf["app_id"],
                             "app_secret": conf["app_secret"]}).encode(),
            headers={"Content-Type": "application/json"})
        token = json.loads(urllib.request.urlopen(token_req, timeout=15).read())["tenant_access_token"]
        body = {"receive_id": conf["chat_id"], "msg_type": "text",
                "content": json.dumps({"text": text}, ensure_ascii=False)}
        msg_req = urllib.request.Request(
            base + "/open-apis/im/v1/messages?receive_id_type=chat_id",
            data=json.dumps(body, ensure_ascii=False).encode(),
            headers={"Authorization": "Bearer " + token,
                     "Content-Type": "application/json"}, method="POST")
        urllib.request.urlopen(msg_req, timeout=20).read()
    except Exception as exc:
        log(f"飞书推送失败:{type(exc).__name__}")


def describe(code: str, quota, reachable: bool) -> str:
    if quota is None:
        used = "额度未知(无厂商凭据)"
    else:
        # 两条取数路径都按厂商口径:KiwiVM 与 Kuroit 的控制台都标"GB"而实为 1024 进制,
        # 这里跟控制台一致(用户 2026-09-23 定显示单位;2026-11-17 定 Kuroit 改二进制)。
        used = (f"{quota['used_gib']:.0f}/{quota['plan_gib']:.0f} {quota.get('unit', 'GB')}"
                f" · {quota['pct']:.1f}%")
        if quota["suspended"]:
            used += " · 厂商已暂停"
    return f"{code}:{used} · 出口{'通' if reachable else '不通'}"


def maybe_daily_snapshot(cfg, state, notify, lines, active, pinned_code=None, now=None):
    """每天推一次四台状态快照到飞书(默认 09:00 后的第一轮),不依赖切换事件。

    守护只在切换时才说话,平时看不到额度走势(用户 2026-09-23 提出)。
    快照让人每天扫一眼就知道各台额度和当前出口。发送记录存在 state 的
    last_snapshot_date:重启或漏跑不会重复发,也不补发昨天的。
    配置 daily_snapshot: false 关闭;{"hour": N} 改时刻;缺省 09:00 开启。
    """
    conf = cfg.get("daily_snapshot", {})
    if conf is False or (isinstance(conf, dict) and conf.get("enabled") is False):
        return False
    hour = int(conf.get("hour", 9)) if isinstance(conf, dict) else 9
    t = now or time.localtime()
    today = time.strftime("%Y-%m-%d", t)
    if t.tm_hour < hour or state.get("last_snapshot_date") == today:
        return False
    if DRY_RUN:
        log(f"[dry-run] 本应推送每日快照({today})")
        return False
    tail = f"当前出口 {active}"
    if pinned_code and pinned_code == active:
        tail += "（托盘钉住,守护尊重）"
    feishu(notify, f"🔵 每日巡检快照 {today}\n" + "\n".join(lines) + "\n" + tail)
    state["last_snapshot_date"] = today
    log(f"已推送每日快照({today})")
    return True


def main() -> int:
    cfg = load_json(CONFIG_PATH)
    if not cfg:
        log(f"读不到配置 {CONFIG_PATH}")
        return 1
    chain = cfg.get("chain") or []
    nodes = cfg.get("nodes") or {}
    switch_pct = cfg.get("switch_threshold_pct", 95)
    return_pct = cfg.get("return_threshold_pct", 90)
    max_fail = cfg.get("probe_failures_before_switch", 3)
    notify = cfg.get("feishu") or {}

    state = load_json(STATE_PATH, {})
    cache = state.get("quota_cache", {})
    fails = state.get("probe_failures", {})

    override, selected = balancer_state(chain)
    active = override or selected or current_node(chain)
    if active not in chain:
        log(f"当前出口 {active!r} 不在链条内,不介入")
        return 0

    # 人工手动切换检测:balancer 的 override 字段分不清"是本守护自己
    # 覆盖钉住的"还是"人在托盘里手动钉住的" —— 两者走的是同一个
    # xray api bo。因此本守护把自己每次主动设置的目标记在 daemon_set_to
    # 里;一旦发现实际 override 与它不一致,就认定是外部(托盘)手动改的,
    # 本轮尊重人工选择,不做"回归主节点"。托盘选自动选路会清空 override,
    # 那时 override 为空,不算人工干预,照常走全自动逻辑。
    daemon_set_to = state.get("daemon_set_to", chain[0] if chain else None)
    manual_override = bool(override) and override != daemon_set_to

    # 逐节点体检
    quotas, reachable, lines = {}, {}, []
    for code in chain:
        node = nodes.get(code, {})
        quotas[code] = quota_for(code, node, cache)
        reachable[code] = egress_ok(code, node)
        lines.append(describe(code, quotas[code], reachable[code]))
    log(" | ".join(lines))
    # 每日快照:所有后续分支都会 save_state,这里只改 state 不单独落盘
    maybe_daily_snapshot(cfg, state, notify, lines, active, read_pin())

    # 持久化的手动钉住:托盘把用户的选择写在 PIN_PATH。
    # 必须先完成体检，再补回运行时 override；不可用的 pin 立即释放，
    # 不能把它重新切回来后才发现故障。
    raw_pin = read_pin()
    pinned, restore_ok = validate_pin(raw_pin, chain, reachable, fails, max_fail)
    if pinned:
        manual_override = True
        if override != pinned:
            if restore_ok:
                log(f"手动钉住 {pinned} 在运行时已丢失(override={override!r}),补回")
                if switch_to(pinned):
                    override = active = pinned
            else:
                log(f"手动钉住 {pinned} 在运行时已丢失,但本轮探测失败,不补回")
    elif raw_pin and override == raw_pin:
        # pin 已被 validate_pin 释放，但内核 override 仍指向失效节点；
        # 不把这个已失效的运行时状态误认成用户仍在主动选择。
        manual_override = False

    # 当前节点探测失败计数(连续)
    if reachable[active]:
        fails[active] = 0
    else:
        fails[active] = fails.get(active, 0) + 1
    # 钉住的不是当前出口时(运行时状态丢失且它正探测失败),也要给它计数,
    # 否则一台已经死掉的钉住节点永远到不了释放阈值,守护会一直"尊重人工选择"
    # 而不回归主节点。
    if pinned and pinned != active:
        fails[pinned] = 0 if restore_ok else fails.get(pinned, 0) + 1

    q = quotas[active]
    reasons = []
    if q and q["pct"] >= switch_pct:
        reasons.append(f"用量 {q['pct']:.1f}% 已达 {switch_pct}%")
    if q and q["suspended"]:
        reasons.append("厂商已暂停服务")
    if fails.get(active, 0) >= max_fail:
        reasons.append(f"出口连续 {fails[active]} 次探测失败")

    def usable(code: str) -> bool:
        if code == active:
            return False
        qq = quotas[code]
        if qq and (qq["suspended"] or qq["pct"] > return_pct):
            return False
        return reachable[code]

    if not reasons:
        if manual_override:
            log(f"出口为 {active},与本守护上次主动设置的 {daemon_set_to} 不符,"
                "判定为人工手动切换(如托盘钉住);本轮尊重人工选择,不执行'回归主节点'")
            state.update(quota_cache=cache, probe_failures=fails)
            save_state(state)
            return 0
        # 当前节点健康:若链条中更靠前的节点已恢复(如额度重置),回归主节点
        for code in chain:
            if code == active:
                break
            if usable(code):
                log(f"链条更优节点 {code} 已恢复,回切")
                if switch_to(code):
                    feishu(notify, f"🔵 出口回归 {code}（{active} 之前的更优节点已恢复）\n"
                                    + "\n".join(lines))
                    state.update(quota_cache=cache, probe_failures=fails,
                                 daemon_set_to=code,
                                 last_switch={"to": code, "at": time.strftime("%F %T"),
                                              "reason": "更优节点恢复"})
                    save_state(state)
                return 0
        state.update(quota_cache=cache, probe_failures=fails, daemon_set_to=active)
        save_state(state)
        return 0

    # 需要让位:沿链条取当前节点之后第一个可用者,绕回链首继续找
    order = chain[chain.index(active) + 1:] + chain[:chain.index(active)]
    target = next((c for c in order if usable(c)), None)
    if not target:
        log("链条内无可用节点,保持现状并告警")
        feishu(notify, "🔴 全部节点均不可用或已超额,出口保持在 "
                        f"{active}（原因:{'; '.join(reasons)}）\n" + "\n".join(lines))
        state.update(quota_cache=cache, probe_failures=fails)
        save_state(state)
        return 0

    log(f"{active} 让位({'; '.join(reasons)}) -> {target}")
    # 被钉的那台正是要让位的这台 —— 先释放钉住,否则下一轮又会把它补回来,
    # 形成每分钟一次的来回抖(还会刷两条飞书)。
    released = ""
    if read_pin() == active:
        clear_pin(f"{active} 不可用:{'; '.join(reasons)}")
        released = f"\n已释放对 {active} 的手动钉住 —— 需要的话在托盘里重新选。"
    if switch_to(target):
        feishu(notify, f"🟠 出口已自动切换：{active} → {target}\n"
                        f"原因：{'; '.join(reasons)}{released}\n" + "\n".join(lines))
        fails[active] = 0
        state.update(quota_cache=cache, probe_failures=fails, daemon_set_to=target,
                     last_switch={"from": active, "to": target,
                                  "at": time.strftime("%F %T"),
                                  "reason": "; ".join(reasons)})
    else:
        feishu(notify, f"🔴 需要从 {active} 切到 {target} 但切换失败,请人工介入\n"
                        f"原因：{'; '.join(reasons)}")
        state.update(quota_cache=cache, probe_failures=fails)
    save_state(state)
    return 0


if __name__ == "__main__":
    sys.exit(main())
