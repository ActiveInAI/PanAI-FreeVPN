#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# PanAI-FreeVPN — 客户端离线自检与修复引擎
# Copyright (C) 2021 PanAI
"""托盘「诊断与修复」的判据与处置,独立成模块以便被测试覆盖。

## 为什么要独立出来

原先这套逻辑埋在 tray.py 的一个闭包里,没有任何测试能碰到它。后果是
2026-09-07 那次事故:成功判据写着 `a[5] == "manual"`(要求系统代理为手动),
而同一份报告里写着"系统代理已退役,none 属正常" —— 判据与它自己的说明
互相矛盾,修复成功时必然报"请看详情弹窗"。这种错误只要有一条测试就会被挡住。

## 两条设计红线

**一、修复绝不改变用户意图。**
用户选了哪个节点、用哪种模式,是用户的决定。同一天那次事故里,"修复"调用的
特权脚本第一件事是 `xray-default lax` —— 它把用户选定的出口重置成 LA1,
顺带把自动选路规则整条删掉,换成一条指向 `proxy-la` 的规则。而本机配置的
出站叫 USA-LAX-A1/A2、NLD-AMS-A1、NZL-AKL-A1,根本没有 proxy-la。
一个会把用户的选择悄悄改掉、还可能改成不存在的目标的动作,不配叫修复。

因此本模块的修复只做两类事:
  · 把**明确坏掉**的东西恢复到设计态(服务没起、路由指向不存在的出站);
  · 重启。
不碰:节点选择、模式选择、任何用户可见的偏好。

**二、判据必须能失败。**
每条检查都要能在目标真的坏掉时变红。"服务 active + 端口在听"这两条看起来
覆盖面很大,实际什么都保证不了 —— 那次事故里两条都是绿的,而流量正被送往
一个不存在的出站。所以判据要一直查到"路由指向的东西是否真实存在"。

## 全程离线

不发任何网络请求,断网也能跑。联网侧的实测在 vpn-diagnose.py,是另一件事。
"""
import json
import os
import re
import socket
import subprocess
from pathlib import Path

CLIENT_CONFIG = Path("/etc/xray-client/config.json")
IDENTITY = Path("/etc/xray-client/identity.json")
XRAY_BIN = "/usr/local/bin/xray-client"
XRAY_SERVICE = "xray-client"
TUN_SERVICE = "panai-freevpn-xray-tun.service"
TUN_CONFIG = Path("/etc/sing-box/panai-freevpn-xray-tun.json")
TUN_IFACE = "panai-freevpn"
AUTO_INBOUNDS = ("socks-auto", "http-auto")
BALANCER_TAG = "auto"
# 客户端内核下限。低于它,服务端的 VLESS Encryption(ML-KEM-768)握不上手。
KERNEL_MIN = (26, 3, 27)

SEV_FATAL = "fatal"      # 现在就用不了
SEV_DEGRADED = "degraded"  # 还能用,但某项保障已失效(例如自动故障切换没了)
SEV_NOTE = "note"        # 只是提示


class Result:
    """一条检查的结论。

    ok 有**三种**取值,不是两种:
        True  —— 核对过,是好的
        False —— 核对过,是坏的
        None  —— **没能核对**(文件读不到、命令不可用)

    第三种必须单独存在。把"没看到"折成 True 是假绿灯,折成 False 是误报;
    本项目两种都栽过 —— 空结果被当成"这个节点没有流量"记进账,
    以及判据看错层把一个正常状态报成故障(2026-09-07 我自己就干了一次:
    在 xray-client 配置里找 TUN 层才有的节点豁免规则)。

    repair 为 None 表示"本模块不替你修这一条" —— 通常是因为修它就等于
    替用户做决定(换节点、换模式),那不是修复该干的事。
    """

    def __init__(self, cid, name, ok, detail="", severity=SEV_FATAL, repair=None):
        self.id, self.name, self.ok = cid, name, ok
        self.detail, self.severity, self.repair = detail, severity, repair

    @property
    def failed(self):
        return self.ok is False        # None 不算失败,也不算通过

    def __repr__(self):
        state = {True: "OK", False: "FAIL", None: "UNKNOWN"}[self.ok]
        return f"<{self.id} {state} {self.name}>"


# ---------------- 底层探针(全部可注入,便于测试) ----------------
def _run(argv, timeout=15):
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except Exception as exc:
        return 1, f"{type(exc).__name__}: {exc}"


def service_active(name):
    rc, out = _run(["systemctl", "is-active", name], timeout=8)
    return out.strip() == "active"


def port_listening(port, host="127.0.0.1"):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(1)
        rc = s.connect_ex((host, int(port)))
        s.close()
        return rc == 0
    except Exception:
        return False


def read_config(path=CLIENT_CONFIG):
    """返回 (cfg, 错误原因)。读不到或解析不了都不抛异常 ——
    自检的职责是**报告**故障,不是自己也倒下。"""
    try:
        return json.loads(Path(path).read_text(encoding="utf-8")), ""
    except FileNotFoundError:
        return None, "配置文件不存在"
    except json.JSONDecodeError as exc:
        return None, f"JSON 解析失败:第 {exc.lineno} 行 {exc.msg}"
    except PermissionError:
        return None, "无权读取(配置为 root-only?)"
    except Exception as exc:
        return None, f"{type(exc).__name__}: {exc}"


def read_mode(state_path):
    try:
        return json.loads(Path(state_path).read_text(encoding="utf-8")).get("mode")
    except Exception:
        return None


# ---------------- 配置层判据 ----------------
def outbound_tags(cfg):
    return {o.get("tag") for o in (cfg.get("outbounds") or []) if o.get("tag")}


def _inbounds_of(rule):
    t = rule.get("inboundTag") or []
    return [t] if isinstance(t, str) else list(t)


def auto_route(cfg):
    """auto 入口(10808/10809)的第一条生效规则。

    返回 ("balancer", tag) / ("outbound", tag) / (None, "")。
    顺序敏感:routing 是第一条命中就生效,所以必须按顺序找,
    不能"配置里有 balancer 规则"就当它生效 —— 前面插一条更早的
    outboundTag 规则就把它彻底架空了,而这正是那次事故的做法。
    """
    for r in cfg.get("routing", {}).get("rules", []) or []:
        tags = _inbounds_of(r)
        if not any(a in tags for a in AUTO_INBOUNDS):
            continue
        if r.get("balancerTag"):
            return "balancer", r["balancerTag"]
        if r.get("outboundTag"):
            return "outbound", r["outboundTag"]
    return None, ""


def dangling_route_tags(cfg):
    """所有引用了**不存在的出站**的规则。返回 [(规则序号, tag)]。

    只查 auto 那一条是不够的:专用端口的规则、geoip 分流规则同样可能
    因为一次改名迁移而指向旧 tag,症状是"某个专用口连不上",
    而服务与端口全绿,查起来毫无头绪。
    """
    outs = outbound_tags(cfg)
    bad = []
    for i, r in enumerate(cfg.get("routing", {}).get("rules", []) or []):
        t = r.get("outboundTag")
        if t and t not in outs:
            bad.append((i, t))
    return bad


def dangling_balancer_selectors(cfg):
    """balancer 的 selector 里指向不存在出站的项。

    selector 少一个,自动选路就少一个候选,而且**不会报错** ——
    表现是"某个节点从来轮不到",没人会把它和配置联系起来。
    """
    outs = outbound_tags(cfg)
    bad = []
    for b in cfg.get("routing", {}).get("balancers", []) or []:
        for t in b.get("selector") or []:
            if t not in outs:
                bad.append((b.get("tag"), t))
    return bad


# 无 root 核对 TUN 豁免用的对照组:这些地址必须**有一个**确实被 TUN 抓走,
# 才能证明"端点走物理网卡"是豁免的功劳,而不是 TUN 压根没接管路由。
# 少了这个对照,TUN 全挂时四个端点也都"直连",判据会给出假绿灯 ——
# 本项目 2026-08-22 那批缺陷,大半就是这么长期没被发现的。
ROUTE_PROBE_CONTROLS = ("1.1.1.1", "8.8.8.8", "9.9.9.9")


def route_dev(ip):
    """问内核:去这个地址的包从哪个网卡出去。拿不到就返回 None。"""
    try:
        p = subprocess.run(["ip", "route", "get", str(ip)],
                           capture_output=True, text=True, timeout=5)
    except Exception:
        return None
    if p.returncode != 0:
        return None
    m = re.search(r"\bdev\s+(\S+)", p.stdout or "")
    return m.group(1) if m else None


def tun_exclusion_by_route(eps):
    """用路由裁决核对节点端点是否被 TUN 豁免,不需要 root。

    返回 (ok, detail)。ok 为 None 表示无法核对 —— 对照组没被 TUN 抓走,
    说明此刻 TUN 没在接管路由,这时候"端点直连"什么也证明不了。
    """
    captured = [c for c in ROUTE_PROBE_CONTROLS if route_dev(c) == TUN_IFACE]
    if not captured:
        return None, ("对照组无一被 TUN 接管,此时端点走物理网卡证明不了豁免生效")
    bad, unknown = [], []
    for ip in sorted(eps):
        dev = route_dev(ip)
        if dev is None:
            unknown.append(ip)
        elif dev == TUN_IFACE:
            bad.append(ip)
    if unknown:
        return None, "路由裁决取不到:" + "、".join(unknown)
    if bad:
        return False, "被 TUN 捕获(未豁免):" + "、".join(bad)
    return True, (f"{len(eps)} 个端点经路由裁决全部直连"
                  f"(对照组 {captured[0]} 确被 TUN 接管,判据非空转)")


def node_endpoints(cfg):
    """配置里全部节点出站的服务端地址。防二次代理与 TUN 豁免都要用它。"""
    out = set()
    for o in cfg.get("outbounds") or []:
        try:
            out.add(str(o["settings"]["vnext"][0]["address"]))
        except Exception:
            continue
    return out


def kernel_version(binary=XRAY_BIN):
    rc, out = _run([binary, "version"], timeout=10)
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", out or "")
    return tuple(int(x) for x in m.groups()) if m else None


# ---------------- 检查集 ----------------
def collect(cfg_path=CLIENT_CONFIG, mode_state=None, binary=XRAY_BIN):
    """跑一遍全部离线检查,返回 [Result]。不做任何修改。"""
    res = []
    add = res.append

    cfg, err = read_config(cfg_path)
    protected = cfg is None and err == "无权读取(配置为 root-only?)"
    add(Result("cfg.parse", "客户端配置可解析", None if protected else cfg is not None,
               "配置受保护，当前用户无法核验" if protected else err or "OK",
               SEV_NOTE if protected else SEV_FATAL, repair=None))

    # ---- 服务与端口 ----
    xray_ok = service_active(XRAY_SERVICE)
    add(Result("svc.xray", "xray-client 服务在跑", xray_ok,
               "active" if xray_ok else "未运行", SEV_FATAL, repair="restart_xray"))

    for p, label in ((10808, "SOCKS"), (10809, "HTTP")):
        ok = port_listening(p)
        add(Result(f"port.{p}", f"本机 {label} 口 {p} 在监听", ok,
                   "在听" if ok else "没在听", SEV_FATAL, repair="restart_xray"))

    mode = read_mode(mode_state) if mode_state else None
    want_tun = mode == "tun"
    tun_svc = service_active(TUN_SERVICE)
    tun_if = Path(f"/sys/class/net/{TUN_IFACE}").exists()
    if want_tun:
        add(Result("tun.service", "TUN 服务在跑(当前是 TUN 模式)", tun_svc,
                   "active" if tun_svc else "已停 —— 模式记录是 tun 但它没在跑",
                   SEV_FATAL, repair="restart_tun"))
        add(Result("tun.iface", f"TUN 网卡 {TUN_IFACE} 存在", tun_if,
                   "存在" if tun_if else "不存在", SEV_FATAL, repair="restart_tun"))
    else:
        # 非 TUN 模式下 TUN 不该活。原判据无条件要求它 active,
        # 于是代理模式下永远报错 —— 一条永远红的判据没人会再看。
        add(Result("tun.consistent", f"TUN 状态与模式一致(当前模式 {mode or '未知'})",
                   not tun_svc,
                   "未运行,符合当前模式" if not tun_svc
                   else "模式不是 tun,但 TUN 服务在跑 —— 两层同时接管会打架",
                   SEV_DEGRADED, repair="stop_tun"))

    if cfg is None:
        return res            # 配置读不到,后面的配置层判据无从谈起

    # ---- 配置层:这一段才是那次事故唯一能被抓住的地方 ----
    kind, tag = auto_route(cfg)
    outs = outbound_tags(cfg)
    if kind is None:
        add(Result("route.auto", "自动入口有生效的路由", False,
                   "routing 里没有任何规则覆盖 socks-auto/http-auto",
                   SEV_FATAL, repair="restore_balancer"))
    elif kind == "outbound" and tag not in outs:
        add(Result("route.auto", "自动入口指向的出站真实存在", False,
                   f"指向 `{tag}`,而出站里没有这个 tag(现有 {sorted(outs)})"
                   " —— 自动选路与故障切换已失效",
                   SEV_FATAL, repair="restore_balancer"))
    elif kind == "outbound":
        add(Result("route.auto", "自动入口指向的出站真实存在", True,
                   f"已钉在 {tag}(有人主动选了节点,合理;此时不跟随自动选路)",
                   SEV_NOTE, repair=None))
    else:
        ok = any(b.get("tag") == tag
                 for b in cfg.get("routing", {}).get("balancers", []) or [])
        add(Result("route.auto", "自动入口跟随的 balancer 存在", ok,
                   f"balancerTag={tag}" + ("" if ok else " —— 但没有这个 balancer"),
                   SEV_FATAL, repair="restore_balancer"))

    bad = dangling_route_tags(cfg)
    add(Result("route.dangling", "所有路由规则指向的出站都存在", not bad,
               "、".join(f"规则#{i}→{t}" for i, t in bad) if bad else
               f"{len(cfg.get('routing', {}).get('rules', []) or [])} 条规则全部有效",
               SEV_FATAL, repair=None))

    badsel = dangling_balancer_selectors(cfg)
    add(Result("route.selector", "balancer 候选出站都存在", not badsel,
               "、".join(f"{b}→{t}" for b, t in badsel) if badsel else
               "候选完整 —— 少一个不会报错,只会让那个节点永远轮不到",
               SEV_DEGRADED, repair=None))

    # ---- 防二次代理:节点端点必须被 TUN 豁免 ----
    #
    # 这条判据的第一版写错了层:它在 **xray-client** 配置里找 direct 规则。
    # 而 xray 的 routing 只作用于**入站**流量,出站自己去连节点根本不过 routing,
    # 所以那里本来就不需要、也不会有这样的规则 —— 判据必然红,而目标其实是好的。
    # 客户端侧真正的豁免在 sing-box TUN 配置的 route_exclude_address 与
    # ip_cidr→direct 规则里(由 vpn-mode.build_config 生成)。
    eps = node_endpoints(cfg)
    if eps:
        tun_cfg, tun_err = read_config(TUN_CONFIG)
        if tun_cfg is None:
            # 那份配置是 root-only,用户身份读不到是**正常**的。但托盘正是以
            # 用户身份跑自检,若就此收工,这条最要紧的判据在托盘上永远是问号。
            # 改问内核路由裁决 —— 它不需要 root,而且比读配置更有力:
            # 读配置只证明"写对了",问路由证明"生效了"。
            if want_tun and tun_if:
                r_ok, r_detail = tun_exclusion_by_route(eps)
                add(Result("chain.tun_exclude", "节点端点已被 TUN 豁免(防二次代理)",
                           r_ok,
                           (r_detail if r_ok is not False else r_detail)
                           if r_ok is not None else
                           f"无法核对:{r_detail};配置也读不到({tun_err})",
                           SEV_DEGRADED, repair=None))
            else:
                add(Result("chain.tun_exclude", "节点端点已被 TUN 豁免(防二次代理)",
                           None, f"无法核对:{tun_err}(该配置为 root-only,"
                                 f"用 sudo 跑本自检可核对)", SEV_DEGRADED, repair=None))
        else:
            excl = set()
            for ib in tun_cfg.get("inbounds") or []:
                for a in ib.get("route_exclude_address") or []:
                    excl.add(str(a).split("/")[0])
            for r in tun_cfg.get("route", {}).get("rules", []) or []:
                if r.get("outbound") == "direct":
                    for c in (r.get("ip_cidr") or []):
                        excl.add(str(c).split("/")[0])
            missing = sorted(eps - excl)
            add(Result("chain.tun_exclude", "节点端点已被 TUN 豁免(防二次代理)",
                       not missing,
                       "未豁免:" + "、".join(missing) if missing else
                       f"{len(eps)} 个端点全部豁免", SEV_DEGRADED, repair=None))

    # ---- 内核版本 ----
    ver = kernel_version(binary)
    if ver:
        ok = ver >= KERNEL_MIN
        add(Result("kernel.version", "Xray 内核不低于服务端下限", ok,
                   "%d.%d.%d(下限 %d.%d.%d)" % (ver + KERNEL_MIN),
                   SEV_FATAL if not ok else SEV_NOTE, repair=None))

    return res


# ---------------- 修复动作 ----------------
def repair_restore_balancer(cfg_path=CLIENT_CONFIG, dry_run=False):
    """把 auto 入口恢复成跟随 balancer。

    这不是"替用户选节点" —— 恰恰相反,它是把被破坏的**自动选路**还回去。
    被删掉的那条规则是设计态:
        {"type":"field","inboundTag":["socks-auto","http-auto"],"balancerTag":"auto"}
    只在 auto 规则指向不存在的出站时才该调用它;指向有效出站
    (= 有人主动选了节点)时不动,那是用户的选择。
    """
    cfg, err = read_config(cfg_path)
    if cfg is None:
        return False, err
    kind, tag = auto_route(cfg)
    outs = outbound_tags(cfg)
    if kind == "outbound" and tag in outs:
        return False, f"auto 指向有效出站 {tag},属用户选择,不动"
    bal = [b.get("tag") for b in cfg.get("routing", {}).get("balancers", []) or []]
    if BALANCER_TAG not in bal:
        return False, f"配置里没有名为 {BALANCER_TAG} 的 balancer,无法恢复"
    rules = cfg.setdefault("routing", {}).setdefault("rules", [])
    kept = [r for r in rules
            if not any(a in _inbounds_of(r) for a in AUTO_INBOUNDS)]
    kept.insert(0, {"type": "field", "inboundTag": list(AUTO_INBOUNDS),
                    "balancerTag": BALANCER_TAG})
    cfg["routing"]["rules"] = kept
    if dry_run:
        return True, "（演练）将把 auto 入口恢复为跟随 balancer"
    p = Path(cfg_path)
    bak = p.with_suffix(f".json.bak-selfcheck-{os.getpid()}")
    bak.write_text(p.read_text(encoding="utf-8"), encoding="utf-8")
    tmp = p.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, p)
    return True, f"已恢复自动选路(原配置备份于 {bak.name})"


REPAIRS = {
    "restart_xray": (["systemctl", "restart", XRAY_SERVICE], "重启 xray-client"),
    "restart_tun": (["systemctl", "restart", TUN_SERVICE], "重启 TUN 服务"),
    "stop_tun": (["systemctl", "stop", TUN_SERVICE], "停掉不该运行的 TUN 服务"),
}


def summarize(results):
    """给人看的一段结论。fatal 优先,degraded 次之,note 只在全绿时才提。"""
    fatal = [r for r in results if r.failed and r.severity == SEV_FATAL]
    degraded = [r for r in results if r.failed and r.severity == SEV_DEGRADED]
    unknown = [r for r in results if r.ok is None]
    if fatal:
        head = f"❌ {len(fatal)} 项致命:现在就用不了"
    elif degraded:
        head = f"⚠ {len(degraded)} 项降级:还能用,但有保障已失效"
    elif unknown:
        head = f"✅ 已核对的全部通过（另有 {len(unknown)} 项无法核对）"
    else:
        head = "✅ 全部通过"
    return head, fatal, degraded, unknown


def format_report(results):
    head, fatal, degraded, unknown = summarize(results)
    lines = [head, ""]
    for r in results:
        # "无法核对"必须有自己的符号。用 ✅ 会变成假绿灯,用 ❌ 会变成误报,
        # 两者都会让人学会忽略这一行。
        mark = ("❓" if r.ok is None else
                "✅" if r.ok else ("❌" if r.severity == SEV_FATAL else "⚠"))
        lines.append(f"{mark} {r.name}\n     {r.detail}")
    if fatal or degraded:
        lines += ["", "可自动处置的:"]
        seen = set()
        for r in fatal + degraded:
            if r.repair and r.repair not in seen:
                seen.add(r.repair)
                lines.append("  · " + (REPAIRS.get(r.repair, ("", r.repair))[1]
                                       if r.repair in REPAIRS else
                                       {"restore_balancer": "恢复自动选路"}
                                       .get(r.repair, r.repair)))
        if not seen:
            lines.append("  （无 —— 这几项需要人判断,自动改会替你做决定）")
    return "\n".join(lines)


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser(description="PanAI-FreeVPN 客户端离线自检")
    ap.add_argument("--mode-state", default=str(
        Path.home() / ".local/share/panai-freevpn/mode.json"))
    ap.add_argument("--config", default=str(CLIENT_CONFIG))
    a = ap.parse_args()
    rs = collect(cfg_path=a.config, mode_state=a.mode_state)
    print(format_report(rs))
    # 退出码只由**核对过且是坏的**致命项决定。"无法核对"不该让 CI 变红,
    # 但它会在报告里以 ❓ 显式出现,不会被悄悄吞掉。
    raise SystemExit(1 if any(r.failed and r.severity == SEV_FATAL for r in rs) else 0)
