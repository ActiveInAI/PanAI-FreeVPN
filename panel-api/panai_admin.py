#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2021 PanAI
# PanAI-FreeVPN 管理动作层 —— 防火墙(nftables)拉黑/解封 + 每IP流量计量 + 每账号最大IP自动封。
# 选型(用户拍板):拉黑=防火墙全局封(内核 drop 到 VPN 端口),瞬时、免重启、抗 xray 重启、三节点同步。
# 表 inet panai_gate:block4/6=黑名单集;up/down4/6=每源IP动态计数器(上/下行字节)。
# 黑名单持久化在 /etc/panai-panel/ip-blocklist.json;每轮采集 ensure+sync(自愈重启/flush)。
import ipaddress
import json
import os
import subprocess
import threading
import time
from pathlib import Path

CFG = {}
_LOCK = threading.RLock()
NFT = "inet panai_gate"
PORT = "443"
# 令牌桶速率。实测(2026-08-22,A2,单条 TCP 下载 5MB):
#   限速前 1966 KB/s → 限速中 162 KB/s → 解除后 1875 KB/s
# 稳态高于标称值,原因是 GSO 大段配合默认突发额度会整段放行。
# 没有把标称值改小去凑那个数 —— 那是拿一次测量去拟合。文档按实测写。
RATE = "100 kbytes/second"

# 建表脚本(幂等:表在就跳过)。注意 nft 用大量 {},故用 .replace 注入,勿用 str.format。
_SETUP = (
    "nft list table __T__ >/dev/null 2>&1 || nft -f - <<'NFTEOF'\n"
    "table __T__ {\n"
    "  set block4 { type ipv4_addr; }\n"
    "  set block6 { type ipv6_addr; }\n"
    "  set node4  { type ipv4_addr; }\n"
    "  set node6  { type ipv6_addr; }\n"
    "  set up4   { type ipv4_addr; flags dynamic; size 65535; counter; }\n"
    "  set up6   { type ipv6_addr; flags dynamic; size 65535; counter; }\n"
    "  set down4 { type ipv4_addr; flags dynamic; size 65535; counter; }\n"
    "  set down6 { type ipv6_addr; flags dynamic; size 65535; counter; }\n"
    "  chain block_in { type filter hook input priority -5; policy accept;\n"
    "    tcp dport __P__ ip  saddr @block4 drop\n"
    "    tcp dport __P__ ip6 saddr @block6 drop\n"
    "  }\n"
    "  chain node_in { type filter hook input priority -6; policy accept;\n"
    "    tcp dport __P__ ip  saddr @node4 drop\n"
    "    tcp dport __P__ ip6 saddr @node6 drop\n"
    "  }\n"
    "  chain acct_in { type filter hook input priority 5; policy accept;\n"
    "    tcp dport __P__ update @up4 { ip saddr }\n"
    "    tcp dport __P__ update @up6 { ip6 saddr }\n"
    "  }\n"
    "  chain acct_out { type filter hook output priority 5; policy accept;\n"
    "    tcp sport __P__ update @down4 { ip daddr }\n"
    "    tcp sport __P__ update @down6 { ip6 daddr }\n"
    "    tcp sport __P__ ip  daddr @throttle4 meter thr_dn4 size 65535"
    " { ip  daddr limit rate over __R__ } drop\n"
    "    tcp sport __P__ ip6 daddr @throttle6 meter thr_dn6 size 65535"
    " { ip6 daddr limit rate over __R__ } drop\n"
    "  }\n"
    "  set throttle4 { type ipv4_addr; }\n"
    "  set throttle6 { type ipv6_addr; }\n"
    "  chain throttle_in { type filter hook input priority -4; policy accept;\n"
    "    tcp dport __P__ ip  saddr @throttle4 meter thr_up4 size 65535"
    " { ip  saddr limit rate over __R__ } drop\n"
    "    tcp dport __P__ ip6 saddr @throttle6 meter thr_up6 size 65535"
    " { ip6 saddr limit rate over __R__ } drop\n"
    "  }\n"
    "}\n"
    "NFTEOF\n"
    # 上面的建表只在"表不存在"时跑。四台现役节点的表早就建好了,
    # 而限速集合与规则当初是手工加的、从没进过这个模板 ——
    # 于是它们只活在内核里,代码里重建不出来。表一旦被清掉,
    # `nft add element throttle4` 会因集合不存在而失败,错误还被 2>/dev/null 吞掉:
    # 限速静默消失,没有任何人会知道。所以这里再补一段**无条件**的幂等补齐,
    # 让老节点也长出这些设施。
    "nft list set __T__ throttle4 >/dev/null 2>&1 || "
    "nft add set __T__ throttle4 '{ type ipv4_addr; }' 2>/dev/null\n"
    "nft list set __T__ throttle6 >/dev/null 2>&1 || "
    "nft add set __T__ throttle6 '{ type ipv6_addr; }' 2>/dev/null\n"
    "nft list set __T__ node4 >/dev/null 2>&1 || "
    "nft add set __T__ node4 '{ type ipv4_addr; }' 2>/dev/null\n"
    "nft list set __T__ node6 >/dev/null 2>&1 || "
    "nft add set __T__ node6 '{ type ipv6_addr; }' 2>/dev/null\n"
    "nft list chain __T__ node_in >/dev/null 2>&1 || { "
    "nft add chain __T__ node_in "
    "'{ type filter hook input priority -6; policy accept; }' 2>/dev/null; "
    "nft add rule __T__ node_in tcp dport __P__ ip saddr @node4 drop 2>/dev/null; "
    "nft add rule __T__ node_in tcp dport __P__ ip6 saddr @node6 drop 2>/dev/null; }\n"
    "nft list chain __T__ throttle_in >/dev/null 2>&1 || { "
    "nft add chain __T__ throttle_in "
    "'{ type filter hook input priority -4; policy accept; }' 2>/dev/null; "
    "nft add rule __T__ throttle_in tcp dport __P__ ip saddr @throttle4 "
    "meter thr_up4 size 65535 '{ ip saddr limit rate over __R__ }' drop 2>/dev/null; "
    "nft add rule __T__ throttle_in tcp dport __P__ ip6 saddr @throttle6 "
    "meter thr_up6 size 65535 '{ ip6 saddr limit rate over __R__ }' drop 2>/dev/null; }\n"
).replace("__T__", NFT).replace("__P__", PORT).replace("__R__", RATE)


def init(cfg):
    global CFG
    CFG = cfg
    CFG.setdefault("xray_bin", "/usr/local/bin/xray")
    CFG.setdefault("xray_api", "127.0.0.1:10085")
    CFG.setdefault("inbound_tag", "vless-in")
    CFG.setdefault("node_ssh_key", "/root/.ssh/id_ed25519")
    CFG.setdefault("roster", "/etc/panai-panel/roster.json")


def _store_dir():
    return Path(CFG.get("roster", "/etc/panai-panel/roster.json")).parent


def _p(n):
    return _store_dir() / n


def _load(n, d):
    try:
        return json.loads(_p(n).read_text(encoding="utf-8"))
    except Exception:
        return d


def _save(n, o):
    try:
        d = _store_dir()
        d.mkdir(parents=True, exist_ok=True)
        t = d / (n + ".tmp")
        t.write_text(json.dumps(o, ensure_ascii=False), encoding="utf-8")
        os.replace(t, d / n)
    except Exception:
        pass


def _nodes():
    ns = CFG.get("nodes")
    if ns:
        return ns
    n = dict(CFG.get("node", {}))
    n.setdefault("local", True)
    return [n]


def _run(node, cmd, timeout=22):
    key = CFG.get("node_ssh_key", "/root/.ssh/id_ed25519")
    try:
        if node.get("local"):
            r = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True, timeout=timeout)
        else:
            r = subprocess.run(
                ["ssh", "-i", key, "-o", "StrictHostKeyChecking=no", "-o", "ConnectTimeout=8",
                 "-o", "BatchMode=yes", "-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=3",
                 f"root@{node['address']}", cmd],
                capture_output=True, text=True, timeout=timeout)
        return r.returncode, (r.stdout or "")
    except Exception:
        return 1, ""


# ---------- IP 校验/分类 ----------
def valid_ip(ip):
    try:
        ipaddress.ip_address(ip)
        return True
    except Exception:
        return False


def _split(ips):
    v4, v6 = [], []
    for ip in ips:
        try:
            (v6 if ipaddress.ip_address(ip).version == 6 else v4).append(ip)
        except Exception:
            pass
    return v4, v6


# ---------- 黑名单存储 ----------
def load_blocklist():
    return _load("ip-blocklist.json", {})


def _save_blocklist(b):
    _save("ip-blocklist.json", b)


# ---------- 单节点:建表 + 同步黑名单 + 读流量(尽量 1 次 ssh) ----------
def firewall_pass(node, ips4, ips6, thr4=(), thr6=(), node4=(), node6=()):
    parts = [_SETUP]
    # 自有节点不应作为另一节点的上游。先在入口丢弃，避免同一账号
    # 在节点之间串联、流量重复计量后才由告警层封掉整个账号。
    parts.append(f"nft flush set {NFT} node4 2>/dev/null")
    parts.append(f"nft flush set {NFT} node6 2>/dev/null")
    if node4:
        parts.append(f"nft add element {NFT} node4 {{ {', '.join(node4)} }} 2>/dev/null")
    if node6:
        parts.append(f"nft add element {NFT} node6 {{ {', '.join(node6)} }} 2>/dev/null")
    parts.append(f"nft flush set {NFT} block4 2>/dev/null")
    parts.append(f"nft flush set {NFT} block6 2>/dev/null")
    if ips4:
        parts.append(f"nft add element {NFT} block4 {{ {', '.join(ips4)} }} 2>/dev/null")
    if ips6:
        parts.append(f"nft add element {NFT} block6 {{ {', '.join(ips6)} }} 2>/dev/null")
    # 限速名单同样 flush+重建:节点重启或规则被清之后,下一轮自动恢复。
    # 逐次下发的话,丢了就永久丢了,而限速静默失效比没有限速更糟。
    parts.append(f"nft flush set {NFT} throttle4 2>/dev/null")
    parts.append(f"nft flush set {NFT} throttle6 2>/dev/null")
    if thr4:
        parts.append(f"nft add element {NFT} throttle4 {{ {', '.join(thr4)} }} 2>/dev/null")
    if thr6:
        parts.append(f"nft add element {NFT} throttle6 {{ {', '.join(thr6)} }} 2>/dev/null")

    parts.append(f"nft -j list table {NFT} 2>/dev/null")
    rc, out = _run(node, "\n".join(parts))
    return _parse_traffic(out)


def _parse_traffic(out):
    try:
        d = json.loads(out[out.index("{"):])
    except Exception:
        return {}
    res = {}
    for item in d.get("nftables", []):
        s = item.get("set")
        if not s:
            continue
        nm = s.get("name", "")
        if nm not in ("up4", "up6", "down4", "down6"):
            continue
        dirn = "up" if nm.startswith("up") else "down"
        for el in s.get("elem", []):
            try:
                e = el["elem"]
                ip = e["val"]
                cnt = e["counter"]
                r = res.setdefault(ip, {"up": 0, "down": 0})
                r[dirn] += int(cnt.get("bytes", 0))
            except Exception:
                continue
    return res


# ---------- 即时:把黑名单同步到所有节点(手动封/解封后调用) ----------
def load_throttle():
    return _load("ip-throttle.json", {})


def _save_throttle(t):
    _save("ip-throttle.json", t)


def set_throttle(ip, on, reason="", nodes=None):
    """把 IP 加入/移出限速名单。nodes 为适用的节点码列表,None/空 = 全部节点。

    按节点区分是必要的:每节点配额用满时只该在那一台上限速,换个节点继续满速 ——
    全局限速会把"每节点配额"变成"用满一台就到处都慢",与设计相反。
    """
    with _LOCK:
        t = load_throttle()
        if on:
            cur = t.get(ip)
            want = sorted(nodes or [])
            if cur and sorted(cur.get("nodes") or []) == want:
                return False
            t[ip] = {"since": (cur or {}).get("since") or int(time.time()),
                     "reason": reason, "nodes": want}
        else:
            if ip not in t:
                return False
            t.pop(ip, None)
        _save_throttle(t)
    return True


# ---------- 账号级限速(配额/到期):账号的 IP 会变,每轮按当前在线 IP 重算 ----------
def load_account_throttle():
    return _load("account-throttle.json", {})


def set_account_throttle(uuid, on, reason="", nodes=None):
    with _LOCK:
        a = load_account_throttle()
        if on:
            cur = a.get(uuid)
            want = sorted(nodes or [])
            if cur and sorted(cur.get("nodes") or []) == want:
                return False
            a[uuid] = {"since": (cur or {}).get("since") or int(time.time()),
                       "reason": reason, "nodes": want}
        else:
            if uuid not in a:
                return False
            a.pop(uuid, None)
        _save("account-throttle.json", a)
    return True


def sync_all(immediate=True):
    blocks = load_blocklist()
    v4, v6 = _split(blocks.keys())
    node4, node6 = _split(str(n.get("address")) for n in _nodes()
                          if valid_ip(str(n.get("address") or "")))
    thr = load_throttle()
    traf = {}
    per_node = {}
    for n in _nodes():
        code = n.get("code") or n.get("address") or ""
        mine = [ip for ip, d in thr.items()
                if not (d.get("nodes") or []) or code in (d.get("nodes") or [])]
        t4, t6 = _split(mine)
        t = firewall_pass(n, v4, v6, t4, t6, node4, node6)
        per_node[n.get("code") or n.get("address") or "node"] = t
        for ip, b in t.items():
            r = traf.setdefault(ip, {"up": 0, "down": 0})
            r["up"] += b["up"]
            r["down"] += b["down"]
    _save("ip-traffic.json", traf)          # 当前(自建表起)每IP计数,给看板实时列
    try:
        _accumulate(per_node)               # 长期累计+按日入库(抗计数器重置)
    except Exception:
        pass
    return traf


def _accumulate(per_node):
    """按 (节点,IP) 差分 nft 计数器→累加到长期总量 + 当日桶;计数器重置(现值<上次)时按现值计。"""
    with _LOCK:
        last = _load("ip-traffic-last.json", {})
        total = _load("ip-traffic-total.json", {})
        daily = _load("ip-traffic-daily.json", {})
        now = int(time.time())
        today = time.strftime("%Y-%m-%d", time.localtime(now))
        day = daily.setdefault(today, {})
        for code, t in per_node.items():
            ln = last.setdefault(code, {})
            for ip, b in t.items():
                pu, pd = ln.get(ip, {}).get("up", 0), ln.get(ip, {}).get("down", 0)
                cu, cd = int(b.get("up", 0)), int(b.get("down", 0))
                du = cu - pu if cu >= pu else cu
                dd = cd - pd if cd >= pd else cd
                ln[ip] = {"up": cu, "down": cd}
                if du or dd:
                    tt = total.setdefault(ip, {"up": 0, "down": 0, "first": now, "last": now})
                    tt["up"] += du
                    tt["down"] += dd
                    tt["last"] = now
                    dd2 = day.setdefault(ip, {"up": 0, "down": 0})
                    dd2["up"] += du
                    dd2["down"] += dd
        for k in sorted(daily.keys())[:-120]:   # 只留最近 120 天
            daily.pop(k, None)
        _save("ip-traffic-last.json", last)
        _save("ip-traffic-total.json", total)
        _save("ip-traffic-daily.json", daily)


# ---------- 管理动作 ----------
def block_ip(ip, reason="", by="admin", uuid=None, auto=False):
    if not valid_ip(ip):
        raise ValueError("非法 IP")
    with _LOCK:
        b = load_blocklist()
        b[ip] = {"reason": reason or ("自动封禁" if auto else "手动拉黑"),
                 "ts": int(time.time()), "by": by, "uuid": uuid, "auto": bool(auto)}
        _save_blocklist(b)
    sync_all()
    return {"ok": True, "ip": ip, "blocked": True}


def unblock_ip(ip):
    with _LOCK:
        b = load_blocklist()
        existed = b.pop(ip, None)
        _save_blocklist(b)
    sync_all()
    return {"ok": True, "ip": ip, "blocked": False, "existed": bool(existed)}


# ---------- 每账号最大并发 IP:超出自动封(保留最早连接的,封最新的) ----------
ACTIVE_WINDOW = 300  # 秒:超过这个时间没有活跃的 IP 不计入并发


def enforce_max_ips(online, history, roster):
    changed = []
    with _LOCK:
        b = load_blocklist()
        for uuid, meta in (roster or {}).items():
            try:
                mx = int(meta.get("max_ips") or 0)
            except Exception:
                mx = 0
            if mx <= 0:
                continue
            # 只计最近 ACTIVE_WINDOW 秒内仍活跃的 IP。出口 IP 变更(如宽带重拨)时
            # 旧 IP 的会话会残留在 online 里,不过滤就会把刚接入的新 IP 误判为超限。
            _now = int(time.time())
            _cur = online.get(uuid, {}).get("ips", {}) or {}
            ips = [ip for ip, d in _cur.items()
                   if ip not in b
                   and _now - int((d or {}).get("last") or 0) <= ACTIVE_WINDOW]
            if len(ips) <= mx:
                continue
            h = (history.get(uuid, {}) or {}).get("ips", {})
            ips.sort(key=lambda ip: (h.get(ip) or {}).get("first", 1 << 62))  # 最早的在前
            for ip in ips[mx:]:
                b[ip] = {"reason": f"自动:账号「{meta.get('name', uuid[:8])}」超过最大并发 IP 数 {mx}",
                         "ts": int(time.time()), "by": "auto", "uuid": uuid, "auto": True}
                changed.append(ip)
        if changed:
            _save_blocklist(b)
    return changed


# ---------- 踢下线:rmu+adu(断当前连接,uuid 不变可重连) ----------
def kick(uuid):
    xbin, api, tag = CFG["xray_bin"], CFG["xray_api"], CFG["inbound_tag"]
    key = CFG.get("node_ssh_key", "/root/.ssh/id_ed25519")
    ok = 0
    # 取该 uuid 的 client 定义(用于重新加回)
    client = {"id": uuid, "email": uuid, "level": 0}
    for n in _nodes():
        try:
            # 删(断连)
            _run(n, f"{xbin} api rmu -s {api} -tag={tag} {uuid}", timeout=15)
            # 立刻加回(允许重连)—— 经临时文件 adu
            fd = f"/tmp/.panai-kick-{uuid}.json"
            ib = json.dumps({"inbounds": [{"tag": tag, "settings": {"clients": [client]}}]})
            if n.get("local"):
                Path(fd).write_text(ib)
                _run(n, f"{xbin} api adu -s {api} {fd}; rm -f {fd}", timeout=15)
            else:
                _run(n, f"cat > {fd} <<'J'\n{ib}\nJ\n{xbin} api adu -s {api} {fd}; rm -f {fd}", timeout=18)
            ok += 1
        except Exception:
            pass
    return {"ok": True, "uuid": uuid, "nodes": ok}
