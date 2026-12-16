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

from node_policy import all_nodes as _policy_all_nodes
import panai_identity as _ident
import panai_safe

CFG = {}
import panai_ha_state as _state
_LOCK = threading.RLock()
NFT = "inet panai_gate"
PORT = "443"
# 令牌桶速率,两档。实测(2026-08-22,A2,单条 TCP 下载 5MB,当时单档 100KB/s):
#   限速前 1966 KB/s → 限速中 162 KB/s → 解除后 1875 KB/s
# 稳态高于标称值,原因是 GSO 大段配合默认突发额度会整段放行。
# 没有把标称值改小去凑那个数 —— 那是拿一次测量去拟合。文档按实测写。
#
# soft = 单节点额度用尽(10GB)/入网违规/账号到期 —— 慢但能干活;
# hard = 全节点合计额度用尽(300GB)—— 只留一条命,逼人来找管理员。
# 两档必须是两组独立的集合与规则:一条 nft 规则只能带一个速率,
# 想用一个集合表达两档,结果只会是其中一档静默失效。
RATE_SOFT = "1 mbytes/second"
RATE_HARD = "10 kbytes/second"
TIERS = ("soft", "hard")
# 集合名按档次分开。soft 沿用 throttle4/6(现役节点上已有,不改名以免迁移面变大),
# hard 用新建的 slow4/6。
TIER_SETS = {"soft": ("throttle4", "throttle6"), "hard": ("slow4", "slow6")}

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
    # 计量链只做计数,不做限速。限速规则曾经混在这里,后果是"想重建限速就得
    # 连计量一起 flush",而计量数字是计费依据,不能为了改限速去动它。
    "  chain acct_out { type filter hook output priority 5; policy accept;\n"
    "    tcp sport __P__ update @down4 { ip daddr }\n"
    "    tcp sport __P__ update @down6 { ip6 daddr }\n"
    "  }\n"
    "  set throttle4 { type ipv4_addr; }\n"
    "  set throttle6 { type ipv6_addr; }\n"
    "  set slow4 { type ipv4_addr; }\n"
    "  set slow6 { type ipv6_addr; }\n"
    # 两条限速专用链,规则由下面的幂等段重建,这里只建空链。
    "  chain throttle_in  { type filter hook input  priority -4; policy accept; }\n"
    "  chain throttle_out { type filter hook output priority  6; policy accept; }\n"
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
    "nft list set __T__ slow4 >/dev/null 2>&1 || "
    "nft add set __T__ slow4 '{ type ipv4_addr; }' 2>/dev/null\n"
    "nft list set __T__ slow6 >/dev/null 2>&1 || "
    "nft add set __T__ slow6 '{ type ipv6_addr; }' 2>/dev/null\n"
    "nft list set __T__ node4 >/dev/null 2>&1 || "
    "nft add set __T__ node4 '{ type ipv4_addr; }' 2>/dev/null\n"
    "nft list set __T__ node6 >/dev/null 2>&1 || "
    "nft add set __T__ node6 '{ type ipv6_addr; }' 2>/dev/null\n"
    "nft list chain __T__ node_in >/dev/null 2>&1 || { "
    "nft add chain __T__ node_in "
    "'{ type filter hook input priority -6; policy accept; }' 2>/dev/null; "
    "nft add rule __T__ node_in tcp dport __P__ ip saddr @node4 drop 2>/dev/null; "
    "nft add rule __T__ node_in tcp dport __P__ ip6 saddr @node6 drop 2>/dev/null; }\n"
    # 遗留清理:历史上限速规则是手工加在 block_in / acct_out 里的(速率写死
    # 100 kbytes/second)。不删掉它们,同一个 IP 会同时命中新旧两条规则,
    # 严的那条说了算 —— 于是"改成 1MB/s"在内核里根本不生效,而且不报任何错。
    # 按 handle 精确删除,只删带限速 meter 的那几条,计量与黑名单规则一律不碰。
    "for CH in block_in acct_in acct_out; do\n"
    "  nft -a list chain __T__ $CH 2>/dev/null"
    " | awk '/meter (thr_|slw_)/{for(i=1;i<=NF;i++) if($i==\"handle\") print $(i+1)}'"
    " | while read H; do nft delete rule __T__ $CH handle $H 2>/dev/null; done\n"
    "done\n"
    # 限速规则:**按内容判断**是否需要重建,而不是"链在就跳过"。
    #
    # 守卫写成"存在即跳过",规则的**内容**(这里是速率)一旦与代码不一致,
    # 就永远没人会去纠正它 —— 现役四台的限速规则当初手工加在 block_in 里、
    # 速率写死 100 kbytes/second,改代码里的常量对它们毫无作用。
    # 所以判据必须看速率本身:8 条限速规则,且 8 条的速率都对,才算就位。
    #
    # 重建用 delete chain 而不是 flush chain。这一条是负向测试逼出来的:
    # flush 只清规则,**meter(匿名动态集)会留下**,下一次 add 同名 meter 直接报
    # "meter overlaps an existing set",而错误被 2>/dev/null 吞掉之后,
    # 链里只剩一半规则 —— 下载方向静默不限速。delete chain 会连 meter 一起带走。
    "TOTAL=$(nft list table __T__ 2>/dev/null | grep -c 'meter \\(thr_\\|slw_\\)')\n"
    "OK=$(nft list table __T__ 2>/dev/null | grep -c"
    " -e 'meter thr_.*over __RS__' -e 'meter slw_.*over __RH__')\n"
    "if [ \"$TOTAL\" != 8 ] || [ \"$OK\" != 8 ]; then\n"
    "  nft delete chain __T__ throttle_in 2>/dev/null\n"
    "  nft delete chain __T__ throttle_out 2>/dev/null\n"
    "  nft -f - <<'NFTTHR'\n"
    "add chain __T__ throttle_in  { type filter hook input  priority -4; policy accept; }\n"
    "add chain __T__ throttle_out { type filter hook output priority  6; policy accept; }\n"
    "add rule __T__ throttle_in tcp dport __P__ ip saddr @throttle4"
    " meter thr_up4 size 65535 { ip saddr limit rate over __RS__ } drop\n"
    "add rule __T__ throttle_in tcp dport __P__ ip6 saddr @throttle6"
    " meter thr_up6 size 65535 { ip6 saddr limit rate over __RS__ } drop\n"
    "add rule __T__ throttle_in tcp dport __P__ ip saddr @slow4"
    " meter slw_up4 size 65535 { ip saddr limit rate over __RH__ } drop\n"
    "add rule __T__ throttle_in tcp dport __P__ ip6 saddr @slow6"
    " meter slw_up6 size 65535 { ip6 saddr limit rate over __RH__ } drop\n"
    "add rule __T__ throttle_out tcp sport __P__ ip daddr @throttle4"
    " meter thr_dn4 size 65535 { ip daddr limit rate over __RS__ } drop\n"
    "add rule __T__ throttle_out tcp sport __P__ ip6 daddr @throttle6"
    " meter thr_dn6 size 65535 { ip6 daddr limit rate over __RS__ } drop\n"
    "add rule __T__ throttle_out tcp sport __P__ ip daddr @slow4"
    " meter slw_dn4 size 65535 { ip daddr limit rate over __RH__ } drop\n"
    "add rule __T__ throttle_out tcp sport __P__ ip6 daddr @slow6"
    " meter slw_dn6 size 65535 { ip6 daddr limit rate over __RH__ } drop\n"
    "NFTTHR\n"
    "fi\n"
).replace("__T__", NFT).replace("__P__", PORT) \
 .replace("__RS__", RATE_SOFT).replace("__RH__", RATE_HARD)


def init(cfg):
    global CFG
    CFG = cfg
    import panai_conn
    panai_conn.init(cfg)  # Privacy policy must precede the first firewall counter sync.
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
    if _state.enabled():return _state.load(n,d)
    try:
        return json.loads(_p(n).read_text(encoding="utf-8"))
    except Exception:
        return d


def _save(n, o):
    if _state.enabled():return _state.save(n,o)
    try:
        d = _store_dir()
        d.mkdir(parents=True, exist_ok=True)
        t = d / (n + ".tmp")
        t.write_text(json.dumps(o, ensure_ascii=False), encoding="utf-8")
        os.replace(t, d / n)
    except Exception:
        pass


def _nodes():
    # 统一走 node_policy:nodes 缺失时返回空并告警,不再静默回落遗留单节点。
    return _policy_all_nodes(CFG)


def _run(node, cmd, timeout=22):
    key = CFG.get("node_ssh_key", "/root/.ssh/id_ed25519")
    try:
        if node.get("local"):
            r = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True, timeout=timeout)
        else:
            r = subprocess.run(
                ["ssh", "-i", key, "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=8",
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


def _guarded_block(ip, present, before):
    import panai_guarded
    nodes = _nodes()
    if not nodes or _state.enabled():
        raise RuntimeError('未确认节点清单')
    panai_guarded.converge(nodes, CFG, dict(kind='block', ip=ip, present=present, prior=sorted(before)))


# ---------- 单节点:建表 + 同步黑名单 + 读流量(尽量 1 次 ssh) ----------
def structure_script(node, node4=(), node6=()):
    """表/链/集合 + 节点互访隔离 —— **不依赖面板**也必须存在的那一半。

    拆出来是为了让它能装到节点本地、开机自己跑一遍(见
    scripts/deploy-firewall-persist.py 与 panai-firewall-restore.service)。
    在此之前整套 nft 设施只活在内核里,重建全靠面板每轮 sync_all 推过来:
    节点重启后有一段裸奔窗口,而面板本身跑在 LAX 上 —— LAX 整机挂掉时
    另外三台就没人补了。

    黑名单与限速**不**放进来:它们变化频繁,用本地快照恢复会把过期的封禁
    重新装回去。那两类交给面板下一轮(~25 秒)即可,而这一半必须立刻在。

    firewall_pass 复用本函数,所以两条路径永远是同一份实现,不会漂移。
    """
    parts = [_SETUP]
    if node.get("web_host"):
        # 网站宿主节点(2026-09-23 起 LAX 托管 arch-gpt.com):官网与 REALITY 同在 443,
        # 兄弟节点出口的 VPN 用户访问官网时来源就是兄弟 IP,内核一刀丢 443 会把官网
        # 一起丢掉。这类节点改由 nginx stream 层按"来源:SNI"拦 —— 兄弟/自身来源只有
        # SNI 为 arch-gpt.com 才放到网站,其余(含 REALITY 伪装)进黑洞;防环意图不变,
        # 只是执行点从 nft 移到 stream。_SETUP 在表/链缺失时仍会建出这两条规则
        # (节点重启后 panel-api 启动即重建),所以放在 _SETUP 之后、同一趟脚本里删掉,
        # 中间态是"官网对兄弟不通"而非"REALITY 对兄弟放开"。
        parts.append(
            f"nft -a list chain {NFT} node_in 2>/dev/null"
            " | awk '/saddr @node[46]/{for(i=1;i<=NF;i++) if($i==\"handle\") print $(i+1)}'"
            f" | while read H; do nft delete rule {NFT} node_in handle $H 2>/dev/null; done")
    # 自有节点不应作为另一节点的上游。先在入口丢弃，避免同一账号
    # 在节点之间串联、流量重复计量后才由告警层封掉整个账号。
    # (web_host 节点例外:见上,由 stream 层执行同一策略。)
    parts.append(f"nft flush set {NFT} node4 2>/dev/null")
    parts.append(f"nft flush set {NFT} node6 2>/dev/null")
    if node4:
        parts.append(f"nft add element {NFT} node4 {{ {', '.join(node4)} }} 2>/dev/null")
    if node6:
        parts.append(f"nft add element {NFT} node6 {{ {', '.join(node6)} }} 2>/dev/null")
    return parts


def firewall_pass(node, ips4, ips6, thr4=(), thr6=(), node4=(), node6=(),
                  slow4=(), slow6=()):
    if panai_safe.off():
        # 处置已关:节点的 nft 规则一条都不动,只读现有计数器,流量记账照常。
        rc,out=_run(node,f'nft -j list table {NFT}')
        return _parse_traffic(out)
    if _state.enabled():
        _state.effect('firewall',node['code'],{
            key:sorted(set(values)) for key,values in (
                ('block4',ips4),('block6',ips6),('throttle4',thr4),('throttle6',thr6),
                ('node4',node4),('node6',node6),('slow4',slow4),('slow6',slow6))})
        if _state.node_is_offline(node['code']):return None
        # Accounting observes existing counters; policy changes execute after commit.
        rc,out=_run(node,f'nft -j list table {NFT}')
        if rc:raise _state.StateBlocked('node counters unavailable; accounting not committed')
        return _parse_traffic(out)
    rc,out=_run(node,firewall_script(node,ips4,ips6,thr4,thr6,node4,node6,slow4,slow6))
    return _parse_traffic(out)


def firewall_script(node,ips4,ips6,thr4=(),thr6=(),node4=(),node6=(),slow4=(),slow6=()):
    parts = structure_script(node, node4, node6)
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
    # hard 档同理 flush+重建。两个集合互斥由调用方保证(同一 IP 只进一个),
    # 真进了两个也不会更宽松 —— 严的那条先丢包 —— 但账面会对不上,所以在
    # sync_all 里显式互斥,不靠内核的巧合。
    parts.append(f"nft flush set {NFT} slow4 2>/dev/null")
    parts.append(f"nft flush set {NFT} slow6 2>/dev/null")
    if slow4:
        parts.append(f"nft add element {NFT} slow4 {{ {', '.join(slow4)} }} 2>/dev/null")
    if slow6:
        parts.append(f"nft add element {NFT} slow6 {{ {', '.join(slow6)} }} 2>/dev/null")

    parts.append(f"nft -j list table {NFT} 2>/dev/null")
    return "\n".join(parts)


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


@_state.atomic
def set_throttle(ip, on, reason="", nodes=None, tier="soft", hard_nodes=None):
    """把 IP 加入/移出限速名单。nodes 为适用的节点码列表,None/空 = 全部节点。

    按节点区分是必要的:每节点配额用满时只该在那一台上限速,换个节点继续满速 ——
    全局限速会把"每节点配额"变成"用满一台就到处都慢",与设计相反。

    tier: soft=1MB/s(单节点超额、入网违规、到期) / hard=10KB/s(总量 300GB 用尽)。
    没有 tier 字段的历史记录一律当 soft —— 升级不该把既有处置悄悄加重。

    hard_nodes: 这几台按 hard 下发,其余仍按 tier。用于节点保留线 —— 那是
    **节点**的属性而不是账号的:一台机器快用光机房配额,所有人在那台都要停,
    但同一个人在别的节点该是什么档还是什么档。没有这个字段就只能把整条
    记录抬成 hard,把别台的 soft 一起加重成 10KB/s。缺省为空 = 行为不变。
    """
    if panai_safe.off():panai_safe.refuse('set_throttle')
    tier = tier if tier in TIERS else "soft"
    with _LOCK:
        t = load_throttle()
        if on:
            cur = t.get(ip)
            want = sorted(nodes or [])
            want_hard = sorted(hard_nodes or [])
            if (cur and sorted(cur.get("nodes") or []) == want
                    and sorted(cur.get("hard_nodes") or []) == want_hard
                    and (cur.get("tier") or "soft") == tier):
                return False
            t[ip] = {"since": (cur or {}).get("since") or int(time.time()),
                     "reason": reason, "nodes": want, "tier": tier,
                     "hard_nodes": want_hard}
        else:
            if ip not in t:
                return False
            t.pop(ip, None)
        _save_throttle(t)
    return True


# ---------- 账号级限速(配额/到期):账号的 IP 会变,每轮按当前在线 IP 重算 ----------
def load_account_throttle():
    return _load("account-throttle.json", {})


@_state.atomic
def set_account_throttle(uuid, on, reason="", nodes=None, tier="soft", hard_nodes=None):
    if panai_safe.off():panai_safe.refuse('set_account_throttle')
    tier = tier if tier in TIERS else "soft"
    with _LOCK:
        a = load_account_throttle()
        if on:
            cur = a.get(uuid)
            want = sorted(nodes or [])
            want_hard = sorted(hard_nodes or [])
            if (cur and sorted(cur.get("nodes") or []) == want
                    and sorted(cur.get("hard_nodes") or []) == want_hard
                    and (cur.get("tier") or "soft") == tier):
                return False
            a[uuid] = {"since": (cur or {}).get("since") or int(time.time()),
                       "reason": reason, "nodes": want, "tier": tier,
                       "hard_nodes": want_hard}
        else:
            if uuid not in a:
                return False
            a.pop(uuid, None)
        _save("account-throttle.json", a)
    return True


def tier_split(thr, code):
    """这一台上,哪些 IP 走 hard、哪些走 soft。返回 (hard, soft),各自有序。

    两档互斥:hard 优先。同一个 IP 不能同时进两个集合 —— 内核里"两条都命中、
    严的先丢包"看起来结果一样,但名单与实际处置就对不上了,查起来是笔糊涂账。

    hard_nodes 只在它列出的那一台生效:节点保留线是**这台机器**的事,不该顺手
    把这个人在别台的 soft 也加重。判断必须按节点做,同一条记录在不同节点会得出
    不同档次 —— 这正是它独立成函数的原因:测试能直接调它,不必在测试里
    照抄一遍。照抄的那份抄对了而生产代码改坏了,测试会全绿而线上照旧。
    """
    mine = [ip for ip, d in thr.items()
            if not (d.get("nodes") or []) or code in (d.get("nodes") or [])]
    hard = [ip for ip in mine
            if (thr[ip].get("tier") or "soft") == "hard"
            or code in (thr[ip].get("hard_nodes") or [])]
    hard_set = set(hard)
    return sorted(hard), sorted(ip for ip in mine if ip not in hard_set)


@_state.atomic
def sync_all(immediate=True):
    import panai_conn
    recordable_ips = panai_conn.recordable_ips()
    blocks = load_blocklist()
    v4, v6 = _split(blocks.keys())
    node4, node6 = _split(str(n.get("address")) for n in _nodes()
                          if valid_ip(str(n.get("address") or "")))
    thr = {ip: entry for ip, entry in load_throttle().items()
           if ip not in panai_conn.private_active_ips()}
    traf = {}
    per_node = {}
    for n in _nodes():
        code = n.get("code") or n.get("address") or ""
        hard, soft = tier_split(thr, code)
        t4, t6 = _split(soft)
        s4, s6 = _split(hard)
        t = firewall_pass(n, v4, v6, t4, t6, node4, node6, s4, s6)
        if t is None:continue
        t = {ip: value for ip, value in t.items() if ip in recordable_ips}
        per_node[n.get("code") or n.get("address") or "node"] = t
        for ip, b in t.items():
            r = traf.setdefault(ip, {"up": 0, "down": 0})
            r["up"] += b["up"]
            r["down"] += b["down"]
    _save("ip-traffic.json", traf)          # 当前(自建表起)每IP计数,给看板实时列
    try:
        _accumulate(per_node)               # 长期累计+按日入库(抗计数器重置)
    except Exception:
        if _state.enabled():raise
        pass
    return traf


@_state.atomic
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
@_state.atomic
def block_ip(ip, reason="", by="admin", uuid=None, auto=False):
    if panai_safe.off():panai_safe.refuse('block_ip')
    if not valid_ip(ip):
        raise ValueError("非法 IP")
    with _LOCK:
        b = load_blocklist()
        if panai_safe.manual_only():
            _guarded_block(ip, True, b)
        b[ip] = {"reason": reason or ("自动封禁" if auto else "手动拉黑"),
                 "ts": int(time.time()), "by": by, "uuid": uuid, "auto": bool(auto)}
        _save_blocklist(b)
    if not panai_safe.manual_only():
        sync_all()
    else:
        import panai_guarded
        if json.loads(_p('ip-blocklist.json').read_bytes()) != b:
            raise RuntimeError('封禁名单未确认')
        panai_guarded.confirmed()
    return {"ok": True, "ip": ip, "blocked": True}


@_state.atomic
def unblock_ip(ip):
    if panai_safe.off():panai_safe.refuse('unblock_ip')
    with _LOCK:
        b = load_blocklist()
        if panai_safe.manual_only():
            _guarded_block(ip, False, b)
        existed = b.pop(ip, None)
        _save_blocklist(b)
    if not panai_safe.manual_only():
        sync_all()
    else:
        import panai_guarded
        if json.loads(_p('ip-blocklist.json').read_bytes()) != b:
            raise RuntimeError('封禁名单未确认')
        panai_guarded.confirmed()
    return {"ok": True, "ip": ip, "blocked": False, "existed": bool(existed)}


# ---------- 每账号最大并发 IP:超出即封号 ----------
ACTIVE_WINDOW = 300  # 秒:超过这个时间没有活跃的 IP 不计入并发


def enforce_max_ips(online, history, roster):
    """算出哪些账号超了并发上限。**只判定,不落地**。

    处置从"封掉多出来的 IP"改成"封号"(用户 2026-09-07 定)。封 IP 治不了
    共用账号:被封的人换个网络就回来了,而账号仍在多处同时使用。

    为什么判定与落地分开:封号要走面板接口(PATCH enable=false),那条路径上
    有"无限量号永不自动封号"的中心守卫,还要发通知。把这些塞进本函数,
    等于让防火墙层去调 HTTP 接口 —— 一处超时就会拖垮整轮采集。
    这里只回清单,由 panai_conn 逐个落地。

    返回 [{uuid, name, max_ips, ips, extra}],ips 是超限时刻的活跃 IP 全集。
    """
    out = []
    now = int(time.time())
    with _LOCK:
        b = load_blocklist()
    for uuid, meta in (roster or {}).items():
        try:
            mx = int(meta.get("max_ips") or 0)
        except Exception:
            mx = 0
        if mx <= 0:
            continue
        if not meta.get("enable", True):
            continue            # 已经封着的不用再封,否则每轮都会重发一次通知
        # 只计最近 ACTIVE_WINDOW 秒内仍活跃的 IP。出口 IP 变更(如宽带重拨)时
        # 旧 IP 的会话会残留在 online 里,不过滤就会把刚接入的新 IP 误判为超限。
        # 2026-09-07 真的误封过一次(服务器专用-002),这一行是那次事故的产物。
        cur = online.get(uuid, {}).get("ips", {}) or {}
        ips = [ip for ip, d in cur.items()
               if ip not in b
               and now - int((d or {}).get("last") or 0) <= ACTIVE_WINDOW]
        if len(ips) <= mx:
            continue
        h = (history.get(uuid, {}) or {}).get("ips", {})
        ips.sort(key=lambda ip: (h.get(ip) or {}).get("first", 1 << 62))  # 最早的在前
        out.append({"uuid": uuid, "name": meta.get("name") or uuid[:8],
                    "max_ips": mx, "ips": ips, "extra": ips[mx:]})
    return out


# ---------- 踢下线:rmu+adu(断当前连接,uuid 不变可重连) ----------
@_state.atomic
def kick(uuid):
    if panai_safe.off():panai_safe.refuse('kick')
    if _state.enabled():
        meta=_load('roster.json',{}).get(uuid)
        if meta is None:raise ValueError('未知账号')
        targets=[node for node in _nodes() if not _state.node_is_offline(node['code'])]
        for node in targets:
            _state.effect('kick',node['code'],{'uuid':uuid,'alias':_ident.email_for(uuid,meta),'present':True})
        return {'ok':True,'uuid':uuid,'nodes':len(targets)}
    xbin, api, tag = CFG["xray_bin"], CFG["xray_api"], CFG["inbound_tag"]
    key = CFG.get("node_ssh_key", "/root/.ssh/id_ed25519")
    ok = 0
    # 取该 uuid 的 client 定义(用于重新加回)
    # email 不能再写 uuid:它会原样出现在 access.log 每一行,
    # 而 uuid 就是 VLESS 凭据本体,日志外泄即账号外泄(2026-09-09 起改用账号名)。
    # 取不到名字时回落 uuid —— 宁可这一个账号维持旧形态,
    # 也不要写进一个会把统计键拆坏的值。
    try:
        _roster = json.loads(Path(CFG["roster"]).read_text(encoding="utf-8"))
    except Exception:
        _roster = {}          # 读不到就回落 uuid,不因取名字失败而加不回用户
    _meta = _roster.get(uuid) or {}
    client = {"id": uuid, "email": _ident.email_for(uuid, _meta), "level": 0}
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
