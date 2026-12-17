#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# PanAI-FreeVPN — 每用户 × 每节点 流量计量与配额执行
# Copyright (C) 2021 PanAI
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, either version 3 of the License, or (at your option) any
# later version. See <https://www.gnu.org/licenses/agpl-3.0.html>.
"""职能号按节点计量,用满该节点额度即**在该节点限速**(不再封锁节点)。

为什么需要新模块:原有计量只有"每用户总流量",无法表达"这个人在这个节点用了多少"。
每个节点的 Xray 自带 per-user 统计(statsUserUplink/Downlink 已开启),按节点分别采集即可。

必须处理的坑:Xray 的 stats 是**进程启动以来的累计值**,节点 xray 一重启就归零。
因此本模块保存上次读数,按差分累加;发现当前值小于上次值即判定为重启,把当前值整体计入
(而不是算出一个负数或把用量清零)。这与 token 计量里"resume 会累计快照必须减基线"是同类问题。

处置为什么从"封锁节点"改成"限速":封锁会把该节点从准入与订阅里一并摘掉,
客户端看到的是节点消失、连接失败 —— 对使用者而言与故障无从区分,而且订阅要重下。
限速留着连接,人还能干活,只是慢;超额本来也不是要把人赶走。

配额两层(2026-09-07 起):

  单节点阈值 node_throttle_gb=10GB —— 某台用满就**只在那台**限速到 RATE_SOFT,
  切到别的节点仍是全速,直到那台也用满自己的额度。account-throttle 的 nodes
  字段正好表达这件事,sync_all 会把它映射成该节点上的 IP 限速规则。

  总额度 total_gb=300GB —— 全节点合计用满,全部适用节点一并限速到 RATE_HARD。
  这一层压过单节点层:额度都用光了,再谈"哪台超了"没有意义。

总额度是**常量**,不随节点增减变化。写成"各节点上限之和"的话,每加一台机器
所有人的总额度就悄悄涨一截,而配置里没有任何一处写着这件事。

跨自然月归零并自动解除限速。管理员白名单 nodes 不受本模块改动。
历史遗留的 nodes_blocked 会被一并清空 —— 旧规则封掉的节点不会自己回来。
"""
import json
import os
import re
import shlex
import subprocess
import time
import urllib.request
from pathlib import Path
import panai_ha_state as _state
import panai_ha_config as _shared_cfg

from panai_ha_gate import acquire_writer_lease
_HA_LEASE = acquire_writer_lease()

CFG_PATH = "/etc/panai-panel/config.json"
STORE = Path("/etc/panai-panel/node-user-traffic.json")
API_BASE = "http://127.0.0.1:9009"
GB = 10 ** 9
# email 不再一定是 UUID:2026-09-09 起改用账号名,免得明文凭据进 access.log。
# 所以这里不能再写死 36 位十六进制 —— 那样迁移之后一条也匹配不上,
# 而匹配不上会被当成"这个节点没有流量",全员零用量且毫无报错。
# 捕获到的是 email,再经 panai_identity 映射回 uuid。
STAT_RE = re.compile(r"user>>>(.+?)>>>traffic>>>(uplink|downlink)$")


def log(msg):
    print(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {msg}", flush=True)


def load_json(p, default):
    if Path(p).name=='config.json' and _state.enabled():return _shared_cfg.load(p)
    if Path(p).name!='config.json' and _state.enabled():return _state.load(Path(p).name,default)
    try:
        with open(p, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def save_store(store):
    if _state.enabled():return _state.save(STORE.name,store)
    tmp = str(STORE) + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(store, f, ensure_ascii=False)
    os.replace(tmp, STORE)
    os.chmod(STORE, 0o600)


def node_stats(cfg, node, index=None):
    """取该节点的每用户累计流量(字节,上下行合计),**按 uuid 归集**。读不到返回 None。

    节点回报的键是 email。2026-09-09 起 email 是账号名而不是 uuid,
    所以这里必须经 panai_identity 映射回 uuid —— 不映射就会按名字记账,
    与名册对不上,配额从此形同虚设。

    两个曾经同时存在的坑,一个让远端永远取不到数,另一个让这件事没人发现:

    1) 远端命令必须 shlex.join,不能 " ".join。-pattern 的值是 `user>>>`,
       裸拼进 ssh 后由**远端 shell** 解析,`>>>` 被当成重定向:
           bash: syntax error near unexpected token `>`
       结果三台远端节点从来没有取到过任何数据(本机那台不过 shell,所以是好的)。
       monthly_quota.py 里的同类调用用的正是 shlex.join,这里漏了。

    2) 命令失败时 stdout 为空,`json.loads("" or "{}")` 得到 {} 而不是抛异常,
       于是返回一个空字典 —— 调用方的 `if cur is None: continue` 拦不住它,
       把"读取失败"当成了"这个节点没有流量"记进账。
       所以这里改成看退出码:非零一律当读取失败,宁可本轮不记账。
    """
    key = cfg.get("node_ssh_key", "/root/.ssh/id_ed25519")
    xbin = cfg.get("xray_bin", "/usr/local/bin/xray")
    api = cfg.get("xray_api", "127.0.0.1:10085")
    cmd = [xbin, "api", "statsquery", "-s", api, "-pattern", "user>>>"]
    try:
        if node.get("local"):
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        else:
            r = subprocess.run(
                ["ssh", "-i", key, "-o", "StrictHostKeyChecking=yes", "-o", "BatchMode=yes",
                 "-o", "ConnectTimeout=8", f"root@{node['address']}", shlex.join(cmd)],
                capture_output=True, text=True, timeout=45)
        if r.returncode != 0:
            log(f"  {node.get('code')} 统计读取失败(退出码 {r.returncode}:"
                f"{(r.stderr or '').strip()[:80]}),本轮跳过该节点")
            return None
        data = json.loads(r.stdout or "{}")
    except Exception as exc:
        log(f"  {node.get('code')} 统计读取失败({type(exc).__name__}),本轮跳过该节点")
        return None
    rows = data.get("stat") or []
    agg = {}
    user_rows = 0
    for item in rows:
        name = item.get("name") or ""
        if name.startswith("user>>>"):
            user_rows += 1
        m = STAT_RE.match(name)
        if m:
            agg[m.group(1)] = agg.get(m.group(1), 0) + int(item.get("value") or 0)
    # 第三个坑(2026-09-09 补):查询成功、也确实回了 user>>> 行,但一条都
    # **解析不出来**。STAT_RE 写死要求 email 是 36 位 UUID —— 哪天 email
    # 改成别的(比如换成账号名以免明文 UUID 进日志),这条正则就一条也匹配不上,
    # agg 是空字典,而空字典会被当成"这个节点没有流量"记进账:
    # 全员零用量、永不限速、且毫无报错。
    # 有 user>>> 行却解析出零条 = 解析失败,不是没有流量。
    if user_rows and not agg:
        log(f"  {node.get('code')} 统计有 {user_rows} 条 user>>> 记录却一条都解析不出 —— "
            f"本轮跳过该节点,不把解析失败当成零流量")
        return None
    if index is None:
        return agg
    out, unknown = {}, []
    for email, val in agg.items():
        uid = _ident().uuid_for(email, index)
        if uid is None:
            unknown.append(email)      # 归属不明:显式报出,绝不静默丢弃
            continue
        out[uid] = out.get(uid, 0) + val
    if unknown:
        log(f"  {node.get('code')} 有 {len(unknown)} 个 email 在名册里找不到对应账号,"
            f"其流量未计入:{'、'.join(unknown[:5])}")
    return out


# 免记录分组。2026-09-07 由五组收缩为两组:目标编制表里只有"独任岗·免记录"
# (架构 / 全栈)标注不统计,其余各组一律统计。CTO / AI / 管理三组从此开始记账。
NO_REC_DEFAULT = ["架构专用", "全栈专用"]


def no_record_uuids(cfg, roster):
    """免记录分组的 uuid 集合(用户 2026-08-22 定:这些账号的任何流量都不记录)。

    这些组本来也不受配额约束,所以跳过它们不影响任何处置 —— 少的只是账目。
    """
    groups = cfg.get("no_traffic_record_groups")
    if groups is None:
        groups = NO_REC_DEFAULT
    if not groups and not cfg.get('no_record_names'):
        return set()
    return {u for u, m in roster.items()
            if any((m.get("name") or "").startswith(g) for g in groups) or _ident().future_no_record(m, cfg)}


@_state.atomic
def collect(cfg, skip=(), roster=None):
    """采集并累加当期用量;跨月自动归零。返回 store。

    skip 里的账号既不入账,已有记录也一并清除 —— 只"以后不记"而留着旧账,
    等于这条规则只对未来生效,那不是"不要记录"。
    """
    period = time.strftime("%Y-%m")
    store = load_json(STORE, {})
    preserve = {u for u, m in (roster or {}).items() if _ident().future_no_record(m, cfg)}
    if store.get("period") != period:
        # 跨月只把 used 归零,**last 必须留下**。
        #
        # last 是"上次读到的计数器读数",也就是本期的基线。原来跨月时连它
        # 一起清成 0,于是新月第一次轮询算的是 total - 0 = 自 xray 启动以来的
        # 全部累计 —— 整月的账在月初一次性记到新月头上。
        # 2026-09-09 实测:管理专用-001 四台的 used 与原始计数器完全相等,
        # 而它在全部归档日志里一行都没有(流量发生在日志保留窗口之外),
        # 正是这条 bug 的现场。后果是拿上个月的流量去触发这个月的降速。
        prev = store.get("nodes") or {}
        log(f"  进入新计费期 {period},用量归零(保留计数器基线 {sum(len(b or {}) for b in prev.values())} 条)")
        store = {"period": period,
                 "nodes": {code: {u: (dict(r) if u in preserve else {"used": 0, "last": int((r or {}).get("last") or 0)})
                                  for u, r in (book or {}).items()}
                           for code, book in prev.items()}}
    skip = set(skip or ())
    purged = 0
    for code in list((store.get("nodes") or {})):
        for uuid in list(store["nodes"][code]):
            if uuid in skip and uuid not in preserve:
                store["nodes"][code].pop(uuid, None)
                purged += 1
    if purged:
        log(f"  清除免记录账号的历史节点账目 {purged} 条")
    # 节点回报的键是 email;迁移期 uuid 与账号名两种形态并存,
    # 索引两种都收,认不出的由 node_stats 显式报出而非静默丢弃。
    index = _ident().build_index(roster) if roster else None
    for node in cfg.get("nodes") or []:
        code = node.get("code")
        cur = node_stats(cfg, node, index)
        if cur is None:
            continue                       # 读不到就不动账,避免把"读取失败"当成"没用量"
        book = store["nodes"].setdefault(code, {})
        for uuid, total in cur.items():
            if uuid in skip:
                continue
            rec = book.setdefault(uuid, {"used": 0, "last": 0})
            if total < rec["last"]:        # 计数器回退 = 该节点 xray 重启过
                rec["used"] += total
            else:
                rec["used"] += total - rec["last"]
            rec["last"] = total
    save_store(store)
    return store


def quota_policy(cfg):
    """取配额策略。只认新键 quota_policy;旧键 node_quota_policies 一律拒绝。

    为什么不做兼容:两套配额键并存就是双事实源 —— 读哪一份得出的结论不同,
    而两份都"看起来是配置"。本项目已经在"配置层 vs 覆盖层"上栽过一次,
    这里宁可硬失败,也不要一个静默按旧规则跑的系统。
    """
    if cfg.get("node_quota_policies"):
        raise SystemExit(
            "config.json 里仍有已废弃的 node_quota_policies —— 与 quota_policy "
            "并存会形成双事实源。请删除旧键后再运行。")
    return cfg.get("quota_policy") or {}


def covered(name, pol):
    return any(name.startswith(p) for p in (pol.get("patterns") or []))


def reserve_pct(pol):
    """节点保留比例。0 = 关闭(行为退回改动之前)。"""
    try:
        pct = float(pol.get("node_reserve_pct", 0.05))
    except (TypeError, ValueError):
        return 0.0
    return pct if 0 < pct < 1 else 0.0


def node_reserve(cfg, key):
    """哪些节点已跌破机房配额的保留线。返回 {code: (剩余GB, 配额GB, 保留线GB)}。

    这一层和账号配额是两回事:账号配额管"这个人用了多少",保留线管
    "这台机器还能不能再跑" —— 机房配额耗尽会被服务商停机,连 SSH 和面板
    一起带走。A2 在 2026-09-16 就是这么没的:面板从 100GB 起一路提示到 0,
    而提示本身不拦任何流量。

    取数走面板的 /nodes/traffic/(KiwiVM API + vnstat 两个源都在那里算好了),
    不在这里另起一套采集 —— 两处各算一遍必然漂移。

    拿不到数就返回空:**宁可不限速,也不要凭猜测把所有人降到 10KB/s**。
    这里的失败要显式当成"不处置",不能当成"剩余为 0"。
    """
    pct = reserve_pct(quota_policy(cfg))
    if not pct:
        return {}
    # 注意路径没有 /admin 前缀 —— 这一条与相邻路由不同,实测 /admin/nodes/traffic/ 是 404。
    req = urllib.request.Request(f"{API_BASE}/nodes/traffic/",
                                 headers={"Hiddify-API-Key": key})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            data = json.loads(r.read().decode())
    except Exception as exc:
        log(f"  ! 取节点剩余流量失败,本轮不做保留线处置:{type(exc).__name__}")
        return {}
    out = {}
    for n in data.get("nodes") or []:
        code, rem, quota = n.get("code"), n.get("remaining_gb"), n.get("quota_gb")
        # remaining_gb 为 None = 这台没有配额来源(没配 veid,也没配 vnstat quota)。
        # None 不是 0 —— 当成 0 会把没接计量的节点直接打成"已耗尽"。
        if not code or rem is None or not quota:
            continue
        line = float(quota) * pct
        if float(rem) <= line:
            out[str(code).upper()] = (float(rem), float(quota), round(line, 1))
    return out


def thresholds(pol):
    """(单节点降速阈值字节, 总量封顶字节)。

    总量是**常量**,不由节点数推导 —— 加节点、减节点,合计额度恒为 total_gb。
    旧模型把总量写成"各节点上限相加",于是每加一台机器,所有人的总额度就
    悄悄涨一截,而配置里没有任何一处写着这件事。
    """
    return (float(pol.get("node_throttle_gb", 10)) * GB,
            float(pol.get("total_gb", 300)) * GB)


def _ident():
    """延迟导入 panai_identity(与 _adm 同理,cron 里跑,导入失败不该崩整轮)。"""
    import panai_identity
    return panai_identity


def _adm(cfg=None):
    """延迟导入:本模块也在 cron 里跑,导入失败不该让整轮计量崩掉。

    **必须把 cfg 交给它**。以前不交,panai_admin.CFG 就是空的,它的 _nodes()
    在旧代码里会回落成 [{"local": True}] —— 于是配额脚本下发的 nft 只打到
    A1 本机,另外三台从来没收到过,而日志里一切正常。
    2026-09-09 node_policy 改成失败关闭后,这条终于以 ERROR 的形式露出来。
    """
    import panai_admin as m
    if cfg is not None:
        m.init(cfg)
    return m


def plan(cfg, roster, store, cur_thr, reserve=None):
    """算出每个账号该落哪一档限速,并与当前名单比对得出待改动项。

    两档:
      soft —— 某节点用量 ≥ node_throttle_gb,只在那台限速(换节点仍满速);
      hard —— 全节点合计 ≥ total_gb,全部适用节点一起限速,且**压过** soft。
    合计超顶之后再谈"哪台超了"没有意义 —— 额度已经用光,换哪台都一样。

    cur_thr: {uuid: {"nodes": [...], "tier": "soft"|"hard"}},来自 account-throttle.json。
    只有名单或档次真的变了才动手 —— 每轮重复下发同一份会把 nftables 规则
    反复重建,也会让日志里全是没有信息量的"变更"。
    """
    pol = quota_policy(cfg)
    node_cap, total_cap = thresholds(pol)
    codes = [n.get("code") for n in (cfg.get("nodes") or []) if n.get("code")]
    # 保留线只认在册节点 —— 面板返回的 code 与 config 对不上时宁可不处置。
    res = sorted({c for c in (reserve or {}) if c in {str(x).upper() for x in codes}})
    out = []
    for uuid, meta in roster.items():
        name = meta.get("name") or ""
        if _ident().future_no_record(meta, cfg):
            continue
        if not covered(name, pol):
            continue
        usage = {c: ((store.get("nodes") or {}).get(c) or {}).get(uuid, {}).get("used", 0)
                 for c in codes}
        total = sum(usage.values())
        if total >= total_cap:
            want_nodes, want_tier = sorted(codes), "hard"
        else:
            want_nodes = sorted(c for c, u in usage.items() if u >= node_cap)
            want_tier = "soft"
        # 跌破保留线的节点并进来。个人用量再少也照限 —— 限的理由不是这个人
        # 用超了,是那台机器快被机房停机了。已经整体 hard 的账号不必再标:
        # 四台都已经是 10KB/s,再标一次不会更严,只会制造假变更。
        want_hard = [] if want_tier == "hard" else list(res)
        if want_hard:
            want_nodes = sorted(set(want_nodes) | set(want_hard))
        cur = cur_thr.get(uuid) or {}
        have_nodes = sorted({str(c).upper() for c in (cur.get("nodes") or [])})
        have_hard = sorted({str(c).upper() for c in (cur.get("hard_nodes") or [])})
        have_tier = cur.get("tier") or "soft"
        if not want_nodes:
            want_tier = "soft"          # 没有要限的节点时档次无意义,归一以免假变更
        # 旧规则封掉的节点必须一并解开:新逻辑不再写 nodes_blocked,
        # 没有这一步,历史被封的节点会永远回不来。
        stale_block = sorted({str(c).upper() for c in (meta.get("nodes_blocked") or [])})
        if (want_nodes != have_nodes or (want_nodes and want_tier != have_tier)
                or want_hard != have_hard or stale_block):
            out.append({"uuid": uuid, "name": name,
                        "over": want_nodes, "tier": want_tier,
                        "hard_nodes": want_hard, "was_hard": have_hard,
                        "reserve": {c: (reserve or {}).get(c) for c in want_hard},
                        "was": have_nodes, "was_tier": have_tier,
                        "unblock": stale_block,
                        "total_gb": round(total / GB, 2),
                        "caps": {"node": round(node_cap / GB, 2),
                                 "total": round(total_cap / GB, 2)},
                        "usage": {c: round(u / GB, 2) for c, u in usage.items()}})
    return out


@_state.atomic
def apply(changes, key, cfg):
    """落地:超额节点上限速;历史 nodes_blocked 经面板 API 清空(会重下发订阅)。"""
    adm = _adm(cfg)
    done = 0
    soft_txt = adm.RATE_SOFT.replace("mbytes/second", "MB/s").replace("kbytes/second", "KB/s")
    hard_txt = adm.RATE_HARD.replace("mbytes/second", "MB/s").replace("kbytes/second", "KB/s")
    for ch in changes:
        try:
            if ch["over"]:
                if ch["tier"] == "hard":
                    reason = (f"全节点合计用量 {ch['total_gb']}GB 已达总额度 "
                              f"{ch['caps']['total']}GB,全部适用节点一并限速至 {hard_txt}")
                else:
                    own = [c for c in ch["over"] if c not in (ch.get("hard_nodes") or [])]
                    parts = []
                    if own:
                        parts.append(f"单节点额度用尽({'、'.join(own)} 各超 "
                                     f"{ch['caps']['node']}GB),已在该节点限速至 {soft_txt}")
                    for c in (ch.get("hard_nodes") or []):
                        r = (ch.get("reserve") or {}).get(c)
                        rem = f"剩余 {r[0]}GB / 配额 {r[1]}GB,保留线 {r[2]}GB" if r else "已跌破保留线"
                        parts.append(f"节点 {c} 机房流量触及保留线({rem}),"
                                     f"该节点限速至 {hard_txt} 以保住余量给运维通道")
                    reason = ";".join(parts)
                adm.set_account_throttle(ch["uuid"], True, reason,
                                         nodes=ch["over"], tier=ch["tier"],
                                         hard_nodes=ch.get("hard_nodes"))
                log(f"  限速[{ch['tier']}] {ch['name']}: {ch['was'] or '无'} → {ch['over']}"
                    f"  合计 {ch['total_gb']}GB  分布 {ch['usage']}")
            else:
                # 注意:nodes=[] 在 set_account_throttle 里表示"所有节点",
                # 所以"没有需要限速的节点"必须走关闭分支,不能传空列表。
                adm.set_account_throttle(ch["uuid"], False)
                log(f"  解除限速 {ch['name']}: {ch['was'] or '无'} → 无  用量 {ch['usage']}")
            done += 1
        except Exception as exc:
            if _state.enabled():raise
            log(f"  ✗ {ch['name']} 限速落地失败:{type(exc).__name__}: {exc}")
            continue
        if ch["unblock"]:
            if _state.enabled():
                import importlib.util
                spec=importlib.util.spec_from_file_location('quota_panel_mutations',Path(__file__).with_name('panai-panel-api.py'))
                api=importlib.util.module_from_spec(spec);spec.loader.exec_module(api);api.CFG=cfg
                api.update_user(ch['uuid'],{'nodes_blocked':[]})
                continue
            body = json.dumps({"nodes_blocked": []}).encode()
            req = urllib.request.Request(
                f"{API_BASE}/admin/user/{ch['uuid']}/", data=body, method="PATCH",
                headers={"Hiddify-API-Key": key, "Content-Type": "application/json"})
            try:
                urllib.request.urlopen(req, timeout=200).read()
                log(f"    并解除旧封锁 {ch['name']}: {ch['unblock']} → 无")
            except Exception as exc:
                log(f"    ✗ {ch['name']} 解除旧封锁失败:{type(exc).__name__}")
    try:
        adm.sync_all()          # 立即把名单推到各节点,不等下一轮采集
    except Exception as exc:
        if _state.enabled():raise
        log(f"  ! 防火墙同步失败,下一轮采集会补上:{type(exc).__name__}")
    return done


@_state.atomic
def _cycle(cfg,reserve):
    roster = load_json("/etc/panai-panel/roster.json", {})
    store = collect(cfg, no_record_uuids(cfg, roster), roster)
    try:
        cur = {u: {"nodes": d.get("nodes") or [], "tier": d.get("tier") or "soft",
                   "hard_nodes": d.get("hard_nodes") or []}
               for u, d in (_adm().load_account_throttle() or {}).items()}
    except Exception:
        if _state.enabled():raise
        cur = {}
    key = cfg.get("admin_key", "")
    for code, (rem, quota, line) in sorted(reserve.items()):
        log(f"保留线:{code} 剩余 {rem}GB / 配额 {quota}GB(线 {line}GB)—— 该节点整体限速")
    changes = plan(cfg, roster, store, cur, reserve)
    if not changes:
        log("配额:无需变更")
        return 0
    log(f"配额:{len(changes)} 个账号需要调整")
    apply(changes, key, cfg)
    return 0


def main():
    cfg=load_json(CFG_PATH,{})
    # The local HTTP observation must finish before the grouped writer lock.
    reserve=node_reserve(cfg,cfg.get('admin_key',''))
    return _cycle(cfg,reserve)


if __name__ == "__main__":
    raise SystemExit(main())
