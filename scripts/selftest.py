#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# PanAI-FreeVPN — 全量自检
# Copyright (C) 2021 PanAI
"""一条命令跑完全部检查,在运维机上执行，按私有清单连接面板与节点。

    python3 scripts/selftest.py            # 全量
    python3 scripts/selftest.py --quick    # 跳过耗时项(全量下发核验、逐节点延迟)
    python3 scripts/selftest.py --only A,C # 只跑指定层

全量检查含选路切换、证书挑战和备份演练。先确认所选层的操作范围。

分层:
  A 编制与额度      账号数是否符合编制,各组额度是否符合策略
  B 订阅            逐条解码,核对节点数与身份;各节点副本是否一致
  C 节点健康        版本、服务、VLESS 监听、已建立连接、能力(BT/内网拦截/metrics)
  D 服务端准入      每个账号是否真的存在于适用节点的 Xray 配置里
  E 本机出口        各节点专用口 + 自动出口的实际出口 IP
  F 内核选路        运行时 API、balancer 状态、热切换往返
  G 归属地库        本地三库锚点校验、是否仍在外发 IP
  H 判据            入网/异地/机房/二次代理 四类判定
  I 面板接口        全部管理端点返回码与耗时
  J 守护与定时器    配额守护、内核巡检、归属地更新、到期执行、冷备
  K 处置设施        限速名单与各节点集合是否一致、限速规则是否就位
  L 证书与续期      入口同证、有效期余量、各入口 ACME 可达、续期与分发链路
  M 性能预算        关键接口的耗时上限(冷启动 / 缓存命中)
  N 运维基线        日志轮转、日志体量、服务自愈、SSH 口令登录、NTP、磁盘水位
  O 备份可恢复性    真的解一次冷备包,验里面够不够重建面板(--quick 会跳过)
  P 单元测试        本机跑 panel-api/tests —— 没人跑的测试会烂掉
"""
import argparse
import base64
import hashlib
import json
import os
import pathlib
import re
import socket
import subprocess
import sys
import time
from collections import Counter

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from ops_inventory import NODES, WRITER_CHECK, reader_target

PANEL, PANEL_KEY = reader_target()
SUB_DOMAIN = "sub.vpn-origin.example"      # L 层验 ACME 挑战时按此域名指名到各 IP
BACKUP_NODE = "192.0.2.232"     # O 层在这台上解包演练(冷备落地机=值守机)
# 2026-09-17:原落地机 USA-LAX-A2 不再续订,冷备连续失败两天才被发现。
# 按当前用户解析,不写死 /home/insome —— 2026-09-24 定的决令是笔记本(WSL2,
# 用户 arch-gpt--notebook001)要具备与 spark02 同等的运维能力,而写死的家目录
# 让自检在那台上四个节点全红:密钥读不到,UserKnownHostsFile 也指向不存在的路径,
# 于是连 host key 校验都一并失败。只用于本地密钥/known_hosts,换成 ~ 是安全的。
HOME = os.path.expanduser("~")
XRAY = "/usr/local/bin/xray"
API = "127.0.0.1:10855"
BAL = "auto"
TARGET_XRAY = "26.11.9"
# 客户端内核的后量子起始版本。低于它的 Xray 内核握不上 ML-KEM-768,
# 症状是"连不上、查不出" —— 服务端不报错,客户端也只说超时。
PQ_MIN_CLIENT = (26, 3, 27)
REPO = pathlib.Path(__file__).resolve().parent.parent

# 2026-09-07 编制口径:访客专用→外援专用;会议室专用由职能组转入不限制组。
FUNC_GROUPS = ["开发专用", "方案专用", "深化专用", "采购专用", "市场专用",
               "交付专用", "财务专用", "人力专用", "生产专用", "外援专用"]
UNLIM_GROUPS = ["董事长专用", "总经理专用", "CTO专用", "首席专用", "全栈专用", "架构专用",
                "管理专用", "AI专用", "服务器专用", "会议室专用"]
# 独任岗六个组各 1 人(09-25 加首席专用),其余各 16 人。
SOLO_GROUPS = ["董事长专用", "总经理专用", "CTO专用", "首席专用", "全栈专用", "架构专用"]
HEADCOUNT = {g: 16 for g in FUNC_GROUPS + ["管理专用", "AI专用", "服务器专用",
                                           "会议室专用"]}
HEADCOUNT.update({g: 1 for g in SOLO_GROUPS})
# 免记录 = 独任岗里的两个免记录岗,不多不少。
NO_RECORD_GROUPS = ["架构专用", "全栈专用"]

FAILS, WARNS, PASSES = [], [], []


def chk(layer, name, ok, detail="", warn_only=False):
    tag = "PASS" if ok else ("WARN" if warn_only else "FAIL")
    (PASSES if ok else (WARNS if warn_only else FAILS)).append((layer, name, detail))
    print(f"  {tag}  {name:44} {detail}")


def ssh(host, key, cmd, timeout=90, stdin=None):
    return subprocess.run(
        ["ssh", "-i", f"{HOME}/.ssh/{key}", "-o", "IdentitiesOnly=yes",
         "-o", "StrictHostKeyChecking=yes", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
         "-o", f"UserKnownHostsFile={HOME}/.ssh/known_hosts",
         f"root@{host}", cmd],
        input=stdin, capture_output=True, text=True, timeout=timeout)


def panel(cmd, timeout=200, stdin=None):
    result = ssh(PANEL, PANEL_KEY, WRITER_CHECK + cmd, timeout, stdin)
    if result.returncode == 75:
        raise SystemExit("所选面板处于停写状态或服务不可用，先核对角色。")
    return result


def egress(port, timeout=18):
    try:
        return subprocess.run(
            ["curl", "-s", "--max-time", str(timeout - 3), "--socks5-hostname",
             f"127.0.0.1:{port}", "https://api.ipify.org"],
            capture_output=True, text=True, timeout=timeout).stdout.strip()
    except Exception:
        return ""


# 面板侧的检查在 A1 上就地跑,避免把 229 个账号的数据拉回本机
PANEL_PROBE = r'''
import base64, json, re, time
from collections import Counter
from pathlib import Path
D = Path("/etc/panai-panel")
cfg = json.loads((D / "config.json").read_text(encoding="utf-8"))
roster = json.loads((D / "roster.json").read_text(encoding="utf-8"))
sub_dir = Path(cfg.get("sub_dir", "/var/www/sub"))
grp = lambda n: re.sub(r"-\d+$", "", n or "")

out = {"total": len(roster), "groups": dict(Counter(grp(m.get("name")) for m in roster.values()))}
out["limits"] = {g: sorted({float(m.get("usage_limit_GB") or 0)
                            for m in roster.values() if grp(m.get("name")) == g})
                 for g in out["groups"]}
out["disabled"] = [m.get("name") for m in roster.values() if not m.get("enable", True)]
out["maxips"] = dict(Counter(str(m.get("max_ips")) for m in roster.values()))
# 按组取并发上限的**取值集合**。全局分布看不出"哪个组配错了",
# 而策略本来就是按组给的。
out["maxips_by_group"] = {g: sorted({int(m.get("max_ips") or 0)
                                     for m in roster.values()
                                     if grp(m.get("name")) == g})
                          for g in out["groups"]}
out["comments_by_group"] = {g: sorted({(m.get("comment") or "")
                                       for m in roster.values()
                                       if grp(m.get("name")) == g})
                            for g in out["groups"]}
out["expiring"] = sum(1 for m in roster.values() if m.get("expire_at"))

qp = cfg.get("quota_policy") or {}
out["quota"] = {"node_throttle_gb": qp.get("node_throttle_gb"),
                "total_gb": qp.get("total_gb"),
                "patterns": qp.get("patterns") or []}
# 旧键必须彻底消失。它与 quota_policy 并存就是双事实源:
# 读哪一份得出的结论不同,而两份都"看起来是配置"。
out["legacy_quota_key"] = bool(cfg.get("node_quota_policies"))
out["no_record_groups"] = sorted(cfg.get("no_traffic_record_groups") or [])
out["ban_notify"] = {"chat_ids": len(((cfg.get("alerts") or {}).get("ban_notify")
                                      or {}).get("chat_ids") or []),
                     "dm": len(((cfg.get("alerts") or {}).get("ban_notify")
                                or {}).get("dm") or [])}
# 必须取**生效值**,不是 config.json 里的原始值。
# 面板可调的处置方式写在 alert-settings.json 覆盖层,与配置层合并后才是真值 ——
# 只读配置层会把"只告警"报成"会断线",而这恰恰是最不能报错的一项:
# 它决定同事明天会不会被踢下线。
import importlib.util as _iu
_s = _iu.spec_from_file_location("al", "/opt/panai-panel/panai_alert.py")
_al = _iu.module_from_spec(_s); _s.loader.exec_module(_al)
_al.init(cfg)
w = _al._acfg().get("network_watch") or {}
out["watch"] = {"groups": len(w.get("patterns") or []), "require": w.get("require"),
                "action": w.get("action"), "strikes": w.get("strikes"),
                "raw_action": ((cfg.get("alerts") or {}).get("network_watch") or {}).get("action")}
out["exempt"] = sorted(_al._acfg().get("exempt_accounts") or [])
# 二次代理封号的**前提**是该组在 network_watch.patterns 里 ——
# 漏一个组,它的二次代理永远检不出来,而且不报错。
_pat = {p.rstrip("-") for p in (w.get("patterns") or [])}
_func = {p.rstrip("-") for p in (cfg.get("quota_policy", {}).get("patterns") or [])}
_never = set(cfg.get("never_auto_disable_groups") or [])
_norec = set(cfg.get("no_traffic_record_groups") or [])
out["func_not_watched"] = sorted(_func - _pat)
# 非职能组、且不是免记录两岗的,都必须受守卫保护
_allg = set(out["groups"])
out["unguarded"] = sorted(_allg - _func - _never - _norec)
out["func_guarded"] = sorted(_func & _never)

import sys
sys.path.insert(0, "/opt/panai-panel")
from panai_subscriptions import ordered
from panai_transport import delivery_paths
dist, wrong, missing = Counter(), [], []
mismatched = 0
for uid, m in roster.items():
    f = sub_dir / (m.get("subid") or "")
    if not f.is_file():
        missing.append(m.get("name")); continue
    try:
        links = base64.b64decode(f.read_text().strip() + "==").decode("utf-8", "ignore")
    except Exception:
        missing.append(m.get("name")); continue
    count = len(re.findall(r"vless://", links))
    dist[count] += 1
    mismatched += int(count != len(delivery_paths(ordered(cfg, m))))
    if set(re.findall(r"vless://([0-9a-fA-F-]{36})@", links)) != {uid}:
        wrong.append(m.get("name"))
out["sub"] = {"dist": dict(dist), "mismatched": mismatched, "wrong": wrong[:5], "missing": missing[:5],
              "json": len(list(sub_dir.glob("*.json"))), "files": len(list(sub_dir.iterdir()))}
# 双事实源检测:同一个字段若在配置层与覆盖层都有定义,读配置文件的人会得到
# 与实际相反的结论。这个自检的第一版就栽在这里,把"只告警"报成了"会断线"。
# 守卫在这里,不在文档里 —— 写进文档的规矩会被遗忘,写进测试的不会。
def _flat(d, pre=""):
    r = {}
    for k, v in (d or {}).items():
        key = f"{pre}.{k}" if pre else k
        r.update(_flat(v, key)) if isinstance(v, dict) else r.update({key: v})
    return r
_ov_path = D / "alert-settings.json"
_ov = json.loads(_ov_path.read_text(encoding="utf-8")) if _ov_path.is_file() else {}
_dup = sorted(set(_flat(cfg.get("alerts"))) & set(_flat(_ov)))
out["dual_source"] = [{"key": k, "config": _flat(cfg.get("alerts"))[k],
                       "overlay": _flat(_ov)[k]} for k in _dup]

out["geo_local"] = Path("/opt/panai-panel/geodata/city.idx").is_file()
src = Path("/opt/panai-panel/panai_conn.py").read_text(encoding="utf-8")
out["geo_remote_off"] = "_geo_enrich_remote_disabled" in src
print(json.dumps(out, ensure_ascii=False))
'''

NODE_PROBE = r'''
import json, subprocess
def run(*a):
    try:
        r = subprocess.run(a, capture_output=True, text=True, timeout=15)
        return r.stdout if r.returncode == 0 else ""
    except Exception:
        return ""
c = json.load(open("/usr/local/etc/xray/config.json"))
listeners = [x for x in c["inbounds"] if x.get("protocol") == "vless"]
i = next((x for x in listeners if x.get("streamSettings", {}).get("security") == "reality"), {})
rules = (c.get("routing") or {}).get("rules") or []
expected = set()
for ib in listeners:
    stream = ib.get("streamSettings") or {}
    proto = "udp" if (stream.get("tlsSettings") or {}).get("alpn") == ["h3"] else "tcp"
    expected.add((proto, str(ib["port"])))
listening = set()
for line in run("ss", "-Hlnutp").splitlines():
    fields = line.split()
    if len(fields) >= 5 and '"xray"' in line:
        listening.add((fields[0], fields[4].rsplit(":", 1)[-1]))
est = sum(1 for line in run("ss", "-Htnp", "state", "established").splitlines()
          if '"xray"' in line and len(line.split()) >= 3 and ("tcp", line.split()[2].rsplit(":", 1)[-1]) in expected)
version = run(XB, "version").split()
print(json.dumps({
    "version": version[1] if len(version) >= 2 else "?",
    "active": run("systemctl", "is-active", "xray").strip(),
    "listening": bool(expected) and expected.issubset(listening), "established": est,
    "clients": len((i.get("settings") or {}).get("clients") or []),
    "pq": bool(listeners) and all("mlkem" in ((ib.get("settings") or {}).get("decryption") or "").lower()
              for ib in c["inbounds"] if ib.get("protocol") == "vless"),
    "bt": any("bittorrent" in (r.get("protocol") or []) for r in rules),
    "priv": any("geoip:private" in (r.get("ip") or []) for r in rules),
    "metrics": "metrics" in c,
    "routing_svc": "RoutingService" in ((c.get("api") or {}).get("services") or []),
    "dest": ((i.get("streamSettings") or {}).get("realitySettings") or {}).get("dest"),
    # 凭据暴露面。config.json 里躺着全部账号的 UUID,而 UUID 就是 VLESS
    # 凭据本体 —— 它的权限位是一件必须被判据盯住的事,不是运维习惯问题。
    # email 里若还是 uuid,access.log 每行都带着明文凭据。
    "email_is_uuid": sum(
        1 for ib in c.get("inbounds", [])
        for cl in ((ib.get("settings") or {}).get("clients") or [])
        if str(cl.get("email") or "") == str(cl.get("id") or "")),
    "cfg_mode": int(run("bash", "-c",
        "stat -c %a /usr/local/etc/xray/config.json").strip() or "0", 8),
    "log_mode": int(run("bash", "-c",
        "stat -c %a /var/log/xray/access.log 2>/dev/null || echo 600").strip() or "0", 8),
    "run_user": run("bash", "-c",
        "ps -o user= -C xray 2>/dev/null | head -1").strip(),
    # per-user 计量策略。一旦是关的,**所有人都会显示零流量,而系统看起来
    # 完全正常** —— 配额、超量降速、账单全部静默失真。这是本项目最怕的
    # 那类失效:没有报错,只有一片安静的零。
    "stats_user": all(
        (v or {}).get("statsUserUplink") and (v or {}).get("statsUserDownlink")
        for v in ((c.get("policy") or {}).get("levels") or {}).values()
    ) and bool(((c.get("policy") or {}).get("levels") or {})),
    "client_levels": sorted({cl.get("level", 0)
        for ib in c.get("inbounds", [])
        for cl in ((ib.get("settings") or {}).get("clients") or [])}),
}, ensure_ascii=False))
'''.replace("XB", '"/usr/local/bin/xray"')


def main():
    ap = argparse.ArgumentParser(description="PanAI-FreeVPN 全量自检")
    ap.add_argument("--quick", action="store_true", help="跳过耗时项与热切换往返")
    ap.add_argument("--only", default="", help="只跑指定层,逗号分隔,如 A,C,E")
    a = ap.parse_args()
    only = {x.strip().upper() for x in a.only.split(",") if x.strip()}
    run = lambda L: (not only) or L in only
    t0 = time.time()

    print("=" * 78)

    pdata = {}
    if run("A") or run("B") or run("G"):
        r = panel("python3 -", stdin=PANEL_PROBE, timeout=300)
        try:
            pdata = json.loads((r.stdout or "").strip().splitlines()[-1])
        except Exception:
            print("  FAIL  无法从面板取数:", (r.stderr or "")[-160:])
            return 1

    if run("A"):
        print("\nA 编制与额度")
        # 面板配置不得留下与 nodes 分叉的遗留单数 node 字段。
        #
        # 2026-09-08 查出:config.json 里同时存在 node(单数)与 nodes(4 条),
        # node 的地址与 nodes[0] 相同,**encryption 却不一样**。
        # 三处代码(_nodes / all_nodes)都是"nodes 为空才回落到 node"的守卫,
        # 所以此刻读不到它。但订阅生成正是走这条链路 —— 哪天 nodes 因为
        # 一次编辑或迁移变空,面板就会静默拿一串过期的 encryption 去发订阅,
        # 而链接上只是几个字符的差别,肉眼看不出。本项目已经栽过一次
        # "部署脚本产出的新节点没有后量子加密",形状一模一样。
        r = panel("python3 -c \"import json,hashlib;"
                  "c=json.load(open('/etc/panai-panel/config.json'));"
                  "n=c.get('node');ns=c.get('nodes') or [];"
                  "h=lambda v: hashlib.sha256(str(v).encode()).hexdigest()[:12];"
                  "print(json.dumps({'has':bool(n),'n':len(ns),"
                  "'div':bool(n) and any((x.get('address')==n.get('address')) and "
                  "(x.get('encryption')!=n.get('encryption')) for x in ns)}))\"",
                  timeout=60)
        try:
            legacy = json.loads((r.stdout or "").strip().splitlines()[-1])
        except Exception:
            legacy = None
        if legacy is not None:
            chk("A", "面板配置无遗留单数 node 字段", not legacy["has"],
                ("nodes 有 %d 条,却仍留着 node(单数)%s" %
                 (legacy["n"], ",且 encryption 与同地址的 nodes 项不一致"
                  if legacy["div"] else "")) if legacy["has"] else "只有 nodes")
        bad = [f"{g}:{pdata['groups'].get(g, 0)}≠{w}" for g, w in HEADCOUNT.items()
               if pdata["groups"].get(g, 0) != w]
        chk("A", "编制数量", not bad, "、".join(bad) if bad else f"共 {pdata['total']} 个")
        lim_bad = []
        # 2026-08-22 起取消账号总量封顶,配额只按节点计量。
        # 职能组的 usage_limit_GB 必须是 0 —— 只要还留着非零值,
        # monthly_quota 就会按总量再限一次速,等于两套配额同时生效。
        for g in FUNC_GROUPS:
            if pdata["limits"].get(g) not in ([0.0], None):
                lim_bad.append(f"{g}={pdata['limits'].get(g)}(应为 0:总量封顶已取消)")
        for g in UNLIM_GROUPS:
            if pdata["limits"].get(g) not in ([0.0], None):
                lim_bad.append(f"{g}={pdata['limits'].get(g)}")
        chk("A", "额度设置(总量封顶已取消,全为 0)", not lim_bad,
            "、".join(lim_bad[:4]) if lim_bad else f"{len(FUNC_GROUPS) + len(UNLIM_GROUPS)} 个组均无总量封顶")
        chk("A", "无账号被停用", not pdata["disabled"], "、".join(pdata["disabled"][:4]))
        # 并发上限**按组**校验。旧判据是"一律不许为 0",而新策略明确要求
        # 独任岗与不限制组不限并发(=0),职能号限 5 —— 一个全局阈值表达不了
        # 两种策略,继续用它只会得到一条永远红着、于是没人再看的判据。
        mx_bad = []
        for g, want in ((g, 0) for g in UNLIM_GROUPS + SOLO_GROUPS):
            got = pdata["maxips_by_group"].get(g)
            if got not in (None, [want]):
                mx_bad.append(f"{g}={got}(应 {want})")
        for g in FUNC_GROUPS:
            got = pdata["maxips_by_group"].get(g)
            if got not in (None, [5]):
                mx_bad.append(f"{g}={got}(应 5)")
        chk("A", "并发上限按组符合策略(不限制组 0 / 职能号 5)", not mx_bad,
            "、".join(mx_bad[:4]) if mx_bad else f"{len(FUNC_GROUPS) + len(UNLIM_GROUPS)} 组全部符合")
        q = pdata.get("quota") or {}
        chk("A", "配额 = 单节点 10GB 降速 + 合计 300GB 封顶",
            q.get("node_throttle_gb") == 10 and q.get("total_gb") == 300,
            f"单节点 {q.get('node_throttle_gb')}GB · 合计 {q.get('total_gb')}GB")
        # 总额度必须是常量,不能由节点数推导 —— 否则每加一台机器,
        # 所有人的额度就悄悄涨一截,而配置里没有一处写着这件事。
        chk("A", "总额度与节点数无关", q.get("total_gb") == 300,
            f"{len(NODES)} 个节点下仍为 {q.get('total_gb')}GB")
        chk("A", "无废弃的 node_quota_policies(双事实源)",
            not pdata.get("legacy_quota_key"),
            "仍存在旧键,与 quota_policy 并存会读出两种结论"
            if pdata.get("legacy_quota_key") else "已清除")
        chk("A", "配额覆盖 10 个职能组", len(q.get("patterns") or []) == 10,
            f"{len(q.get('patterns') or [])} 组")
        # 原先这里断言"每节点上限之和 = 总量封顶"。总量取消后这条不变式不存在了,
        # 换成真正该守的那条:每个节点都需要返回计量结果。
        # 它曾经三台取不到 —— 远端命令没有 shlex.join,`-pattern user>>>` 的 >>>
        # 被远端 shell 当成重定向,而空结果又被当成"该节点没有流量"记进账。
        # 总量封顶取消后,每节点计量是唯一的执行依据,漏计等于不执行。
        r = panel("cd /opt/panai-panel && python3 -c \"import importlib.util as iu;"
                  "s=iu.spec_from_file_location('q','/opt/panai-panel/panai_node_quota.py');"
                  "m=iu.module_from_spec(s);s.loader.exec_module(m);"
                  "cfg=m.load_json(m.CFG_PATH,{});"
                  "print(sum(1 for n in (cfg.get('nodes') or []) "
                  "if m.node_stats(cfg,n) is not None))\"", timeout=200)
        got = (r.stdout or "").strip().splitlines()[-1] if r.stdout else "?"
        chk("A", "在册节点均有计量", r.returncode == 0 and bool(NODES) and got == str(len(NODES)), f"{got}/{len(NODES)} 台")
        w = pdata["watch"]
        chk("A", "入网检测覆盖全部 17 个记录组", w["groups"] == 17, f"{w['groups']} 组")
        chk("A", "入网判据 = 广东省+电信",
            (w["require"] or {}).get("region") == "Guangdong"
            and "chinanet" in ((w["require"] or {}).get("isp_keywords") or []),
            json.dumps(w["require"], ensure_ascii=False))
        # 用户 2026-09-07 定:所有账号允许全球网络登录,非深圳电信只飞书提示。
        # 这一条是**硬判据**不是提示 —— 处置方式一旦被改回 throttle/kick,
        # 同事会在不知情的情况下被降速或断线。
        chk("A", "登录地点一律只提示不处置", w["action"] == "alert",
            f"生效值={w['action']}(应为 alert)"
            + (f" · 配置层={w.get('raw_action')}" if w.get("raw_action") else ""))
        chk("A", "免记录组 = 架构/全栈 两个独任岗",
            sorted(pdata.get("no_record_groups") or []) == sorted(NO_RECORD_GROUPS),
            "、".join(pdata.get("no_record_groups") or []) or "空")
        # 职能组必须全在入网检测范围内 —— 这是二次代理能被判出来的前提。
        chk("A", "职能组全部在入网检测范围内",
            not pdata.get("func_not_watched"),
            "缺:" + "、".join(pdata.get("func_not_watched") or [])
            if pdata.get("func_not_watched") else "10 组齐全")
        # 反过来:非职能组必须全部受"永不自动封号"守卫
        chk("A", "非职能组全部受永不封号守卫",
            not pdata.get("unguarded"),
            "未受保护:" + "、".join(pdata.get("unguarded") or [])
            if pdata.get("unguarded") else "9 组齐全")
        # 两个名单不能有交集,否则同一个组既该封又不许封
        chk("A", "职能组与守卫组无交集", not pdata.get("func_guarded"),
            "同时出现在两边:" + "、".join(pdata.get("func_guarded") or [])
            if pdata.get("func_guarded") else "互斥")
        chk("A", "封号通知已配群与私发",
            (pdata.get("ban_notify") or {}).get("chat_ids", 0) >= 1
            and (pdata.get("ban_notify") or {}).get("dm", 0) >= 1,
            json.dumps(pdata.get("ban_notify"), ensure_ascii=False))
        dual = pdata.get("dual_source") or []
        chk("A", "无双事实源(同字段只在一层定义)", not dual,
            "、".join(f"{d['key']}:配置={d['config']} 覆盖={d['overlay']}" for d in dual)
            if dual else "配置层管范围与判据 · 覆盖层管运营开关,互不重叠")
        chk("A", "已设有效期的账号", True, f"{pdata['expiring']}/{pdata['total']}", warn_only=True)

        # 静默失联:拉过订阅、却从未产生过一个字节。
        #
        # 内核低于 ML-KEM-768 起始版的客户端**握不上手**,症状是"连不上、
        # 查不出" —— 服务端不报错,同事只看到超时,通常也不会来报。
        # 订阅请求的 User-Agent 补不了这一课:实测 51 个样本里 42 个是通用
        # Mozilla/5.0,而 v2rayN/7.21.3 报的是 GUI 版本不是内核版本,
        # 拿它当内核版本就是用代理指标冒充结果指标。
        # 可靠的信号是这个:拉了订阅 = 装过;零流量 = 从没握上手。
        #
        # 用 last 不用 used:used 是**本计费期**用量,会在跨月和人工重置时归零
        # (2026-09-09 15:00 就重置过一次),拿它判断"从未连上"会把全员误报。
        # last 是当前计数器读数,反映自该节点 xray 启动以来的累计,才是这里要的。
        # 只提示不失败 —— 也可能是领了号还没开始用,需要人去问一句。
        r = panel("python3 -c \"import json,time;"
                  "a=json.load(open('/etc/panai-panel/sub-audit.json'));"
                  "s=json.load(open('/etc/panai-panel/node-user-traffic.json'));"
                  "R=json.load(open('/etc/panai-panel/roster.json'));"
                  "used={};"
                  "[used.__setitem__(u, used.get(u,0)+ (v or {}).get('last',0)) "
                  "for b in (s.get('nodes') or {}).values() for u,v in b.items()];"
                  "seen={};"
                  "[seen.__setitem__(e['uuid'], max(seen.get(e['uuid'],0), e.get('ts') or 0)) "
                  "for e in (a.get('events') or []) if e.get('uuid')];"
                  "out=[[ (R.get(u) or {}).get('name') or u[:8], "
                  "time.strftime('%m-%d', time.localtime(t))] "
                  "for u,t in seen.items() if used.get(u,0)==0 and (R.get(u) or {}).get('enable',True)];"
                  "print(json.dumps(sorted(out)))\"", timeout=60)
        try:
            silent = json.loads((r.stdout or "").strip().splitlines()[-1])
        except Exception:
            silent = None
        if silent is not None:
            chk("A", "无「拉过订阅却零流量」的账号", not silent,
                ("、".join("%s(%s)" % (n, d) for n, d in silent[:6])
                 + ("… 共 %d 个" % len(silent) if len(silent) > 6 else ""))
                if silent else "订阅拉取者全部有流量记录",
                warn_only=True)

    if run("B"):
        print("\nB 订阅")
        s = pdata["sub"]
        chk("B", "订阅文件齐全", not s["missing"], "、".join(s["missing"]) or f"{pdata['total']} 条")
        chk("B", "每个账号的订阅数量符合发布策略",
            bool(s["dist"]) and s.get("mismatched") == 0, str(s["dist"]))
        chk("B", "身份与账号一致", not s["wrong"], "、".join(s["wrong"]))
        chk("B", "自动选路配置齐全", s["json"] == pdata["total"], f"{s['json']}/{pdata['total']}")
        counts = {}
        for code, ip, key, _ in NODES:
            r = ssh(ip, key, "ls /var/www/sub | wc -l", timeout=60)
            counts[code] = (r.stdout or "").strip() if r.returncode == 0 else ""
        vals = set(counts.values())
        chk("B", "各节点订阅文件数一致", len(vals) == 1 and all(v.isdigit() and int(v) > 0 for v in vals), str(counts))

    if run("C"):
        print("\nC 节点健康与能力")
        for code, ip, key, _ in NODES:
            r = ssh(ip, key, "python3 -", stdin=NODE_PROBE, timeout=90)
            try:
                d = json.loads((r.stdout or "").strip().splitlines()[-1])
            except Exception:
                chk("C", f"{code} 采集", False, (r.stderr or "无输出")[-80:]); continue
            chk("C", f"{code} 版本 {TARGET_XRAY}", d["version"] == TARGET_XRAY, d["version"])
            chk("C", f"{code} 服务与 VLESS 监听", d["active"] == "active" and d.get("listening") is True,
                f"{d['active']} · 已建立 TCP 连接 {d['established']} 条")
            chk("C", f"{code} 后量子加密", d["pq"], "ML-KEM-768" if d["pq"] else "未启用")
            # 服务端开了 ML-KEM-768,客户端内核低于某个版本就**握不上手**,
            # 表现是"连不上、查不出",不会有任何一侧报错。
            # 客户端下限写在 src/vpn_selfcheck.py 的 KERNEL_MIN 里,
            # 它必须真的存在、且不低于引入该能力的版本 —— 两个常量各说各话,
            # 等于没有下限。TARGET_XRAY 只管服务端,管不到同事的客户端。
            if d["pq"]:
                import re as _re
                _sc = (REPO / "src" / "vpn_selfcheck.py").read_text(encoding="utf-8")
                _m = _re.search(r"KERNEL_MIN\s*=\s*\((\d+),\s*(\d+),\s*(\d+)\)", _sc)
                _kmin = tuple(int(x) for x in _m.groups()) if _m else None
                chk("C", f"{code} 客户端内核下限已钉住且不低于后量子起始版",
                    bool(_kmin) and _kmin >= PQ_MIN_CLIENT,
                    ("KERNEL_MIN=%d.%d.%d(后量子起始 %d.%d.%d)" % (_kmin + PQ_MIN_CLIENT))
                    if _kmin else "src/vpn_selfcheck.py 里找不到 KERNEL_MIN")
            chk("C", f"{code} 能力(BT/内网/metrics/热改路由)",
                all((d["bt"], d["priv"], d["metrics"], d["routing_svc"])),
                f"BT={d['bt']} 内网={d['priv']} metrics={d['metrics']} Routing={d['routing_svc']}")
            # 凭据文件不得全局可读。config.json 里是全部 229 个账号的 UUID,
            # 而 UUID 就是 VLESS 凭据本体 —— 拿到即可冒充该账号上网。
            # xray 以 nobody 运行,面向公网;配置若是 644,这个进程一旦被攻破
            # 就能读走全部凭据。改成 root:nogroup 640 后 nobody 仍可读,
            # 其他身份读不到。2026-09-08 查出四台全是 644。
            cm = d.get("cfg_mode")
            chk("C", f"{code} 凭据配置不得全局可读", cm is not None and not (cm & 0o007),
                "config.json = %o%s" % (cm or 0,
                    "(全局可读,应为 640 root:nogroup)" if (cm or 0) & 0o007 else ""))
            # email 不得等于 id。email 会原样写进 access.log 每一行,
            # 而 uuid 就是 VLESS 凭据本体 —— 日志外泄即账号外泄。
            # 2026-09-09 全量换成账号名;这条判据防的是它被悄悄改回去
            # (新建账号走 panai-node-user,漏传名字就会回落成 uuid)。
            eu = d.get("email_is_uuid")
            chk("C", f"{code} 账号 email 不得是明文 UUID", eu == 0,
                "全部使用账号名" if eu == 0 else
                "%d 个账号的 email 仍是 uuid —— access.log 会带明文凭据" % eu)
            lm = d.get("log_mode")
            chk("C", f"{code} access.log 不得全局可读", lm is not None and not (lm & 0o007),
                "access.log = %o · 运行身份 %s" % (lm or 0, d.get("run_user") or "?"))
            # 计量策略必须开着,且客户端用的 level 必须被策略覆盖。
            # 少了后半条,策略"开着"但客户端在别的 level 上 —— 判据为真、
            # 目标仍是假,正是本项目规约里点名的那种查了等于没查。
            lv_ok = set(d.get("client_levels") or [0]) <= {0}
            chk("C", f"{code} per-user 计量策略已开启",
                bool(d.get("stats_user")) and lv_ok,
                "statsUser=%s · 客户端 level=%s%s" % (
                    d.get("stats_user"), d.get("client_levels"),
                    "" if lv_ok else " ← 有客户端不在 level 0,策略可能没覆盖到"))

    if run("D") and not a.quick:
        print("\nD 服务端准入(全量)")
        r = panel("python3 -c \"import json;r=json.load(open('/etc/panai-panel/roster.json'));"
                  "print(json.dumps(list(r)))\"", timeout=120)
        uids = json.loads(r.stdout)
        for code, ip, key, _ in NODES:
            rr = ssh(ip, key, "cat /usr/local/etc/xray/config.json", timeout=120)
            txt = rr.stdout or ""
            miss = [u for u in uids if u not in txt]
            chk("D", f"{code} 账号下发", not miss,
                f"缺 {len(miss)} 个" if miss else f"{len(uids)}/{len(uids)}")

    if run("E"):
        print("\nE 本机出口")
        for code, ip, _, port in NODES:
            got = egress(port)
            chk("E", f"{code} 专用口 :{port}", got == ip, got or "无响应")
        auto = egress(10808)
        chk("E", "自动出口 :10808", auto in [n[1] for n in NODES], auto or "无响应")

    if run("F"):
        print("\nF 内核选路")
        r = subprocess.run([XRAY, "api", "bi", f"-s={API}", BAL],
                           capture_output=True, text=True, timeout=20)
        chk("F", "运行时 API 可达", r.returncode == 0,
            "10855 未监听,热切换不可用" if r.returncode else "")
        if r.returncode == 0:
            ov = sel = None
            sec = ""
            for line in r.stdout.splitlines():
                low = line.strip().lower()
                if low.startswith("- selecting override"):
                    sec = "o"; continue
                if low.startswith("- selects"):
                    sec = "s"; continue
                for w in line.split():
                    if w.count("-") == 2 and w.upper() == w:
                        if sec == "o":
                            ov = w
                        elif sec == "s" and sel is None:
                            sel = w
            chk("F", "balancer 选路", bool(ov or sel),
                f"钉住={ov or '无'} · leastPing={sel or '无'}")
            # 本机 auto 入口可能被 switch-node.py **钉死**在某个节点上:
            # routing 里一条 {inboundTag:[socks-auto,...], outboundTag:<节点>}
            # 排在所有 balancerTag 规则之前,流量根本走不到 balancer。
            # 这种状态下 `xray api bo` 改的是 balancer,而出口由那条规则决定 ——
            # 判据若不认这件事,就会在每一台"已钉住"的机器上永远红着,
            # 而一条永远红的判据等于没有判据(本项目吃过这个亏)。
            # 本机 auto 入口可能被钉死在某个节点上:routing 里一条
            # {inboundTag:[socks-auto,...], outboundTag:<节点>} 排在所有
            # balancerTag 规则之前,流量根本走不到 balancer。
            #
            # 但"钉住"分两种,必须分开判 —— 我 2026-09-07 第一版判据把两种混为一谈,
            # 结果会给一个真故障开绿灯:
            #   · 钉的是**存在的**出站 = 有人主动选了节点,合理状态,只是热切换不适用;
            #   · 钉的是**不存在的**出站 = 故障。当天 10:32 的"诊断与修复"就把
            #     balancer 规则删掉、换成了指向 proxy-la 的规则,而配置里
            #     从来没有叫 proxy-la 的出站。自动选路与故障切换双双失效,
            #     错误还被调用方的 `2>/dev/null || true` 吞掉。
            pinned = None
            outs = set()
            try:
                _c = json.loads(pathlib.Path("/etc/xray-client/config.json")
                                .read_text(encoding="utf-8"))
                outs = {o.get("tag") for o in _c.get("outbounds") or []}
                for _r in _c.get("routing", {}).get("rules", []):
                    _tags = _r.get("inboundTag") or []
                    if _r.get("balancerTag"):
                        break               # 先遇到 balancer 规则 = 没被钉住
                    if "socks-auto" in _tags and _r.get("outboundTag"):
                        pinned = _r["outboundTag"]
                        break
            except Exception:
                pass
            chk("F", "auto 入口指向的出站真实存在", pinned is None or pinned in outs,
                f"钉住 {pinned},而出站里没有这个 tag(现有:{sorted(x for x in outs if x)}) "
                f"—— 自动选路与故障切换已失效"
                if (pinned and pinned not in outs) else
                (f"已钉住 {pinned}(有人主动选了节点,合理)" if pinned
                 else "未钉住,跟随 balancer"))
            if pinned:
                chk("F", "auto 入口是否跟随 balancer", True,
                    f"否 —— 被钉在 {pinned},热切换往返不适用", warn_only=True)

            # 私有地址与本机域名**必须直连**。走代理等于把局域网访问送去
            # 几千公里外,轻则不通、重则绕一圈回来 —— 而且它是静默的:
            # 服务 active、端口在听、上网也正常,只有访问 192.168.x 时才炸,
            # 没人会把那个现象和 VPN 路由联系起来。
            #
            # 2026-09-12 本机实测:auto 入口的 geoip:private 与 domain:localhost
            # 两条都指向 USA-LAX-A2。成因是 switch-node.py 的"铁律 1"按
            # **当前值**判(只跳过已经是 direct/block 的),一旦某次被改坏,
            # 之后每次切换都跟着改,错误自我延续。现已改为按**条件**判。
            _MUST_DIRECT = {"geoip:private", "domain:localhost"}
            tunnelled = []
            try:
                for _r in _c.get("routing", {}).get("rules", []):
                    _vals = []
                    for _k in ("ip", "domain"):
                        _v = _r.get(_k) or []
                        _vals += [_v] if isinstance(_v, str) else list(_v)
                    if not (_MUST_DIRECT & set(_vals)):
                        continue
                    _out = _r.get("outboundTag")
                    if _out not in ("direct", "block"):
                        tunnelled.append(f"{sorted(_MUST_DIRECT & set(_vals))[0]}→"
                                         f"{_out or ('bal:' + str(_r.get('balancerTag')))}")
            except Exception:
                pass
            chk("F", "私有地址/本机域名保持直连", not tunnelled,
                ("局域网流量被送进隧道:" + "、".join(tunnelled) +
                 " —— 跑 switch-node.py 任一节点即可自动修复")
                if tunnelled else "全部 direct")
            if not a.quick and (ov or sel) and not pinned:
                cur = ov or sel
                spare = next(c for c, _, _, _ in NODES if c != cur)
                before = egress(10808)
                subprocess.run([XRAY, "api", "bo", f"-s={API}", f"-b={BAL}", spare],
                               capture_output=True, timeout=20)
                time.sleep(3)
                mid = egress(10808)
                subprocess.run([XRAY, "api", "bo", f"-s={API}", f"-b={BAL}", cur],
                               capture_output=True, timeout=20)
                time.sleep(3)
                after = egress(10808)
                want = next(i for c, i, _, _ in NODES if c == spare)
                chk("F", "热切换往返", mid == want and after == before,
                    f"{before} → {mid} → {after}")

    if run("G"):
        print("\nG 归属地库")
        chk("G", "本地离线库已部署", pdata.get("geo_local", False))
        chk("G", "已停用外部归属地接口", pdata.get("geo_remote_off", False),
            "同事 IP 不再外发第三方")
        probe = (
            "import os,sys,json;os.environ.setdefault('PANAI_GEO_DIR','/opt/panai-panel/geodata');"
            "sys.path.insert(0,'/opt/panai-panel');import panai_geo as G;"
            "print(json.dumps({i:G.lookup(i) for i in "
            "['114.114.114.114','202.96.128.86','192.0.2.231','42.194.240.167']},ensure_ascii=False))")
        r = panel(f'python3 -c "{probe}"', timeout=120)
        try:
            g = json.loads(r.stdout)
            for ip, cc, reg, asn in (("114.114.114.114", "CN", "Jiangsu", None),
                                     ("202.96.128.86", "CN", "Guangdong", "AS4134"),
                                     ("192.0.2.231", "US", None, "AS25820"),
                                     ("42.194.240.167", "CN", "Guangdong", "AS45090")):
                d = g.get(ip) or {}
                ok = (d.get("cc") == cc and (not reg or d.get("region") == reg)
                      and (not asn or (d.get("as") or "").startswith(asn)))
                chk("G", f"锚点 {ip}", ok,
                    f"{d.get('cc')}/{d.get('region')}/{d.get('city')} · {str(d.get('as'))[:24]}")
        except Exception as e:
            chk("G", "锚点校验", False, f"{type(e).__name__}: {(r.stderr or '')[-80:]}")

    if run("H"):
        print("\nH 入网判据")
        cases = [
            ("深圳电信", "CN", "Guangdong", "CHINANET-BACKBONE", "AS4134 CHINANET", None),
            ("广州电信", "CN", "Guangdong", "CHINANET", "AS4134 CHINANET", None),
            ("深圳联通", "CN", "Guangdong", "China Unicom", "AS17623 CNCGROUP", "violation"),
            ("北京电信(出省)", "CN", "Beijing", "CHINANET", "AS4134 CHINANET", "violation"),
            ("腾讯云(机房)", "CN", "Guangdong", "TENCENT-NET-AP", "AS45090 TENCENT", "violation"),
            ("境外泰国", "TH", "Bangkok", "SBN-AWN", "AS45458 SBN-AWN", "violation"),
        ]
        probe = (
            "import json,time,importlib.util as iu;"
            "s=iu.spec_from_file_location('al','/opt/panai-panel/panai_alert.py');"
            "al=iu.module_from_spec(s);s.loader.exec_module(al);"
            "cfg=json.load(open('/etc/panai-panel/config.json'));al.init(cfg);"
            "r=json.load(open('/etc/panai-panel/roster.json'));"
            "u=[k for k,m in r.items() if m.get('name')=='开发专用-002'][0];now=int(time.time());"
            "cs=" + json.dumps([[c[0], c[1], c[2], c[3], c[4]] for c in cases]) + ";"
            "res={};\n"
            "for i,(lab,cc,reg,isp,asn) in enumerate(cs):\n"
            "    ip='9.9.9.%d'%(i+1)\n"
            "    v=al.network_violations({u:{'ips':{ip:{'last':now}}}},"
            "{ip:{'cc':cc,'region':reg,'isp':isp,'as':asn}},r)\n"
            "    res[lab]=(v[0]['level'] if v else None)\n"
            "n=[x['address'] for x in cfg['nodes']][0]\n"
            "v=al.network_violations({u:{'ips':{n:{'last':now}}}},{n:{'cc':'US'}},r)\n"
            "res['我方节点IP']=('chain' if v and v[0].get('chain') else (v[0]['level'] if v else None))\n"
            "print(json.dumps(res,ensure_ascii=False))")
        r = panel("python3 - ", stdin=probe, timeout=200)
        try:
            got = json.loads((r.stdout or "").strip().splitlines()[-1])
            for lab, _, _, _, _, want in cases:
                chk("H", f"判定 · {lab}", got.get(lab) == want,
                    f"判定={got.get(lab) or '放行'}")
            chk("H", "判定 · 二次代理", got.get("我方节点IP") == "chain",
                f"判定={got.get('我方节点IP')}")
        except Exception as e:
            chk("H", "判据套件", False, f"{type(e).__name__}: {(r.stderr or '')[-100:]}")

    if run("I"):
        print("\nI 面板接口")
        # 先探活:面板重启期间(约 1~2 秒)所有端点都会回 000,
        # 直接开测会把一次重启报成 8 项失败 —— 那是测试在制造噪声,不是发现问题。
        ready = False
        for _ in range(15):
            r = panel('curl -s -o /dev/null -m 8 -w "%{http_code}" '
                      'http://127.0.0.1:9009/panel/info/', timeout=40)
            if (r.stdout or "").strip() == "200":
                ready = True
                break
            time.sleep(2)
        chk("I", "面板可达", ready, "" if ready else "探活 30 秒仍无响应")
        if not ready:
            print("     (面板未就绪,跳过端点检查)")
        eps = [] if not ready else ["/admin/me/", "/admin/user/", "/admin/node_usage/", "/admin/sub_audit/",
               "/admin/sub_bindings/", "/admin/alert_config/", "/admin/kernel/",
               "/nodes/traffic/"]
        cmd = ("K=$(python3 -c \"import json;print(json.load("
               "open('/etc/panai-panel/config.json'))['admin_key'])\"); "
               + "; ".join(f'echo -n "{e} "; curl -s -o /dev/null -m 240 '
                           f'-w "%{{http_code}} %{{time_total}}\\n" '
                           f'-H "Hiddify-API-Key: $K" http://127.0.0.1:9009{e}' for e in eps))
        # /admin/user/ 冷路径约 19.5 秒(要向四节点各取两次在线数据),热路径 0.08 秒。
        # 先预热一次再正式计时 —— 否则测到的是缓存冷热,不是接口本身的健康。
        if eps:
            panel("K=$(python3 -c \"import json;print(json.load("
                  "open('/etc/panai-panel/config.json'))['admin_key'])\"); "
                  "curl -s -o /dev/null -m 120 -H \"Hiddify-API-Key: $K\" "
                  "http://127.0.0.1:9009/admin/user/", timeout=200)
        r = panel(cmd, timeout=900) if eps else None
        if r is None:
            r = subprocess.CompletedProcess([], 0, "", "")
        for line in (r.stdout or "").splitlines():
            p = line.split()
            if len(p) >= 3:
                chk("I", p[0], p[1] == "200", f"HTTP {p[1]} · {float(p[2]):.1f}s")

    if run("K"):
        print("\nK 处置设施")
        # 开机自恢复:整套 nft 设施(表/链/集合 + 节点互访隔离)曾经只活在内核里,
        # 重建全靠面板每轮 sync_all 推过来。后果是节点重启后有一段裸奔窗口,
        # 而面板本身跑在 LAX 上 —— LAX 整机挂掉时另外三台就没人补。
        # 2026-09-24 起每台节点本地装 panai-firewall-restore,开机自己建回来。
        # 这条判据守的是"它还在、还能跑、而且没被手改成摆设"。
        for code, ip, key, _ in NODES:
            r = ssh(ip, key,
                    'echo "unit=$(systemctl is-enabled panai-firewall-restore 2>/dev/null)"; '
                    'echo "file=$([ -x /usr/local/sbin/panai-firewall-restore ] && echo y || echo n)"; '
                    # 光有文件不够:里面必须带自验段,否则 nft 的 2>/dev/null
                    # 会把失败吞成成功,开机"跑过了"但什么也没建出来。
                    'echo "selfcheck=$(grep -c \'panai_gate 未建成\' '
                    '/usr/local/sbin/panai-firewall-restore 2>/dev/null)"; '
                    'echo "syntax=$(bash -n /usr/local/sbin/panai-firewall-restore 2>&1 | wc -l)"; '
                    # 表当下就得在。不在说明既没人建、也没人补。
                    'echo "table=$(nft list table inet panai_gate >/dev/null 2>&1 && echo y || echo n)"',
                    timeout=40)
            d = dict(l.split("=", 1) for l in (r.stdout or "").strip().splitlines() if "=" in l)
            chk("K", f"{code} 防火墙开机自恢复已装且自启", d.get("unit") == "enabled",
                d.get("unit") or "未装 —— 重启后要等面板下一轮才有防护")
            chk("K", f"{code} 自恢复脚本可执行且带自验", 
                d.get("file") == "y" and (d.get("selfcheck") or "0") != "0"
                and (d.get("syntax") or "1") == "0",
                f"文件={d.get('file','?')} 自验段={d.get('selfcheck','?')} "
                f"语法错={d.get('syntax','?')}")
            chk("K", f"{code} panai_gate 表当下存在", d.get("table") == "y",
                "表不在 —— 节点互访隔离与限速全部失效" if d.get("table") != "y" else "")
        # 名单是事实源,节点上的集合是它的投影。两者不一致意味着:
        # 该限速的没限上,或该解除的还被限着 —— 后者是人换回合规网络后
        # 依然被惩罚,他不会知道为什么,只会觉得"网又坏了"。
        r = panel("cat /etc/panai-panel/ip-throttle.json 2>/dev/null || echo '{}'", timeout=60)
        try:
            thr = json.loads((r.stdout or "{}").strip())
        except Exception:
            thr = {}
        chk("K", "限速名单(面板侧)", True,
            "、".join(f"{ip}[{d.get('tier') or 'soft'}]→{d.get('nodes') or '全部'}"
                     for ip, d in thr.items()) or "空",
            warn_only=True)

        def expect(code, tier):
            """该节点该档**应有**的 IP 集合。

            名单里每条都带 nodes 作用域:某 IP 只在它超额的那几台限速。
            旧判据拿全量名单去比每一台,于是只要有任何一条按节点限速,
            没被限的那几台必然报"不一致" —— 有节点长期报"节点=空"
            就是这么来的,节点其实一直是对的,错的是判据。
            """
            return {ip for ip, d in thr.items()
                    if (d.get("tier") or "soft") == tier
                    and (not (d.get("nodes") or []) or code in (d.get("nodes") or []))}

        for code, ip, key, _ in NODES:
            rr = ssh(ip, key,
                     "for S in throttle4 slow4; do echo \"$S:$(nft list set inet "
                     "panai_gate $S 2>/dev/null | grep -o 'elements = {[^}]*}')\"; done",
                     timeout=60)
            lines = {ln.split(":", 1)[0]: ln.split(":", 1)[1]
                     for ln in (rr.stdout or "").splitlines() if ":" in ln}
            for tier, setname in (("soft", "throttle4"), ("hard", "slow4")):
                got = set(re.findall(r"\d+\.\d+\.\d+\.\d+", lines.get(setname, "")))
                wanted = expect(code, tier)
                chk("K", f"{code} {tier} 档集合与名单一致(按作用域展开)", got == wanted,
                    f"节点={sorted(got) or '空'} 应为={sorted(wanted) or '空'}")
            # 规则条数不够,还要**速率对**。只数条数的话,速率被改回旧值也照样绿。
            rr2 = ssh(ip, key,
                      "T=$(nft list table inet panai_gate 2>/dev/null); "
                      "echo total=$(echo \"$T\" | grep -c 'meter \\(thr_\\|slw_\\)'); "
                      "echo soft=$(echo \"$T\" | grep -c 'meter thr_.*over 1 mbytes/second'); "
                      "echo hard=$(echo \"$T\" | grep -c 'meter slw_.*over 10 kbytes/second'); "
                      "echo legacy=$(echo \"$T\" | grep -c '100 kbytes/second')",
                      timeout=60)
            v = dict(x.split("=", 1) for x in (rr2.stdout or "").split() if "=" in x)
            chk("K", f"{code} 两档限速规则与速率就位",
                v.get("total") == "8" and v.get("soft") == "4"
                and v.get("hard") == "4" and v.get("legacy") == "0",
                f"共{v.get('total')}条 · soft(1MB/s){v.get('soft')}/4 · "
                f"hard(10KB/s){v.get('hard')}/4 · 遗留100KB/s {v.get('legacy')}条")

        # 超额的处置必须是限速,不能是停用。
        # 这条不是查代码写没写对,而是让它**照着当前真实用量跑一遍**,看它打算
        # 做什么 —— 曾经有一版配额脚本一直停用账号,谁都没发现,直到它把一个
        # 同事挡在门外。DRY 模式不落地,是安全的。
        r = panel("cd /opt/panai-panel && DRY=1 python3 monthly_quota.py 2>&1 | tail -25",
                  timeout=300)
        out = r.stdout or ""
        ran = "按uuid计费" in out
        chk("K", "配额守护可运行(DRY)", ran, "" if ran else out.strip()[-120:])
        if ran:
            chk("K", "超额处置为限速而非停用", "停用(" not in out,
                "、".join(l.strip() for l in out.splitlines() if "停用(" in l)[:120]
                or "本轮无停用动作")

        # 限速只落在限量号上。不限量组(董事长/总经理/CTO/全栈/架构/管理/AI/服务器)
        # 一律不限速 —— 这是用户明确的口径,而限速有三条来路(每节点配额、
        # 到期、入网违规),任何一条把不限量号卷进来都算破了规矩。
        # 判据看的是**结果**(限速名单里有没有它们),不是逐条读三处代码。
        #
        # 免记录分组:CTO/全栈/架构/AI/管理专用的任何流量都不记录。
        # 五个持久库逐个查残留 —— 只拦住"以后不记"而留着旧账,不叫不记录。
        r = panel("python3 - <<'PY'\n"
                  "import json\n"
                  "D='/etc/panai-panel/'\n"
                  "c=json.load(open(D+'config.json')); r=json.load(open(D+'roster.json'))\n"
                  "import re\n"
                  "grp=lambda n: re.sub(r'-\\d+$','',n or '')\n"
                  "never=set(c.get('never_auto_disable_groups') or [])\n"
                  "unl={u for u,m in r.items() if grp(m.get('name')) in never}\n"
                  "gs=c.get('no_traffic_record_groups') or []\n"
                  "skip={u for u,m in r.items() "
                  "if any((m.get('name') or '').startswith(g) for g in gs)}\n"
                  "def L(f,d=None):\n"
                  "    try: return json.load(open(D+f))\n"
                  "    except Exception: return d if d is not None else {}\n"
                  "thr=L('account-throttle.json')\n"
                  "res=sum(1 for u in L('conn-history.json') if u in skip)\n"
                  "res+=sum(1 for u in L('sub-binding.json') if u in skip)\n"
                  "res+=sum(1 for u in L('monthly-usage.json') if u in skip)\n"
                  "res+=sum(1 for e in (L('sub-audit.json').get('events') or []) "
                  "if (e or {}).get('uuid') in skip)\n"
                  "res+=sum(1 for cc in (L('node-user-traffic.json').get('nodes') or {}).values() "
                  "for u in cc if u in skip)\n"
                  "res+=sum(1 for u in skip if (r[u].get('current_usage_GB') or 0)>0)\n"
                  "print(json.dumps({'unl_thr':sum(1 for u in thr if u in unl),"
                  "'norec_groups':len(gs),'norec_accts':len(skip),'residue':res}))\n"
                  "PY", timeout=120)
        try:
            g = json.loads((r.stdout or "{}").strip().splitlines()[-1])
        except Exception:
            g = {}
        chk("K", "限速名单不含不限量号", g.get("unl_thr") == 0,
            f"不限量号被限速 {g.get('unl_thr', '?')} 个")
        # 2026-09-07 由五组收缩为两组。判据必须跟着收紧成**等于** ——
        # 留着 >=5 的话,收缩这件事本身会让它变红,而放宽成 >=1 又等于不检查。
        chk("K", "免记录分组 = 2 组 2 个账号", int(g.get("norec_groups") or 0) == 2
            and int(g.get("norec_accts") or 0) == 2,
            f"{g.get('norec_groups', '?')} 组 · {g.get('norec_accts', '?')} 个账号")
        chk("K", "免记录账号在五个库中零残留", g.get("residue") == 0,
            f"仍有 {g.get('residue', '?')} 条记录")

        # 旧处置遗留:改判据之前被停用的账号,新逻辑不会去恢复它们。
        r = panel("python3 -c \"import json;r=json.load("
                  "open('/etc/panai-panel/roster.json'));"
                  "print(sum(1 for v in r.values() if v.get('quota_disabled')),"
                  "sum(1 for v in r.values() if v.get('enable') is False))\"", timeout=60)
        # 变量别叫 a —— 那是 argparse 的命名空间,覆盖掉它会让后面的 a.quick 崩。
        cnt = (r.stdout or "").split()
        chk("K", "无账号处于配额停用状态", cnt[:1] == ["0"],
            f"quota_disabled={cnt[0] if cnt else '?'}")
        chk("K", "无账号被停用", len(cnt) > 1 and cnt[1] == "0",
            f"enable=False 共 {cnt[1] if len(cnt) > 1 else '?'} 个")

    if run("J"):
        print("\nJ 守护与定时器")
        provenance = subprocess.run(
            [sys.executable, str(REPO / "scripts" / "check-ops-drift.py")],
            capture_output=True, text=True, timeout=120)
        chk("J", "面板/值守源码一致且位置入口关闭", provenance.returncode == 0,
            "在册节点只读核验" if provenance.returncode == 0 else
            "运行 scripts/check-ops-drift.py 查看脱敏差异")
        for unit, where in (("panai-freevpn-failover.timer", "local"),
                            ("panai-xray-update.timer", "local")):
            r = subprocess.run(["systemctl", "is-active", unit],
                               capture_output=True, text=True)
            chk("J", f"本机 {unit}", r.stdout.strip() == "active", r.stdout.strip())
        r = panel("crontab -l", timeout=60)
        cron = r.stdout or ""
        for job, name in (("panai_node_quota", "每节点配额采集"),
                          ("panai_expiry", "账号到期执行"),
                          ("geo-update", "归属地库更新"),
                          ("backup_a1", "全量冷备")):
            chk("J", f"面板定时 {name}", job in cron, "" if job in cron else "未登记")
        r = panel("tail -2 /var/log/panai-backup.log", timeout=60)
        chk("J", "最近一次冷备", "一致" in (r.stdout or ""),
            (r.stdout or "").strip().splitlines()[-1][:70] if r.stdout else "无日志")


    if run("L"):
        print("\nL 证书与续期")
        # 各入口服务同一张证书,只有一台续期 —— 所以既要验"证书本身没问题",
        # 也要验"续期这条链路没断"。历史上正是后者断了 32 天没人知道。
        fps, cert_host = {}, None
        for code, ip, key, _ in NODES:
            r = ssh(ip, key,
                    'for f in /etc/panai-cert/fullchain.pem '
                    '/etc/letsencrypt/live/*/fullchain.pem; do [ -f "$f" ] || continue; '
                    'echo "$(openssl x509 -noout -fingerprint -sha256 -in "$f" | cut -d= -f2)"; '
                    'openssl x509 -checkend 1814400 -noout -in "$f" >/dev/null '
                    '&& echo OK || echo SOON; break; done', timeout=60)
            lines = (r.stdout or "").strip().splitlines()
            if len(lines) < 2:
                chk("L", f"{code} 证书", False, "未找到证书文件")
                continue
            fps[code] = lines[0][:23]
            chk("L", f"{code} 剩余有效期 >21 天", lines[1] == "OK",
                "充足" if lines[1] == "OK" else "不足 21 天,续期可能已失效")
            r2 = ssh(ip, key, "ls /etc/letsencrypt/renewal/*.conf 2>/dev/null | head -1",
                     timeout=40)
            if (r2.stdout or "").strip():
                cert_host = (code, ip, key)
        chk("L", "各入口使用同一张证书", len(fps) == len(NODES) and len(set(fps.values())) == 1,
            "指纹一致" if len(set(fps.values())) <= 1 else f"不一致:{fps}")

        if cert_host:
            ch_code, ch_ip, ch_key = cert_host
            r = ssh(ch_ip, ch_key,
                    "grep -E '^authenticator' /etc/letsencrypt/renewal/*.conf | head -1",
                    timeout=40)
            chk("L", "续期认证器", "webroot" in (r.stdout or ""),
                (r.stdout or "").strip().split("=")[-1].strip() or "未知")
            r = ssh(ch_ip, ch_key,
                    "ls /etc/letsencrypt/renewal-hooks/deploy/ 2>/dev/null | wc -l", timeout=40)
            chk("L", "续期后分发钩子", (r.stdout or "0").strip() not in ("", "0"),
                f"{(r.stdout or '0').strip()} 个")

            # ACME 各入口可达:自己放一个挑战文件,逐个 IP 指名去取。
            # 不能只跑 certbot dry-run —— LE 只挑一台验证,通过可能只是
            # 恰好挑中了本来就能应答的那台。
            # 探测必须从节点内部发起:办公机出网经 HTTP 代理,代理会用绝对 URI
            # 重发请求,按 Host 匹配站点的服务(如 Caddy)因此不匹配、返回空 200。
            tok = f"panai-selftest-{int(time.time())}"
            ssh(ch_ip, ch_key,
                f"install -d -m 755 /var/www/acme/.well-known/acme-challenge; "
                f"printf '%s' '{tok}' > /var/www/acme/.well-known/acme-challenge/{tok}; "
                f"chmod 644 /var/www/acme/.well-known/acme-challenge/{tok}", timeout=40)
            for code, ip, key, _ in NODES:
                pr = next((n for n in NODES if n[1] != ip), None)
                if not pr:
                    continue
                r = ssh(pr[1], pr[2],
                        f"curl -s -m 12 --resolve {SUB_DOMAIN}:80:{ip} "
                        f'-w "|%{{http_code}}" '
                        f"http://{SUB_DOMAIN}/.well-known/acme-challenge/{tok}", timeout=60)
                body, _, codeh = (r.stdout or "").rpartition("|")
                chk("L", f"{code} ACME 挑战可达", codeh.strip() == "200" and body == tok,
                    f"HTTP {codeh.strip() or '无响应'}" +
                    ("" if body == tok else " · 内容不符"))
            ssh(ch_ip, ch_key,
                f"rm -f /var/www/acme/.well-known/acme-challenge/{tok}", timeout=40)

    if run("M"):
        print("\nM 性能预算")
        # 上限不是拍脑袋:/admin/user/ 曾经 400 秒不返回,而在此之前
        # 它已经被优化到冷 5 秒 / 热 0.1 秒。没有上限判据,回归就没人发现。
        #
        # 说明第一次测量的性质:在线信息有 90 秒缓存,所以"第一次"未必是冷启动 ——
        # 如果刚有人打开过面板,它命中的就是热缓存。要拿到真正的冷启动数字,
        # 得先等过缓存期(非 --quick 模式下会等)。
        # 即便如此,这两个上限仍然拦得住那次 400 秒的故障:那次冷热都不返回。
        BUDGET = [("/admin/user/", 30.0, 2.0), ("/admin/node_usage/", 15.0, 5.0)]
        if not a.quick:
            print("     (等 95 秒让在线信息缓存过期,以便测到真正的冷启动)")
            time.sleep(95)
        for path, cold_max, warm_max in BUDGET:
            r = panel(f"python3 -c \"import json,time,urllib.request;"
                      f"c=json.load(open('/etc/panai-panel/config.json'));"
                      f"k=c.get('admin_key') or (c.get('admins') or [{{}}])[0].get('key','');"
                      f"u='http://127.0.0.1:%d{path}'%c.get('listen_port',9009);"
                      f"f=lambda: (lambda t0: (urllib.request.urlopen("
                      f"urllib.request.Request(u,headers={{'Hiddify-API-Key':k}}),"
                      f"timeout=120).read(), time.time()-t0)[1])(time.time());"
                      f"a=f();b=f();print('%.2f %.2f'%(a,b))\"", timeout=300)
            try:
                cold, warm = [float(x) for x in (r.stdout or "").split()[:2]]
            except Exception:
                chk("M", f"{path} 耗时", False, f"取数失败 {(r.stderr or '')[-60:]}")
                continue
            chk("M", f"{path} 冷启动 <{cold_max:.0f}s", cold < cold_max,
                f"{cold:.2f}s" + ("" if not a.quick else " (--quick:可能命中缓存)"))
            chk("M", f"{path} 缓存命中 <{warm_max:.0f}s", warm < warm_max, f"{warm:.2f}s")

    if run("N"):
        print("\nN 运维基线")
        for code, ip, key, _ in NODES:
            r = ssh(ip, key,
                    # 只看规则文件在不在,规则写坏了、logrotate.timer 停了都照样绿。
                    # 改成让 logrotate 自己预演一遍:它说得出"要轮转/不必轮转"
                    # 才算规则真的可用;再加上 timer 是否在跑。
                    'echo "rot=$([ -f /etc/logrotate.d/panai-xray ] && echo y || echo n)"; '
                    'echo "rotok=$(logrotate -d /etc/logrotate.d/panai-xray 2>&1 '
                    '| grep -cE \'log (needs rotating|does not need rotating)\')"; '
                    'echo "rottimer=$(systemctl is-active logrotate.timer 2>/dev/null)"; '
                    # 「配置了」「规则能解析」「timer 在跑」三条都绿,日志仍可能一次都没轮转过 ——
                    # 规则是今天才建的,今天 00:00 那次 logrotate 跑在它之前。
                    # 体量检查也拦不住:468MB 照样 <500MB。所以直接问 logrotate 自己
                    # 有没有处理过这个文件(status 里有记录 = 至少轮转过一轮)。
                    'echo "rotdone=$(grep -c \'/var/log/xray/access.log\' '
                    '/var/lib/logrotate/status 2>/dev/null || echo 0)"; '
                    'echo "logmb=$(( $(stat -c%s /var/log/xray/access.log 2>/dev/null || echo 0) / 1000000 ))"; '
                    'echo "nginx_restart=$(systemctl show -p Restart --value nginx 2>/dev/null)"; '
                    'echo "pwauth=$(sshd -T 2>/dev/null | grep -c \'^passwordauthentication yes\')"; '
                    'echo "ntp=$(timedatectl show -p NTPSynchronized --value 2>/dev/null)"; '
                    'echo "diskpct=$(df --output=pcent / | tail -1 | tr -dc 0-9)"', timeout=60)
            d = dict(l.split("=", 1) for l in (r.stdout or "").strip().splitlines() if "=" in l)
            chk("N", f"{code} 日志轮转已配置", d.get("rot") == "y",
                "" if d.get("rot") == "y" else "无 logrotate 规则,日志会无界增长")
            chk("N", f"{code} 轮转规则可被 logrotate 解析", int(d.get("rotok") or 0) > 0,
                "预演无输出:规则语法或路径有问题" if not int(d.get("rotok") or 0) else "")
            chk("N", f"{code} logrotate.timer 在跑", d.get("rottimer") == "active",
                d.get("rottimer") or "取不到")
            chk("N", f"{code} 轮转真的执行过", int(d.get("rotdone") or 0) > 0,
                "logrotate 从未处理过该日志 —— 规则在、timer 在,但没轮过一次"
                if not int(d.get("rotdone") or 0) else "")
            # 轮转配置存在还不够,要看它真的在起作用
            chk("N", f"{code} 日志体量受控 <500MB", int(d.get("logmb") or 0) < 500,
                f"{d.get('logmb','?')} MB")
            chk("N", f"{code} nginx 挂了自动拉起", d.get("nginx_restart") == "on-failure",
                d.get("nginx_restart") or "未知")
            chk("N", f"{code} SSH 已关口令登录", d.get("pwauth") == "0",
                "已关" if d.get("pwauth") == "0" else "仍允许口令登录")
            chk("N", f"{code} NTP 已同步", (d.get("ntp") or "").lower() in ("yes", "true"),
                d.get("ntp") or "未知")
            chk("N", f"{code} 磁盘水位 <80%", int(d.get("diskpct") or 0) < 80,
                f"{d.get('diskpct','?')}%")

            # 值守脚本的装机版 vs 仓库版。这批文件直到 2026-09-24 都不在版本控制里,
            # 后果是 A2 退订后没人去改它们:告警正文仍自称 A2、仍把人指向
            # 已退订的 192.0.2.234。哪台是值守机会变,所以不写死 ——
            # 文件在哪台就比哪台,不在就跳过。
            standby = {"/opt/panai-monitor.py": "server/standby/panai-monitor.py",
                       "/root/a1-standby/takeover.sh": "server/standby/takeover.sh",
                       "/root/a1-standby/failback.sh": "server/standby/failback.sh"}
            probe = "; ".join(f'echo "{rp}=$(sha256sum {rp} 2>/dev/null | cut -c1-64)"'
                              for rp in standby)
            sr = ssh(ip, key, probe, timeout=30)
            sd = dict(l.split("=", 1) for l in (sr.stdout or "").strip().splitlines() if "=" in l)
            for rp, local in standby.items():
                remote_sum = (sd.get(rp) or "").strip()
                if not remote_sum:
                    continue                       # 这台没装这份,不是缺陷
                lf = REPO / local
                want = hashlib.sha256(lf.read_bytes()).hexdigest() if lf.exists() else ""
                chk("N", f"{code} 值守 {pathlib.Path(rp).name} 与仓库一致",
                    bool(want) and remote_sum == want,
                    "仓库里没有对应份" if not want else
                    ("" if remote_sum == want else "装机版与仓库不同,改动可能只在一边"))

        # 装机版 vs 仓库版:这个项目已经被同一类缺陷咬过两次 ——
        # TUN 断网(2026-09-07)是装在机器上的 vpn-mode.py 还写死三个节点 IP,
        # 仓库版早就改成读 nodes.json 了;quota-failover.py(2026-09-24)装的那份
        # 落后仓库两个提交,飞书消息缺 host_label,两台机器各跑一份守护时
        # 分不清是谁切的。两次都不是代码写错,是**没人核对过装的和仓库的是不是同一份**。
        # 只比对有仓库对应份的;仅差 AGPL 头这种非功能差异也算漂移 —— 一旦容忍
        # "小差异不算",就没有判据能说清多大算大。
        pairs = []
        for d0 in (pathlib.Path.home() / ".local/share/panai-freevpn",
                   pathlib.Path("/usr/local/lib/panai-freevpn")):
            for f in sorted(d0.glob("*.py")):
                cand = [REPO / sub / f.name for sub in ("src", "server/standby", "scripts")]
                repo_f = next((c for c in cand if c.exists()), None)
                if repo_f:
                    pairs.append((f, repo_f))
        drift = []
        for inst, repo_f in pairs:
            try:
                same = inst.read_bytes() == repo_f.read_bytes()
            except OSError as exc:          # 读不到不能当一致
                drift.append(f"{inst.name}(读不到:{type(exc).__name__})")
                continue
            if not same:
                drift.append(inst.name)
        chk("N", f"本机装机版与仓库一致({len(pairs)} 份)", pairs and not drift,
            "、".join(drift) if drift else ("一份都没找到" if not pairs else ""))


    if run("O") and not a.quick:
        print("\nO 备份可恢复性")
        # J 层验的是"传过去了、md5 一致" —— 那是传输完整,不是能恢复。
        # 这里真的解一次包,验里面够不够重建面板。
        # 非破坏性:解到备份机的临时目录(700),验完即删,不碰生产文件。
        # 包里有名册与管理密钥,所以只回传计数与判定,不回传任何内容。
        DRILL = r"""
set -euo pipefail
LATEST=$(ls -1t /root/a1-backup/a1-backup-*.tar.gz 2>/dev/null | head -1)
[ -n "$LATEST" ] || { echo "ERR nobackup"; exit 0; }
echo "AGE $(( ( $(date +%s) - $(stat -c%Y $LATEST) ) / 3600 ))"
D=$(mktemp -d); chmod 700 "$D"; trap 'rm -rf "$D"' EXIT
tar xzf "$LATEST" -C "$D" 2>/dev/null || { echo "ERR untar"; exit 0; }
R="$D/etc/panai-panel/roster.json"
echo "ROSTER $([ -f "$R" ] && python3 -c "import json;print(len(json.load(open('$R'))))" 2>/dev/null || echo 0)"
CF=0; FF=0
for f in "$D/opt/panai-panel"/*.py; do [ -f "$f" ] || continue
  if python3 -m py_compile "$f" 2>/dev/null; then CF=$((CF+1)); else FF=$((FF+1)); fi; done
echo "COMPILE $CF $FF"
echo "SUBFILES $(ls "$D/var/www/sub" 2>/dev/null | grep -vc json || echo 0)"
echo "UNIT $([ -f "$D/etc/systemd/system/panai-panel-api.service" ] && echo yes || echo no)"
"""
        bk = next((n for n in NODES if n[1] == BACKUP_NODE), None)
        if not bk:
            chk("O", "备份机", False, f"NODES 里没有 {BACKUP_NODE}")
        else:
            r = ssh(bk[1], bk[2], "bash -s", timeout=420, stdin=DRILL)
            d = {}
            for line in (r.stdout or "").splitlines():
                p = line.split()
                if p:
                    d[p[0]] = p[1:]
            if "ERR" in d:
                chk("O", "备份可恢复", False, f"演练中止:{' '.join(d['ERR'])}")
            else:
                age = int((d.get("AGE") or ["999"])[0])
                chk("O", "备份新鲜度 <36 小时", age < 36, f"{age} 小时前")
                # 在册人数必须现取。单跑 --only O 时 pdata 是空的,
                # 退回硬编码的数字会让这条检查拿着过期基线还显示通过 ——
                # 编制一旦变化,它就成了一条只会说"对"的检查。
                live_total = pdata.get("total")
                if live_total is None:
                    rr = panel("python3 -c \"import json;"
                               "print(len(json.load(open('/etc/panai-panel/roster.json'))))\"",
                               timeout=60)
                    live_total = int((rr.stdout or "0").strip() or 0)
                rn = int((d.get("ROSTER") or ["0"])[0])
                chk("O", "包内名册账号齐全", live_total > 0 and rn == live_total,
                    f"{rn} 个(在册 {live_total or '取不到'})")
                cp = d.get("COMPILE") or ["0", "1"]
                chk("O", "包内面板模块全部可编译", cp[1] == "0" and int(cp[0]) >= 10,
                    f"通过 {cp[0]} · 失败 {cp[1]}")
                sn = int((d.get("SUBFILES") or ["0"])[0])
                chk("O", "包内订阅文件齐全", live_total > 0 and sn >= live_total,
                    f"{sn} 个(在册 {live_total or '取不到'})")
                chk("O", "包内 systemd 单元", d.get("UNIT") == ["yes"], "")

    if run("P"):
        print("\nP 单元测试")
        # 这套测试曾经 9/10 失败长达数周,因为**没有任何东西会去跑它**。
        # 一个跑不起来的测试套件在验收里看起来像覆盖率,比没有更糟。
        # 接进自检之后,它要么是绿的,要么会当场把自己暴露出来。
        # 2026-09-24:上面这段道理只兑现了一半 —— 当初只把 panel-api/tests 接进来,
        # tests/ 下那 12 个文件(故障转移、钉住、托盘节点、漂移…)照样没有任何东西
        # 会去跑。两个目录一起跑,别再留第二个"看起来像覆盖率"的角落。
        for label, path in (("panel-api", "panel-api/tests"), ("tests/", "tests")):
            r = subprocess.run(
                [sys.executable, "-m", "pytest", "-q", path],
                cwd=str(pathlib.Path(__file__).resolve().parent.parent),
                capture_output=True, text=True, timeout=300)
            line = [x for x in (r.stdout or "").strip().splitlines() if "passed" in x
                    or "failed" in x or "error" in x]
            chk("P", f"{label} 单元测试", r.returncode == 0,
                (line[-1] if line else (r.stdout or r.stderr or "")[-80:]).strip())

        # 变异测试:把生产代码逐处改坏,看测试是否变红。没红的就是假绿灯 ——
        # "244 passed" 本身不说明判据有效,2026-09-17 就查出多条全绿却什么
        # 都没测的:断言被注释满足、测试调的是副本、断言被正反两种实现同时
        # 满足、写死的 IP 让判据根本不会被触发。这些读代码发现不了。
        # 跑得慢(每个变异跑一遍全量),所以 --quick 时跳过。
        if not a.quick:
            m = subprocess.run([sys.executable, str(REPO / "tests/mutation_sweep.py")],
                               cwd=str(REPO), capture_output=True, text=True, timeout=900)
            tail = [x for x in (m.stdout or "").strip().splitlines() if "被抓" in x]
            chk("P", "变异测试无漏网(判据都还活着)", m.returncode == 0,
                (tail[-1] if tail else (m.stdout or m.stderr or "")[-80:]).strip())

        # 「安全运维与隐私保护指南-管理员版」「团队安全接入指南-全平台用户版」
        # 两份已于 2026-09-07 弃用(用户口径),连同只服务这两份的 gen-guides.py
        # 一并退役。现行唯一文档是运维管理文档,由 gen-ops-doc.py 生成。
        # 这里守的是"弃用要弃干净":文件必须已移出 docs/,生成器必须不再被引用 ——
        # 留一份没人维护、又还摆在 docs/ 里的文档,比没有文档更容易误导人。
        root = pathlib.Path(__file__).resolve().parent.parent
        stale = [n for n in ("PanAI-FreeVPN-安全运维与隐私保护指南-管理员版.safe.html",
                             "PanAI-FreeVPN-团队安全接入指南-全平台用户版.safe.html")
                 if (root / "docs" / n).exists()]
        chk("P", "已弃用的两份指南不在 docs/ 现行位置", not stale,
            "、".join(stale) if stale else "旧版可从 v2026.12.17.8 标签查阅")
        chk("P", "gen-guides.py 已退役", not (root / "scripts" / "gen-guides.py").exists(),
            "仍在 scripts/ 下" if (root / "scripts" / "gen-guides.py").exists() else "已移除")

        # CLAUDE.md 记的本机身份必须与机器实况一致。
        # 2026-09-08 发现两者分叉了:决令写着 服务器专用-002,而
        # /etc/xray-client/identity.json 早已是 -006。决令文件是会被当成
        # 事实来引用的,记错了比不记更糟 —— 后来的人会按它去查一个不存在的账号。
        try:
            ident = json.loads(pathlib.Path("/etc/xray-client/identity.json")
                               .read_text(encoding="utf-8")).get("name")
        except Exception:
            ident = None
        if ident:
            doc = (root / "CLAUDE.md").read_text(encoding="utf-8")
            chk("P", "CLAUDE.md 记的本机身份与 identity.json 一致",
                ident in doc, "机器=%s%s" % (ident, "" if ident in doc else " · 决令里没有这个名字"))

        # 备份与恢复:让它**照真实配置跑一遍**,不是只看文件在不在。
        # "脚本存在"证明不了它能产出一个可校验、可恢复的包 ——
        # 本项目的规矩是能 dry-run 就别只读文件。
        r = subprocess.run(
            [sys.executable, str(root / "src" / "vpn_backup.py"), "backup",
             "--note", "selftest"],
            capture_output=True, text=True, timeout=120)
        made = "已生成" in (r.stdout or "")
        chk("P", "配置备份可产出", made,
            (r.stdout or r.stderr or "").strip().splitlines()[0][:90] if (r.stdout or r.stderr)
            else "无输出")
        if made:
            import glob as _g
            bks = sorted(_g.glob(str(pathlib.Path.home() /
                                     ".local/share/panai-freevpn/backups/panai-config-*.tar.gz")),
                         reverse=True)
            if bks:
                r2 = subprocess.run(
                    [sys.executable, str(root / "src" / "vpn_backup.py"), "verify", bks[0]],
                    capture_output=True, text=True, timeout=60)
                chk("P", "备份包校验通过", "通过" in (r2.stdout or ""),
                    (r2.stdout or "").strip()[:80])
                # 恢复演练必须能跑通,且**绝不写回**
                r3 = subprocess.run(
                    [sys.executable, str(root / "src" / "vpn_backup.py"), "restore", bks[0]],
                    capture_output=True, text=True, timeout=120)
                chk("P", "恢复演练可跑通且未写回",
                    r3.returncode == 0 and "未写回" in (r3.stdout or ""),
                    "演练正常" if r3.returncode == 0 else (r3.stdout or r3.stderr)[-90:])

        # 客户端离线自检本身也要能跑。它是托盘「诊断与修复」的判据来源,
        # 它坏了,托盘给出的结论就是错的 —— 2026-09-07 就是这么出的事。
        r = subprocess.run(
            [sys.executable, str(root / "src" / "vpn_selfcheck.py")],
            capture_output=True, text=True, timeout=120)
        ran = "客户端配置可解析" in (r.stdout or "")
        chk("P", "客户端离线自检可运行", ran,
            "工具正常" if ran else (r.stderr or r.stdout or "")[-80:])
        if ran:
            # 工具能跑、和本机是否健康,是两件事。分开报 ——
            # 合成一条会出现"PASS,详情:❌ 2 项致命"这种自相矛盾的行,
            # 而自相矛盾的判据正是本项目今天刚栽过的那类错误。
            head = (r.stdout or "").strip().splitlines()[0]
            chk("P", "本机客户端状态(spark02)", head.startswith("✅"),
                head[:90], warn_only=True)


        # 装在机器上的,和仓库里的,是不是同一份?
        #
        # 2026-09-07 断网就死在这个缝里:仓库版 vpn-mode.py 早已改成读
        # nodes.json 自动豁免全部节点,而机器上跑的还是写死三个 IP 的旧版,
        # 漏掉的那台一被 TUN 吃掉就是 "i/o timeout",看着像节点坏了。
        # 仓库对、机器错,而**没有任何东西会去比对这两者** —— 补上。
        appdir = pathlib.Path.home() / ".local/share/panai-freevpn"
        tracked = ["tray.py", "vpn_selfcheck.py", "vpn_backup.py",
                   "vpn-mode.py", "switch-node.py", "xray_routing.py"]
        drift, missing = [], []
        for fn in tracked:
            repo_f, inst_f = root / "src" / fn, appdir / fn
            if not repo_f.exists():
                continue
            if not inst_f.exists():
                missing.append(fn)
            elif (repo_f.read_bytes() != inst_f.read_bytes()):
                drift.append(fn)
        note = []
        if drift:
            note.append("与仓库不一致:" + "、".join(drift))
        if missing:
            note.append("未安装:" + "、".join(missing))
        chk("P", "客户端脚本已安装版与仓库一致",
            not drift and not missing,
            "、".join(note) if note else "%d 个脚本逐字节一致" % len(tracked))

    print("=" * 78)
    dt = time.time() - t0
    print(f"结论:{len(PASSES)} 项通过 · {len(WARNS)} 项提示 · {len(FAILS)} 项失败"
          f"  (用时 {dt:.0f} 秒)")
    for L, n, d in WARNS:
        print(f"  ! [{L}] {n}  {d}")
    for L, n, d in FAILS:
        print(f"  ✗ [{L}] {n}  {d}")
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
