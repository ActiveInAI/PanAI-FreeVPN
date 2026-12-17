#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2021 PanAI
"""把"已经连不上、但没人来报"的账号捞出来。

只读。数据取自 **Xray 自己的计数器**(statsquery),不解析日志 ——
2026-09-09 核对时发现面板的 conn-history 有缺口:9 月确有流量的 16 个账号里,
3 个在里面查不到 9 月记录,其中一个跑了 5.7 GB 却完全没有记录。
拿有缺口的数据去判断"谁没在用",会把在用的人报成失联。

两个必须一起看的前提,否则数字没有意义:

  1. **计数器会在 xray 重启时归零**。所以报告里必须带上各节点的
     ActiveEnterTimestamp —— "从未产生流量"只能说成"自那个时刻以来没有"。
  2. **per-user 计量策略必须是开的**(policy.levels.<lv>.statsUserUplink)。
     一旦是关的,所有人都会显示零流量,而系统看起来完全正常。
     这条已另在 selftest C 层设判据。

账号 UUID 不出机器:两端各自输出 sha256 前 16 位,在哈希上做连接。
"""

import argparse, hashlib, json, subprocess, sys

from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from ops_inventory import NODES as INVENTORY, WRITER_CHECK, reader_target

HOME = str(Path.home())
PANEL, PANEL_KEY = reader_target()
NODES = [(code, address, key) for code, address, key, _ in INVENTORY]

# 远端取数。注意 -pattern 的值经 argv 传给 xray,**不经 shell** ——
# 'user>>>' 一旦进 shell 会被当成重定向,本项目 2026-08-22 的
# "每节点计量三台远端从来没工作过"正是栽在这一处。
STATS = r'''
import json, subprocess, re, hashlib
h = lambda u: hashlib.sha256(u.encode()).hexdigest()[:16]
out = None
for port in ("127.0.0.1:10085", "127.0.0.1:62789"):
    r = subprocess.run(["/usr/local/bin/xray", "api", "statsquery",
                        "-s", port, "-pattern", "user>>>"],
                       capture_output=True, text=True, timeout=60)
    if r.returncode == 0:
        out = r.stdout
        break
up = subprocess.run(["systemctl", "show", "xray", "-p",
                     "ActiveEnterTimestamp", "--value"],
                    capture_output=True, text=True, timeout=20).stdout.strip()
agg = {}
if out:
    for s in (json.loads(out).get("stat") or []):
        m = re.match(r"user>>>(.+?)>>>traffic>>>(uplink|downlink)$", s.get("name", ""))
        if m:
            agg[h(m.group(1))] = agg.get(h(m.group(1)), 0) + int(s.get("value") or 0)
print(json.dumps({"ok": out is not None, "since": up, "agg": agg}))
'''

ROSTER = r'''
import json, hashlib
h = lambda u: hashlib.sha256(u.encode()).hexdigest()[:16]
R = json.load(open("/etc/panai-panel/roster.json"))
print(json.dumps({h(u): [m.get("name") or "?", bool(m.get("enable", True))]
                  for u, m in R.items()}))
'''


def ssh(host, key, stdin, timeout=90):
    return subprocess.run(
        ["ssh", "-i", f"{HOME}/.ssh/{key}", "-o", "IdentitiesOnly=yes",
         "-o", "StrictHostKeyChecking=yes", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
         "-o", f"UserKnownHostsFile={HOME}/.ssh/known_hosts",
         f"root@{host}", (WRITER_CHECK if stdin == ROSTER else "") + "python3 -IB -"],
        input=stdin, capture_output=True, text=True, timeout=timeout)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--list", action="store_true", help="逐个列出零流量账号")
    a = ap.parse_args()

    r = ssh(PANEL, PANEL_KEY, ROSTER, timeout=120)
    try:
        if r.returncode:
            return 2
        roster = json.loads(r.stdout)
    except Exception:
        print("无法核对活动面板名册"); return 2

    total, per, since, failed = {}, {}, {}, []
    for code, ip, key in NODES:
        rr = ssh(ip, key, STATS, timeout=120)
        try:
            d = json.loads(rr.stdout)
        except Exception:
            failed.append(code); continue
        if rr.returncode or not d.get("ok") or not isinstance(d.get("agg"), dict):
            failed.append(code); continue
        since[code] = d.get("since") or "?"
        per[code] = set(d["agg"])
        for k, v in d["agg"].items():
            total[k] = total.get(k, 0) + v

    if failed:
        # 取不到数不能当成"这台没有流量" —— 空结果被当成零,
        # 正是本项目栽过的那一类错误。
        print("!! 以下节点取数失败,本次结果不完整,不要据此判断:", "、".join(failed))
    if failed or not per:
        return 2

    print("统计口径:各节点 xray 自上次启动以来的累计计数")
    for code in sorted(since):
        print("  %-12s 自 %s" % (code, since[code]))
    have = {k for k in roster if total.get(k, 0) > 0}
    print()
    print("在册 %d · 期间有过流量 %d · 零流量 %d"
          % (len(roster), len(have), len(roster) - len(have)))

    orphan = set(total) - set(roster)
    if orphan:
        print("!! 计数器里有 %d 个账号不在名册(已删账号的残留计数)" % len(orphan))

    groups = {}
    for k, (name, en) in roster.items():
        g = name.rsplit("-", 1)[0] if "-" in name else name
        d = groups.setdefault(g, [0, 0, []])
        d[1] += 1
        if total.get(k, 0) > 0:
            d[0] += 1
        elif en:
            d[2].append(name)
    print()
    print("按组(有流量/在册):")
    for g in sorted(groups):
        act, tot, idle = groups[g]
        print("  %-12s %3d/%-3d %s" % (g, act, tot, "█" * act))
        if a.list and idle:
            for n in sorted(idle):
                print("        零流量 %s" % n)
    return 0


if __name__ == "__main__":
    sys.exit(main())
