#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# PanAI-FreeVPN — 按账号的流量行为分析报表
# Copyright (C) 2021 PanAI
"""在开发机执行,自动到各节点上流式聚合访问日志,产出 Excel。

    python3 scripts/user-behavior-report.py                 # 全部账号
    python3 scripts/user-behavior-report.py 开发专用-003      # 指定账号
    python3 scripts/user-behavior-report.py --days 7        # 只看最近 7 天

数据源与各自能回答的问题:
    xray access.log      访问了哪些目的地、什么时段、从哪个 IP —— 行为的实质
    内核 StatsService    每账号每节点用了多少字节 —— 量的实质
    nftables 每 IP 计数  上下行字节 —— 按 IP 的量
    订阅审计             用什么客户端、什么系统、什么版本
    连接历史             历史 IP 与归属地

四台日志合计约 1.1GB,所以聚合在节点上就地做,只回传统计结果 ——
把 800 万行日志拉回本机再算,是把一件本可以几十秒的事变成几十分钟。

隐私边界:这份报表会显示同事访问过哪些站点。对公司 VPN 属正常运维范围,
但产物按敏感文件处置(600 权限),分发前请自行判断范围。报表只统计
**域名**,不记录路径、内容或任何可还原具体访问内容的信息。
"""
import argparse
import json
import re
import subprocess
import sys
import pathlib
import time
from collections import Counter, defaultdict
from pathlib import Path

from openpyxl import Workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ops_inventory import NODES as INVENTORY, WRITER_CHECK, reader_target

HOME = str(Path.home())
PANEL, PANEL_KEY = reader_target()
NODES = [(code, address, key) for code, address, key, _ in INVENTORY]

# 节点侧:流式扫一遍,只回统计结果。逐账号聚合目的地、时段、来源 IP。
PROBE = r'''
import glob, gzip, json, pathlib, re, sys, time
from collections import Counter, defaultdict
DAYS = int(sys.argv[1]) if len(sys.argv) > 1 else 0
WANT = set(json.loads(sys.argv[2])) if len(sys.argv) > 2 and sys.argv[2] != "*" else None
cut = time.time() - DAYS * 86400 if DAYS else 0

LINE = re.compile(
    r"^(\d{4})/(\d\d)/(\d\d) (\d\d):\d\d:\d\d[.\d]* from (\S+?):\d+ "
    r"accepted \w+:([^:]+):(\d+) \[[^\]]*\] email: (\S+)")
dest = defaultdict(Counter)      # uuid -> 域名计数
hour = defaultdict(Counter)      # uuid -> 小时计数
day  = defaultdict(Counter)      # uuid -> 日期计数
srcs = defaultdict(Counter)      # uuid -> 来源 IP 计数
port = defaultdict(Counter)
total = Counter()
n = 0
def _log_files(base="/var/log/xray/access.log"):
    """当前日志 + 轮转出去的历史日志,按时间从旧到新。

    开了 logrotate 之后只读 base 就只剩当天的数据 —— 一份「最近 30 天报表」
    会静默地变成「今天的报表」,不报错、数字看着也正常,比直接崩掉更难发现。

    排序按 logrotate 的编号:access.log.2.gz 比 access.log.1 旧,base 最新。
    """
    p = pathlib.Path(base)
    rotated = []
    for f in glob.glob(str(p) + ".*"):
        m = re.search(r"\.(\d+)(\.gz)?$", f)
        if m:
            rotated.append((int(m.group(1)), f))
    rotated.sort(reverse=True)          # 编号越大越旧,所以倒序 = 从旧到新
    return [f for _, f in rotated] + ([str(p)] if p.exists() else [])


def _open_log(path):
    """.gz 与纯文本一视同仁。"""
    if path.endswith(".gz"):
        return gzip.open(path, "rt", errors="ignore")
    return open(path, "r", errors="ignore")


try:
    _files = _log_files()
    print(f"  读取 {len(_files)} 个日志文件: "
          + ", ".join(pathlib.Path(f).name for f in _files), file=sys.stderr)
    for _lf in _files:
        with _open_log(_lf) as f:
            for line in f:
                n += 1
                if "email: " not in line:
                    continue
                m = LINE.match(line)
                if not m:
                    continue
                y, mo, d, h, ip, host, prt, uid = m.groups()
                if WANT is not None and uid not in WANT:
                    continue
                if cut:
                    ts = time.mktime((int(y), int(mo), int(d), int(h), 0, 0, 0, 0, -1))
                    if ts < cut:
                        continue
                total[uid] += 1
                dest[uid][host] += 1
                hour[uid][h] += 1
                day[uid][f"{y}-{mo}-{d}"] += 1
                srcs[uid][ip.strip("[]").replace("::ffff:", "")] += 1
                port[uid][prt] += 1
except FileNotFoundError:
    pass
out = {"scanned": n, "users": {}}
for uid in total:
    out["users"][uid] = {
        "total": total[uid],
        "dest": dest[uid].most_common(25),
        "hour": dict(hour[uid]),
        "day": dict(day[uid]),
        "src": srcs[uid].most_common(10),
        "port": port[uid].most_common(6),
    }
print(json.dumps(out, ensure_ascii=False))
'''


def ssh(host, key, cmd, timeout=1800, stdin=None):
    return subprocess.run(
        ["ssh", "-i", f"{HOME}/.ssh/{key}", "-o", "IdentitiesOnly=yes",
         "-o", "StrictHostKeyChecking=yes", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
         "-o", f"UserKnownHostsFile={HOME}/.ssh/known_hosts", f"root@{host}", cmd],
        input=stdin, capture_output=True, text=True, timeout=timeout)


def main():
    ap = argparse.ArgumentParser(description="按账号的流量行为分析报表")
    ap.add_argument("accounts", nargs="*", help="账号名,留空=全部")
    ap.add_argument("--days", type=int, default=0, help="只看最近 N 天,0=日志全部")
    a = ap.parse_args()

    r = ssh(PANEL, PANEL_KEY,
            WRITER_CHECK + "cat /etc/panai-panel/roster.json", timeout=120)
    if r.returncode:
        sys.exit("无法核对活动面板名册")
    roster = json.loads(r.stdout)
    name_of = {u: (m.get("name") or u[:8]) for u, m in roster.items()}
    meta_of = roster
    want = None
    if a.accounts:
        want = [u for u, m in roster.items() if (m.get("name") or "") in a.accounts]
        if not want:
            sys.exit(f"名册里找不到:{a.accounts}")

    print(f"  在各节点上聚合访问日志…（{'全部账号' if not want else str(len(want)) + ' 个账号'}"
          f"{'，最近 ' + str(a.days) + ' 天' if a.days else '，日志全部区间'}）")
    merged = defaultdict(lambda: {"total": 0, "dest": Counter(), "hour": Counter(),
                                  "day": Counter(), "src": Counter(), "port": Counter(),
                                  "nodes": Counter()})
    scanned = 0
    for code, ip, key in NODES:
        t0 = time.time()
        arg = json.dumps(want) if want else "*"
        rr = ssh(ip, key, f"python3 - {a.days} {json.dumps(arg)}", stdin=PROBE)
        try:
            if rr.returncode:
                sys.exit(f"{code} 采集失败，未生成不完整报表")
            d = json.loads((rr.stdout or "").strip().splitlines()[-1])
        except Exception:
            sys.exit(f"{code} 响应不完整，未生成报表")
        scanned += d.get("scanned", 0)
        for uid, u in (d.get("users") or {}).items():
            m = merged[uid]
            m["total"] += u["total"]
            m["nodes"][code] += u["total"]
            for k, v in u["dest"]:
                m["dest"][k] += v
            for k, v in u["src"]:
                m["src"][k] += v
            for k, v in u["port"]:
                m["port"][k] += v
            for k, v in u["hour"].items():
                m["hour"][k] += v
            for k, v in u["day"].items():
                m["day"][k] += v
        print(f"     {code:12} 扫描 {d.get('scanned', 0):,} 行 · "
              f"命中 {len(d.get('users') or {})} 个账号 · {time.time() - t0:.0f}s")

    # 客户端与系统版本(取自订阅审计)
    r2 = ssh(PANEL, PANEL_KEY, WRITER_CHECK + "cat /etc/panai-panel/sub-audit.json", timeout=120)
    try:
        if r2.returncode:
            sys.exit("无法核对活动面板订阅审计")
        events = json.loads(r2.stdout).get("events") or []
    except Exception:
        sys.exit("订阅审计响应不完整")
    client_of = defaultdict(list)
    for e in events:
        client_of[e.get("uuid")].append(e)

    if not merged:
        sys.exit("  没有任何命中记录(可能日志已轮转,或指定账号在该区间无活动)")

    HF = PatternFill("solid", fgColor="1F3864")
    HFONT = Font(color="FFFFFF", bold=True, size=10)
    TH = Side(style="thin", color="BFBFBF")
    BD = Border(left=TH, right=TH, top=TH, bottom=TH)
    wb = Workbook()
    wb.remove(wb.active)

    def sheet(title, headers, rows, widths, body_style=True):
        ws = wb.create_sheet(title[:31])
        ws.append(headers)
        for c in range(1, len(headers) + 1):
            x = ws.cell(1, c)
            x.fill, x.font, x.border = HF, HFONT, BD
            x.alignment = Alignment("center", "center", wrap_text=True)
        for row in rows:
            ws.append(row)
        if body_style:
            for rr_ in range(2, ws.max_row + 1):
                for c in range(1, len(headers) + 1):
                    x = ws.cell(rr_, c)
                    x.font, x.border = Font(size=10), BD
        for i, w in enumerate(widths, 1):
            ws.column_dimensions[get_column_letter(i)].width = w
        ws.freeze_panes = "A2"
        if ws.max_row > 1:
            ws.auto_filter.ref = f"A1:{get_column_letter(len(headers))}{ws.max_row}"
        return ws

    # 说明
    ws = wb.create_sheet("说明")
    ws.column_dimensions["A"].width = 18
    ws.column_dimensions["B"].width = 104
    for i, (k, v) in enumerate([
        ("生成时间", time.strftime("%Y-%m-%d %H:%M")),
        ("统计区间", f"最近 {a.days} 天" if a.days else "访问日志保留的全部区间"),
        ("扫描行数", f"{scanned:,}(各节点合计)"),
        ("覆盖账号", f"{len(merged)} 个"),
        ("数据源", "xray 访问日志(目的地/时段/来源 IP)、订阅审计(客户端与版本)、名册"),
        ("", ""),
        ("隐私边界", "本表只统计**域名**,不记录路径、内容或任何可还原具体访问内容的信息。"
                   "文件权限 600,分发范围请自行判断。"),
        ("口径说明", "「连接次数」是 xray 接受的连接数,不是流量字节数 —— "
                   "一次网页浏览会产生几十条连接,数值大不等于用量大。"),
        ("", "日志保留起点各节点不同(NZL 自 2026-08-03),所以「区间」是"
             "日志保留期内的,不是账号的全部历史。"),
    ], 1):
        ws.cell(i, 1, k).font = Font(bold=True, size=10)
        c = ws.cell(i, 2, v)
        c.font = Font(size=10)
        c.alignment = Alignment(wrap_text=True, vertical="top")
        ws.row_dimensions[i].height = 34 if len(str(v)) > 70 else 18

    # 账号汇总
    rows = []
    for uid, m in sorted(merged.items(), key=lambda x: -x[1]["total"]):
        meta = meta_of.get(uid) or {}
        cl = client_of.get(uid) or []
        last = cl[-1] if cl else {}
        rows.append([
            name_of.get(uid, uid[:8]), meta.get("owner") or "", meta.get("device") or "未登记",
            m["total"], len(m["dest"]), len(m["src"]),
            "、".join(f"{k}×{v:,}" for k, v in m["nodes"].most_common()),
            "、".join(f"{d}" for d, _ in m["dest"].most_common(5)),
            (f"{last.get('app')}{'/' + last['app_version'] if last.get('app_version') else ''}"
             f" · {last.get('os') or ''}{' ' + last['os_version'] if last.get('os_version') else ''}"
             if last else "无订阅拉取记录"),
            meta.get("current_usage_GB", 0),
        ])
    sheet("账号汇总",
          ["账号", "登记持有人", "登记设备", "连接次数", "目的地数", "来源IP数",
           "节点分布", "常访问 TOP5", "客户端 · 系统", "本月用量GB"],
          rows, [15, 13, 15, 11, 10, 10, 34, 40, 30, 11])

    # 目的地明细
    rows = []
    for uid, m in merged.items():
        nm = name_of.get(uid, uid[:8])
        for host, cnt in m["dest"].most_common(25):
            rows.append([nm, host, cnt, round(cnt * 100 / max(m["total"], 1), 1)])
    rows.sort(key=lambda r: -r[2])
    sheet("目的地明细", ["账号", "目的地域名", "连接次数", "占该账号比例%"],
          rows, [15, 44, 11, 14])

    # 时段分布
    rows = []
    for uid, m in merged.items():
        nm = name_of.get(uid, uid[:8])
        row = [nm] + [m["hour"].get(f"{h:02d}", 0) for h in range(24)]
        rows.append(row)
    rows.sort(key=lambda r: -sum(r[1:]))
    sheet("时段分布(北京时间)", ["账号"] + [f"{h:02d}时" for h in range(24)],
          rows, [15] + [6] * 24)

    # 来源 IP
    rows = []
    for uid, m in merged.items():
        nm = name_of.get(uid, uid[:8])
        for ip, cnt in m["src"].most_common(10):
            rows.append([nm, ip, cnt])
    rows.sort(key=lambda r: -r[2])
    sheet("来源 IP", ["账号", "来源 IP", "连接次数"], rows, [15, 18, 12])

    out = Path.home() / "下载" / f"PanAI-FreeVPN-流量行为报表-{time.strftime('%Y%m%d')}.xlsx"
    out.parent.mkdir(parents=True, exist_ok=True)
    wb.save(out)
    out.chmod(0o600)
    print(f"\n✓ {out}")
    print(f"  扫描 {scanned:,} 行 · 覆盖 {len(merged)} 个账号 · 权限 600")


if __name__ == "__main__":
    main()
