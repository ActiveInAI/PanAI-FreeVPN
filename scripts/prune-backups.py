#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# PanAI-FreeVPN — 版本备份保留策略
# Copyright (C) 2021 PanAI
"""按同一份策略清理各处的版本备份:**只保留最近 7 天内的,份数不限**(2026-09-22 起)。

## 为什么要有这个脚本

备份是一次次改动顺手留下的,没有人负责回收。2026-09-07 实测:
  /etc/xray-client/     2018 份,32 MB,其中 2005 份还带着早已废弃的 proxy-la 命名
  /opt/panai-panel/     77 份
  /etc/panai-panel/     49 份
四个月里从每次改动一份累积成这样。危害不只是占空间:
  · 这些是**配置与名册的历史副本**,里面有账号 UUID、管理密钥、证书私钥。
    副本越多,泄漏面越大 —— 当天就发现一份 0644 的旧配置从 8 月 3 日起
    对本机所有服务账户可读。
  · 恢复时得在两千份里找,反而找不到该回滚到哪一份。

## 保留口径

按"原始文件"分组(`config.json.bak-xxx` 与 `config.json.bak.yyy` 同属 `config.json`;
部署脚本留下的 `.deploy-backup-*` 目录归为一组),**7 天内的全部保留,超过 7 天一律不留**。
份数上限默认关闭(`--keep 0`);要限份数时显式传 `--keep N`。
2026-09-07 到 09-22 之间旧口径(3 份/3 个月)从未被定时执行,面板机又积了 40 余份,
故改为更短的窗口并由 cron 每日执行(面板机 root crontab,日志 /var/log/panai-prune.log)。
A1 关键数据另有 backup_a1.py 每小时冷备到值守机、保留 48 份,不受本脚本影响。
时间取自**文件名里的日期**,取不到才回落到 mtime ——
`cp -p` 会保留源文件的 mtime,按 mtime 排会把刚做的备份当成几周前的。
这一条是踩过的:今天 17:16 生成的备份,mtime 显示 8 月 22 日。

默认只报告不删除。要真删必须显式 `--apply`。
"""
import argparse
import os
import re
import shutil
import sys
import time
from collections import defaultdict
from pathlib import Path

KEEP = 0                             # 0 = 不限份数,只看时间窗口
MAX_AGE_DAYS = 7
# 备份名的常见形态:name.bak-xxx / name.bak.xxx / name.bak / name.switch-unified-default-xxx
# 以及 scripts/deploy-panel.py 留下的恢复目录 .deploy-backup-<random>
BAK_RE = re.compile(r"^(?P<base>.+?)\.(?:bak|switch-unified-default)(?P<rest>[.\-].*)?$"
                    r"|^(?P<base2>\.deploy-backup)-(?P<rest2>.+)$")
# 从名字里抓日期:20260907 / 2026-09-07 / 20260907-1712
DATE_RE = re.compile(r"(20\d{2})-?(\d{2})-?(\d{2})")

DEFAULT_ROOTS = [
    "/etc/xray-client",
    "/etc/panai-panel",
    "/opt/panai-panel",
    "/usr/local/bin",
    str(Path.home() / ".local/share/panai-freevpn"),
]


def stamp_of(path):
    """备份的时间戳。优先文件名里的日期,取不到才用 mtime。

    为什么不直接用 mtime:`cp -p` 保留源文件时间,于是"刚做的备份"
    会显示成源文件上次修改的时间,排序完全错位。
    """
    m = DATE_RE.search(path.name)
    if m:
        try:
            return time.mktime(time.strptime("".join(m.groups()), "%Y%m%d")), "名内日期"
        except ValueError:
            pass
    try:
        return path.stat().st_mtime, "mtime(名里无日期)"
    except OSError:
        return 0.0, "取不到"


def group(root):
    """把一个目录下的备份按原始文件名分组。"""
    out = defaultdict(list)
    p = Path(root)
    if not p.is_dir():
        return out
    try:
        entries = list(p.iterdir())
    except PermissionError:
        return out
    for e in entries:
        m = BAK_RE.match(e.name)
        if not m:
            continue
        out[m.group("base") or m.group("base2")].append(e)
    return out


def plan(roots, keep=KEEP, max_age_days=MAX_AGE_DAYS, protect=()):
    """返回 (要删的, 要留的)。protect 里的子串命中即永不删除;keep<=0 表示不限份数。"""
    cutoff = time.time() - max_age_days * 86400
    drop, hold = [], []
    for root in roots:
        for base, items in sorted(group(root).items()):
            scored = sorted(((stamp_of(e)[0], e) for e in items),
                            key=lambda t: t[0], reverse=True)
            kept = 0
            for ts, e in scored:
                if any(k in e.name for k in protect):
                    hold.append((e, "受保护")); continue
                if ts < cutoff:
                    drop.append((e, "超过 %d 天" % max_age_days)); continue
                if keep <= 0:
                    hold.append((e, "%d 天之内" % max_age_days)); continue
                if kept < keep:
                    kept += 1
                    hold.append((e, "最近 %d 份之内" % keep)); continue
                drop.append((e, "同一原始文件已留 %d 份" % keep))
    return drop, hold


def size_of(p):
    try:
        if p.is_dir():
            return sum(f.stat().st_size for f in p.rglob("*") if f.is_file())
        return p.stat().st_size
    except OSError:
        return 0


def main():
    ap = argparse.ArgumentParser(description="按保留策略清理版本备份(默认只报告)")
    ap.add_argument("roots", nargs="*", default=DEFAULT_ROOTS,
                    help="要清理的目录,默认是本项目已知的几处")
    ap.add_argument("--keep", type=int, default=KEEP,
                    help="每个原始文件保留几份(默认 0 = 不限,只看时间窗口)")
    ap.add_argument("--max-age-days", type=int, default=MAX_AGE_DAYS,
                    help="超过多少天一律不留(默认 7)")
    ap.add_argument("--protect", default="",
                    help="逗号分隔的子串,命中即永不删除(如今天的回滚点)")
    ap.add_argument("--apply", action="store_true", help="真的删除;不加则只报告")
    a = ap.parse_args()

    protect = tuple(x for x in a.protect.split(",") if x)
    drop, hold = plan(a.roots or DEFAULT_ROOTS, a.keep, a.max_age_days, protect)
    freed = sum(size_of(e) for e, _ in drop)

    if a.keep > 0:
        print("保留策略:每个原始文件最多 %d 份,且都在 %d 天内" % (a.keep, a.max_age_days))
    else:
        print("保留策略:只保留最近 %d 天内的备份,份数不限" % a.max_age_days)
    print("扫描目录:%s" % "、".join(a.roots or DEFAULT_ROOTS))
    print()
    print("将保留 %d 份:" % len(hold))
    for e, why in sorted(hold, key=lambda t: str(t[0]))[:40]:
        print("  %-72s %s" % (e, why))
    if len(hold) > 40:
        print("  …另有 %d 份" % (len(hold) - 40))
    print()
    print("将删除 %d 份,可释放 %.1f MB" % (len(drop), freed / 1048576))
    by_root = defaultdict(int)
    for e, _ in drop:
        by_root[str(e.parent)] += 1
    for r, n in sorted(by_root.items()):
        print("  %-40s %d 份" % (r, n))

    if not a.apply:
        print("\n（只报告,未删除。确认无误后加 --apply）")
        return 0

    failed = 0
    for e, _ in drop:
        try:
            shutil.rmtree(e) if e.is_dir() else e.unlink()
        except Exception as exc:
            failed += 1
            print("  ✗ %s: %s" % (e, type(exc).__name__))
    print("\n已删除 %d 份,失败 %d 份,释放 %.1f MB"
          % (len(drop) - failed, failed, freed / 1048576))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
