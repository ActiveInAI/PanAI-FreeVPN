#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# PanAI-FreeVPN — 两份指南的活数据刷新
# Copyright (C) 2026 PanAI
"""刷新管理员版 / 用户版指南里会随生产变化的那几个值。

为什么不做成"生成器":这两份是叙述型文档 —— 隐私原则、使用守则、发放与回收
流程,绝大部分是散文,不该塞进 Python 字符串里。会脱节的其实只有几处事实
(节点数、客户端内核最低版本、Xray 版本)。

所以做法是给这些值打标记:

    <span data-live="kernel_min">26.3.27</span>

本脚本只改标记内**的文本**,散文一个字不动,仍然可以用编辑器手改。
--check 模式只报告是否脱节、不写文件,给自检当判据用。

标记一旦漏打,这里也管不着 —— 所以 --check 同时会报"文档里出现了未被标记的
版本号形态",让新写进去的硬编码值暴露出来。
"""
import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

DOCS = Path(__file__).resolve().parent.parent / "docs"
PANEL = "93.179.112.188"
TARGETS = ["PanAI-FreeVPN-安全运维与隐私保护指南-管理员版.safe.html",
           "PanAI-FreeVPN-团队安全接入指南-全平台用户版.safe.html"]

PROBE = r'''
import json, subprocess
cfg = json.load(open("/etc/panai-panel/config.json"))
nodes = cfg.get("nodes") or []
try:
    v = subprocess.run(["/usr/local/bin/xray", "version"], capture_output=True,
                       text=True, timeout=15).stdout.split()[1]
except Exception:
    v = ""
caps = {}
for p in cfg.get("node_quota_policies") or []:
    for c in p.get("nodes") or []:
        val = float(p.get("limit_gb") or 0)
        caps[c] = min(caps[c], val) if c in caps else val
print(json.dumps({"node_count": len(nodes), "xray": v,
                  "caps": caps,
                  "norec": cfg.get("no_traffic_record_groups") or []},
                 ensure_ascii=False))
'''

CN_NUM = {1: "一", 2: "两", 3: "三", 4: "四", 5: "五", 6: "六"}


def live_facts():
    r = subprocess.run(["ssh", "-o", "BatchMode=yes", f"root@{PANEL}",
                        "python3 - <<'EOF'\n" + PROBE + "\nEOF"],
                       capture_output=True, text=True, timeout=90)
    if r.returncode != 0:
        sys.exit("✗ 取生产数据失败:" + (r.stderr or "")[-200:])
    d = json.loads(r.stdout.strip().splitlines()[-1])
    n = d["node_count"]
    caps = d.get("caps") or {}
    return {
        "node_count": str(n),
        "node_count_cn": CN_NUM.get(n, str(n)),
        "xray_version": d["xray"],
        # 服务端 26.7.x 对应的客户端硬性下限,来自 Xray 启动时自己给出的警告。
        # 它不随服务端小版本变,所以钉在这里而不是猜:改了要有人实际看过日志。
        "kernel_min": "26.3.27",
        "node_caps": "、".join(f"{c} {v:g}GB" for c, v in sorted(caps.items())),
        "norec_groups": "、".join(d.get("norec") or []),
    }


TAG = re.compile(r'(<span data-live="([a-z_]+)"[^>]*>)(.*?)(</span>)', re.S)
# 未被标记的硬编码版本号:形如 26.3.27 / v26.7.28,且不在 data-live 里
BARE_VER = re.compile(r'(?<!data-live=")\bv?2[0-9]\.\d+\.\d+\b')


def render(path, facts, check):
    text = path.read_text(encoding="utf-8")
    changed, unknown = [], []

    def sub(m):
        open_tag, key, cur, close = m.groups()
        if key not in facts:
            unknown.append(key)
            return m.group(0)
        new = facts[key]
        if new and new != cur:
            changed.append(f"{key}: {cur} → {new}")
            return open_tag + new + close
        return m.group(0)

    out = TAG.sub(sub, text)
    tagged = len(TAG.findall(text))
    stripped = TAG.sub(lambda m: "", text)
    bare = sorted(set(BARE_VER.findall(stripped)))

    print(f"  {path.name}")
    print(f"    标记 {tagged} 处 · 需更新 {len(changed)} 处"
          + (f" · 未知标记 {sorted(set(unknown))}" if unknown else ""))
    for c in changed:
        print(f"      {c}")
    if bare:
        print(f"    ! 未打标记的版本号(改了不会被刷新):{'、'.join(bare[:6])}")
    if not check and out != text:
        path.write_text(out, encoding="utf-8")
        print("    已写回")
    return len(changed), len(unknown), len(bare)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true", help="只报告脱节,不写文件")
    a = ap.parse_args()
    facts = live_facts()
    print("=== 生产实况 ===")
    for k, v in facts.items():
        print(f"    {k:16} {v}")
    print("=== 文档 ===")
    drift = unknown = bare = 0
    for name in TARGETS:
        p = DOCS / name
        if not p.exists():
            print(f"  ✗ 缺文件 {name}")
            drift += 1
            continue
        d, u, b = render(p, facts, a.check)
        drift += d
        unknown += u
        bare += b
    if a.check:
        print(f"\n结论:脱节 {drift} 处 · 未知标记 {unknown} 个 · 未打标记的版本号 {bare} 个")
        return 1 if (drift or unknown) else 0
    print("\n完成。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
