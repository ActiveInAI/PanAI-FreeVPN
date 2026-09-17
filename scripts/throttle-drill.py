#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# PanAI-FreeVPN — 限速端到端实测
# Copyright (C) 2021 PanAI
"""限速端到端实测:处置链路的最后一段从未被真实流量走过。

已经验过的:规则就位、四台名单一致、配额守护 DRY 判定为限速。
**没验过的**:nftables 真的把流量压到 100KB/s。这一段没有证据,
"改成限速"就只是改了个说法。

做法:拿本机当被限速对象,只在 USA-IAD-A1 一台上限(非面板宿主),
走本机的 A2 专用口测量。规则只匹配 tcp 443,SSH/订阅/面板不受影响。
无论成败,finally 一定解除 —— 一个把自己限速了却退不出来的演练,
比不演练糟得多。
"""
import subprocess
import sys
import time

NODE = "45.11.230.84"   # 2026-09-17:原用 A2,已退订
import os
ME = os.environ.get("PANAI_DRILL_IP", "")   # 被限速的源 IP,必须显式给
PORT = "10838"
URL = "https://speed.cloudflare.com/__down?bytes=5000000"


def ssh(cmd, timeout=60):
    return subprocess.run(["ssh", "-o", "BatchMode=yes", f"root@{NODE}", cmd],
                          capture_output=True, text=True, timeout=timeout)


def speed(label, timeout=45):
    r = subprocess.run(
        ["curl", "-s", "-o", "/dev/null", "--max-time", str(timeout - 5),
         "--socks5-hostname", f"127.0.0.1:{PORT}",
         "-w", "%{speed_download} %{size_download}", URL],
        capture_output=True, text=True, timeout=timeout)
    try:
        sp, sz = (r.stdout or "0 0").split()
        sp, sz = float(sp), int(sz)
    except Exception:
        sp, sz = 0.0, 0
    print(f"  {label:<22} {sp/1000:8.1f} KB/s   (取到 {sz/1000:.0f} KB)")
    return sp


def in_set():
    r = ssh(f"nft get element inet panai_gate throttle4 {{ {ME} }} >/dev/null 2>&1 "
            f"&& echo YES || echo NO")
    return "YES" in (r.stdout or "")


if not ME:
    sys.exit("✗ 需要 PANAI_DRILL_IP=<本机出网IP>,不给默认值 —— \n  写死一个 IP 会在换网络后去限速一个陌生人。\n  取法:curl -s --socks5-hostname 127.0.0.1:10838 https://api.ipify.org 拿到的是出口IP,\n  要的是节点看到的源IP,从面板「设备与连接」里本机账号那一行取。")
print("=== 限速端到端实测(USA-IAD-A1) ===")
print(f"  被限速对象:本机出网 IP · 目标节点 {NODE} · 仅 tcp/443")
before = speed("限速前")

added = False
try:
    ssh(f"nft add element inet panai_gate throttle4 {{ {ME} }}")
    added = in_set()
    if not added:
        sys.exit("✗ 加入限速名单失败,未做任何测量")
    print("  已加入限速名单,等 3 秒让令牌桶生效…")
    time.sleep(3)
    during = speed("限速中")
finally:
    if added:
        ssh(f"nft delete element inet panai_gate throttle4 {{ {ME} }}")
        still = in_set()
        print(f"  已解除限速{'(⚠ 名单里仍在,需人工检查)' if still else ''}")

time.sleep(2)
after = speed("解除后")

print()
print(f"  判定:限速前 {before/1000:.0f} KB/s → 限速中 {during/1000:.0f} KB/s "
      f"→ 解除后 {after/1000:.0f} KB/s")
ok_limit = during <= 130_000          # 100KB/s 桶 + 突发余量
ok_drop = during < before * 0.5
ok_back = after > before * 0.5
print(f"  限速中 ≤130KB/s:{'✓' if ok_limit else '✗'}   "
      f"较限速前显著下降:{'✓' if ok_drop else '✗'}   "
      f"解除后恢复:{'✓' if ok_back else '✗'}")
sys.exit(0 if (ok_limit and ok_drop and ok_back) else 1)
