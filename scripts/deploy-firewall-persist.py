#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# PanAI-FreeVPN — 把 nft 防护的"结构那一半"装到每个节点本地,开机自恢复
# Copyright (C) 2021 PanAI
"""在**面板机**(A1)上跑。

解决的问题:整套 nft 设施此前只活在内核里,重建全靠面板每轮 sync_all 推过来。
  · 节点重启后有一段裸奔窗口(一个采集周期,默认 25 秒):节点互访 443 不被拦
  · 面板本身跑在 LAX 上 —— LAX 整机挂掉时,另外三台重启就没人补

装上之后每台节点开机自己把表/链/集合和节点互访隔离建回来,面板只负责灌
黑名单与限速名单(那两类变化频繁,用本地快照恢复会把过期的封禁装回去)。

渲染内容直接来自 panai_admin.structure_script —— 与面板下发的是**同一份实现**,
不是另抄一遍。自检 K 层会比对节点上装的那份与当前渲染结果是否一致,漂移会变红。

    python3 scripts/deploy-firewall-persist.py            # 装 + 启用 + 验证
    python3 scripts/deploy-firewall-persist.py --check    # 只检查,不改动
"""
import argparse
import hashlib
import json
import os
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parent

# 本脚本要在**面板机**上跑,而面板机上没有仓库布局:模块在 /opt/panai-panel,
# 脚本本身通常被 scp 到 /tmp。所以两种布局都试,别假设自己在仓库里。
for cand in (REPO / "panel-api", pathlib.Path("/opt/panai-panel")):
    if (cand / "panai_admin.py").exists():
        sys.path.insert(0, str(cand))
        break

# 单元文件同理:仓库里在 server/firewall/,scp 过去时通常和本脚本并排。
UNIT_SRC = next((c for c in (REPO / "server/firewall/panai-firewall-restore.service",
                             HERE / "panai-firewall-restore.service")
                 if c.exists()), REPO / "server/firewall/panai-firewall-restore.service")
# 可由环境覆盖:为了让测试能用 {"local": True} 真走一遍 heredoc 写盘路径。
# 第一版就是在这条路径上多写了一个换行 —— sha 对不上,而假造 sha 的测试全绿。
UNIT_DST = os.environ.get("PANAI_FW_UNIT_DST", "/etc/systemd/system/panai-firewall-restore.service")
SCRIPT_DST = os.environ.get("PANAI_FW_SCRIPT_DST", "/usr/local/sbin/panai-firewall-restore")


def out(adm, node, cmd, timeout=22):
    """跑一条并拿到 (退出码, 标准输出去空白)。

    panai_admin._run 返回的是**元组** (returncode, stdout),不是字符串 ——
    直接 .strip() 会 AttributeError。名字看不出来,只能读它的实现。
    """
    rc, so = adm._run(node, cmd, timeout=timeout)
    return rc, (so or "").strip()


def render(adm, node, node4, node6):
    """节点本地的开机恢复脚本。内容 = structure_script,面板用的也是它。"""
    body = "\n".join(adm.structure_script(node, node4, node6))
    return (
        "#!/bin/bash\n"
        "# 由 scripts/deploy-firewall-persist.py 从 panai_admin.structure_script 渲染。\n"
        "# 不要手改 —— 自检 K 层比对本文件与当前渲染结果,改了会变红。\n"
        "#\n"
        "# 只建结构 + 节点互访隔离。黑名单/限速名单由面板每轮下发,\n"
        "# 本地快照恢复它们会把过期的封禁重新装回去。\n"
        "#\n"
        "# 注意:全文**没有 flush ruleset** —— 本机 docker 的 nat/filter 表\n"
        "# 与我们无关,一次误 flush 会把容器网络一起打掉。\n"
        "set -u\n"
        f"{body}\n"
        "# 验证自己真的建出来了,而不是被 2>/dev/null 吞掉后假装成功。\n"
        "nft list table inet panai_gate >/dev/null 2>&1 || { echo 'panai_gate 未建成' >&2; exit 1; }\n"
        "nft list chain inet panai_gate throttle_in >/dev/null 2>&1 || { echo 'throttle_in 缺失' >&2; exit 1; }\n"
        "exit 0\n")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true", help="只检查,不改动")
    a = ap.parse_args()

    cfg_path = os.environ.get("PANAI_PANEL_CONFIG", "/etc/panai-panel/config.json")
    try:
        cfg = json.loads(pathlib.Path(cfg_path).read_text(encoding="utf-8"))
    except OSError as exc:
        print(f"读不到面板配置 {cfg_path}({type(exc).__name__}) —— 本脚本要在面板机上跑")
        return 2

    import panai_admin as adm
    # 面板上跑的 panai_admin 可能还是旧版 —— structure_script 是 2026-09-24 才加的。
    # 不先拦一下的话,报错是 AttributeError 的 traceback,看不出该去做什么。
    # (我自己就让用户撞了一次:写了依赖新函数的部署脚本,却没先部署面板。)
    if not hasattr(adm, "structure_script"):
        print(f"面板上的 panai_admin 还是旧版(没有 structure_script)。\n"
              f"  先在开发机上部署面板:python3 scripts/deploy-panel.py --apply\n"
              f"  它只改 panai_admin.py、只重启 panai-panel-api,不碰 xray/nginx/配置/数据。")
        return 2
    adm.init(cfg)
    nodes = adm._nodes()
    if not nodes:
        print("节点清单为空,中止(不要在空清单上下发 —— 那会把 node4 清空)")
        return 2
    node4, node6 = adm._split(str(n.get("address")) for n in nodes
                              if adm.valid_ip(str(n.get("address") or "")))
    print(f"节点互访隔离名单:{', '.join(node4) or '(空)'}")

    if not UNIT_SRC.exists():
        print(f"找不到 systemd 单元文件 {UNIT_SRC} —— "
              "把 server/firewall/panai-firewall-restore.service 和本脚本放同一目录")
        return 2
    unit = UNIT_SRC.read_text(encoding="utf-8")
    rc = 0
    for n in nodes:
        code = n.get("code") or n.get("address") or "node"
        script = render(adm, n, node4, node6)
        want = hashlib.sha256(script.encode()).hexdigest()
        _, got = out(adm, n, f"sha256sum {SCRIPT_DST} 2>/dev/null | cut -c1-64")
        _, state = out(adm, n, "systemctl is-enabled panai-firewall-restore 2>/dev/null")
        same = got == want
        print(f"  {code:14s} 脚本{'一致' if same else '缺失/不一致'} · 单元={state or '未装'}")

        if a.check:
            if not same or state != "enabled":
                rc = 1
            continue
        if same and state == "enabled":
            continue

        # script 自身以 \n 结尾,heredoc 结束符前**不要**再加换行 —— 多一个字节,
        # sha256 就对不上,装完永远报"内容不一致"。
        out(adm, n, f"cat > {SCRIPT_DST}.new <<'PANAIEOF'\n{script}PANAIEOF\n"
                    f"chmod 700 {SCRIPT_DST}.new && mv {SCRIPT_DST}.new {SCRIPT_DST}", timeout=40)
        unit_body = unit if unit.endswith("\n") else unit + "\n"
        out(adm, n, f"cat > {UNIT_DST} <<'UNITEOF'\n{unit_body}UNITEOF\n"
                    "systemctl daemon-reload && systemctl enable panai-firewall-restore",
            timeout=40)
        # 立刻跑一次:装上不等于跑得通,现在就让它报错,别等下次重启才发现
        # 退出码才是判据。脚本里每条 nft 都带 2>/dev/null,只看输出会把失败当成功。
        rc_run, msg = out(adm, n, f"bash {SCRIPT_DST}", timeout=60)
        ok = rc_run == 0
        _, chk = out(adm, n, f"sha256sum {SCRIPT_DST} | cut -c1-64")
        _, st = out(adm, n, "systemctl is-enabled panai-firewall-restore")
        good = ok and chk == want and st == "enabled"
        print(f"     {'✓' if good else '✗'} 装好并实跑一次 · 单元={st} · "
              f"{'内容一致' if chk == want else '内容不一致'}"
              f"{'' if ok else f' · 执行失败(rc={rc_run}):' + msg[-120:]}")
        if not good:
            rc = 1
    return rc


if __name__ == "__main__":
    sys.exit(main())
