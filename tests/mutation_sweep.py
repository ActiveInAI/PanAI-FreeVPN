#!/usr/bin/env python3
"""变异测试:把生产代码逐处改坏,看测试是否变红。没红的就是假绿灯。

为什么要有这个:2026-09-17 一天里查出多条"测试全绿但什么都没测"的判据 ——
断言被注释满足、测试调的是复刻的副本、断言被正反两种实现同时满足、
写死的 IP 让判据根本不会被触发。这些用读代码的方式发现不了,
**只能靠把它改坏再看红不红**。

    python3 tests/mutation_sweep.py            # 全跑
    python3 tests/mutation_sweep.py -k vnstat  # 只跑名字含 vnstat 的变异

每个变异 = (文件, 原文, 替换, 这条变异想验证哪个判据还活着)。
替换必须是**语义破坏**而不是等价改写,否则测不出东西。
"""
import argparse
import pathlib
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]

MUTANTS = [
    # ---- 节点清单推导(托盘 / vpn-diagnose / vpn-mode 共用)----
    ("nodes/case", "src/panai_nodes.py",
     'ports[tag] = int(ib["port"])', 'ports[str(ib.get("tag"))] = int(ib["port"])',
     "入站 tag 大小写不统一时仍能取到端口"),
    ("nodes/no-socks", "src/panai_nodes.py",
     "        if not socks:\n            continue", "        if False:\n            continue",
     "没有专用口的出站要跳过"),
    ("nodes/silent", "src/panai_nodes.py",
     '        print(f"[panai_nodes] 读取', '        _unused = (f"[panai_nodes] 读取',
     "配置读不到要吼出来,不能静默"),
    ("vnstat/gib", "panel-api/panai-panel-api.py",
     "        return float(gib) * 2 ** 30 / 1e9", "        return float(gib)",
     "GiB 要换算成十进制 GB(厂商面板写 GB 实为 GiB)"),
    ("nodes/country3", "src/panai_nodes.py",
     'return COUNTRY_ALPHA2.get(code.split("-", 1)[0])', 'return code.split("-", 1)[0]',
     "国家码必须两位,不能回落三位"),
    # ---- vnstat 计量 / 计费周期 ----
    ("vnstat/short", "panel-api/panai-panel-api.py",
     "            if not (created and datetime.date(created[\"year\"], created[\"month\"],\n"
     "                                              created[\"day\"]) >= start):\n"
     "                return None",
     "            pass",
     "日数据覆盖不到周期起点要 fail-closed"),
    ("vnstat/cycle", "panel-api/panai-panel-api.py",
     "    if start > today:", "    if False:",
     "周期起点要能回落到上个月"),
    ("vnstat/units", "panel-api/panai-panel-api.py",
     "    if gib and gb:\n        return None", "    if False:\n        return None",
     "两种单位并存要拒绝(双事实源)"),
    # ---- 保留线 / 限速分档 ----
    ("reserve/tier", "panel-api/panai_admin.py",
     "            or code in (thr[ip].get(\"hard_nodes\") or [])", "            or False",
     "hard_nodes 只在它列出的那台生效"),
    ("reserve/api-fail", "panel-api/panai_node_quota.py",
     '        log(f"  ! 取节点剩余流量失败,本轮不做保留线处置:{type(exc).__name__}")\n        return {}',
     '        return {str(n.get("code")).upper(): (0.0, 1.0, 0.05)\n'
     '                for n in (cfg.get("nodes") or []) if n.get("code")}',
     "取数失败要不处置,不能当成剩余为 0"),
    ("reserve/pct", "panel-api/panai_node_quota.py",
     "    return pct if 0 < pct < 1 else 0.0", "    return pct",
     "越界的保留比例要归零(关闭),不能照用"),
    # ---- 部署闸门 ----
    ("deploy/standby", "scripts/deploy-panel.py",
     "    if paused.returncode != 255:\n        return False", "    if False:\n        return False",
     "standby 只要答话就不许走 --standby-down"),
    ("deploy/crosscheck", "scripts/deploy-panel.py",
     "    return json.loads(probe.stdout)['reachable'] is False", "    return True",
     "要从 HOST 侧独立复核 standby 确实不在"),
    # ---- 漂移检查 ----
    ("drift/monitor", "scripts/check-ops-drift.py",
     "    if host == MONITOR_HOST:", "    if False:",
     "值守机要额外验 cron 在排程且未接管"),
]


def run_tests():
    r = subprocess.run([sys.executable, "-m", "pytest", "tests/", "panel-api/tests/", "-q",
                        "--no-header", "-x"],
                       cwd=ROOT, capture_output=True, text=True, timeout=600)
    return r.returncode != 0          # True = 有测试变红


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-k", help="只跑名字匹配的变异")
    args = ap.parse_args()

    base = run_tests()
    if base:
        sys.exit("✗ 基线就是红的,先把测试修绿再做变异测试")
    print(f"基线:全绿。开始 {len(MUTANTS)} 个变异\n")

    caught, missed = [], []
    for name, rel, old, new, why in MUTANTS:
        if args.k and args.k not in name:
            continue
        p = ROOT / rel
        src = p.read_text(encoding="utf-8")
        if old not in src:
            missed.append((name, why, "变异点已不存在(代码变了?)"))
            print(f"  ?  {name:22s} 变异点找不到 —— 这条变异本身失效了")
            continue
        bak = tempfile.mkstemp()[1]
        shutil.copy2(p, bak)
        try:
            p.write_text(src.replace(old, new, 1), encoding="utf-8")
            if run_tests():
                caught.append(name)
                print(f"  ✓  {name:22s} 被抓到    ({why})")
            else:
                missed.append((name, why, "测试全绿"))
                print(f"  ✗  {name:22s} 没被抓到  ({why})")
        finally:
            shutil.copy2(bak, p)

    print(f"\n被抓 {len(caught)} / 漏网 {len(missed)}")
    for name, why, how in missed:
        print(f"  漏网: {name} —— {why}({how})")
    return 1 if missed else 0


if __name__ == "__main__":
    sys.exit(main())
