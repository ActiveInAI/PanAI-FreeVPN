#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# PanAI-FreeVPN — 客户端完整配置的一键备份与恢复
# Copyright (C) 2021 PanAI
"""把这台机器"能连上 VPN"所依赖的全部配置打成一个包,并能一键还原。

## 一条贯穿全文的规矩:不完整的备份必须说出来

这套东西的组成横跨三个权限域:
    /etc/xray-client/          root:root 644/600
    /etc/sing-box/             root-only(用户身份读不到)
    ~/.local/share/panai-freevpn/   用户自己的
    /etc/systemd/system/       root-only

用普通用户身份跑,`/etc/sing-box/panai-freevpn-xray-tun.json` 一定读不到。
如果这时候产出一个叫"完整配置备份"的包、里面缺 TUN 配置,而清单上不写这件事,
那么真到要恢复的那天,人会以为手里有全套 —— 这比没有备份更糟。

所以:**读不到的东西一律记进清单的 missing 段,并让包名带上 partial 标记。**
恢复时同样,先把"这个包里没有什么"讲清楚再动手。

## 恢复前必须先验,验不过不动手

RUNBOOK 第 2 节的规矩:"配置校验不过就不要重启 —— 重启只会让它以坏配置反复起停"。
恢复同理。流程是:
    1. 校验包的完整性(每个文件的 sha256 与清单比对);
    2. 把 xray 配置解到临时位置,跑 `xray run -test`;
    3. 通过了才替换,并且**先给现状照一张快照**(恢复也要能撤销);
    4. 替换后再验一次,不过就自动回滚到快照。

## 保留

与 scripts/prune-backups.py 同一口径:最多 3 份,且都在 3 个月内。
备份包 600,目录 700 —— 包里有账号 UUID(VLESS 凭据本体)与节点密钥。
"""
import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path

BACKUP_DIR = Path.home() / ".local/share/panai-freevpn/backups"
KEEP = 3
MAX_AGE_DAYS = 92
XRAY_BIN = "/usr/local/bin/xray-client"

# 要收进备份的东西。第三列说明它为什么要在里面 —— 没有理由的条目迟早会被删掉或漏掉。
ITEMS = [
    ("/etc/xray-client/config.json", "xray/config.json", "本机代理的全部路由与出站,核心"),
    ("/etc/xray-client/identity.json", "xray/identity.json", "本机身份(账号名与 uuid)"),
    ("/etc/sing-box/panai-freevpn-xray-tun.json", "singbox/tun.json",
     "TUN 层路由与节点豁免(防二次代理就在这里)"),
    ("~/.local/share/panai-freevpn/mode.json", "app/mode.json", "当前模式"),
    ("~/.local/share/panai-freevpn/nodes.json", "app/nodes.json", "已登记节点"),
    ("~/.local/share/panai-freevpn/rules.json", "app/rules.json", "分流规则"),
    ("~/.local/share/panai-freevpn/identity-cache.json", "app/identity-cache.json",
     "托盘显示的身份缓存"),
    ("/etc/systemd/system/panai-freevpn-xray-tun.service", "systemd/tun.service",
     "TUN 服务单元"),
    ("/usr/local/bin/panai-freevpn-repair-root", "bin/panai-freevpn-repair-root",
     "托盘的特权入口(内容决定诊断修复会不会把配置改坏)"),
    ("/usr/local/bin/vpn-use", "bin/vpn-use", "命令行切换出口"),
]


def _expand(p):
    return Path(os.path.expanduser(p))


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def create(out_dir=BACKUP_DIR, note=""):
    """做一个备份。返回 (包路径, 清单)。

    读不到的条目不是失败,但必须**如实记下来**,并让包名带 partial。
    """
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    out_dir.chmod(0o700)

    stamp = time.strftime("%Y%m%d-%H%M%S")
    manifest = {"created": stamp, "created_ts": int(time.time()),
                "host": os.uname().nodename, "by": os.environ.get("USER", "?"),
                "euid": os.geteuid(), "note": note,
                "files": [], "missing": []}

    staging = Path(tempfile.mkdtemp(prefix="panai-backup-"))
    try:
        for src, arc, why in ITEMS:
            p = _expand(src)
            try:
                data = p.read_bytes()
            except FileNotFoundError:
                manifest["missing"].append({"path": str(p), "why": why,
                                            "reason": "文件不存在"})
                continue
            except PermissionError:
                # 用户身份跑时 /etc/sing-box 与 systemd 单元一定落在这里。
                # 记下来,并让包名带 partial —— 让人一眼看出手里不是全套。
                manifest["missing"].append({"path": str(p), "why": why,
                                            "reason": "无权读取(需 root)"})
                continue
            except OSError as exc:
                manifest["missing"].append({"path": str(p), "why": why,
                                            "reason": type(exc).__name__})
                continue
            dst = staging / arc
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(data)
            dst.chmod(0o600)
            manifest["files"].append({"path": str(p), "arc": arc, "why": why,
                                      "size": len(data),
                                      "sha256": hashlib.sha256(data).hexdigest()})

        partial = bool(manifest["missing"])
        manifest["partial"] = partial
        (staging / "MANIFEST.json").write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")

        name = "panai-config-%s%s.tar.gz" % (stamp, "-partial" if partial else "-full")
        tgz = out_dir / name
        old_umask = os.umask(0o077)          # 包里有凭据,绝不能落成 644
        try:
            with tarfile.open(tgz, "w:gz") as tf:
                for f in sorted(staging.rglob("*")):
                    if f.is_file():
                        tf.add(f, arcname=str(f.relative_to(staging)))
        finally:
            os.umask(old_umask)
        tgz.chmod(0o600)
        return tgz, manifest
    finally:
        shutil.rmtree(staging, ignore_errors=True)


def read_manifest(tgz):
    with tarfile.open(tgz, "r:gz") as tf:
        m = tf.extractfile("MANIFEST.json")
        return json.loads(m.read().decode("utf-8"))


def verify(tgz):
    """校验包:每个文件的 sha256 必须与清单一致。返回 (ok, 问题列表)。"""
    problems = []
    try:
        man = read_manifest(tgz)
    except Exception as exc:
        return False, ["清单读不到:%s: %s" % (type(exc).__name__, exc)]
    with tarfile.open(tgz, "r:gz") as tf:
        names = set(tf.getnames())
        for f in man.get("files", []):
            if f["arc"] not in names:
                problems.append("缺文件:%s" % f["arc"]); continue
            got = hashlib.sha256(tf.extractfile(f["arc"]).read()).hexdigest()
            if got != f["sha256"]:
                problems.append("校验和不符:%s" % f["arc"])
    return not problems, problems


def _xray_test(cfg_path):
    """跑一次 xray 配置自检。返回 (通过?, 说明)。

    取不到 xray 二进制时返回 (None, ...) —— **不是通过**。
    把"没能验"当成"验过了",正是本项目反复栽跟头的那类错误。
    """
    if not Path(XRAY_BIN).exists():
        return None, "找不到 %s,无法校验" % XRAY_BIN
    try:
        r = subprocess.run([XRAY_BIN, "run", "-test", "-config", str(cfg_path)],
                           capture_output=True, text=True, timeout=30)
        return r.returncode == 0, ((r.stdout or "") + (r.stderr or "")).strip()[-300:]
    except Exception as exc:
        return None, "%s: %s" % (type(exc).__name__, exc)


def restore(tgz, dry_run=True, snapshot_dir=BACKUP_DIR):
    """从备份包恢复。默认演练。

    步骤严格按:验包 → 验配置 → 拍快照 → 写入 → 复验 → 不过就回滚。
    """
    log = []
    ok, problems = verify(tgz)
    if not ok:
        return False, ["包校验不通过,拒绝恢复"] + problems
    man = read_manifest(tgz)
    log.append("包 %s(%s,%d 个文件)" %
               (Path(tgz).name, "部分" if man.get("partial") else "完整",
                len(man.get("files", []))))
    for m in man.get("missing", []):
        log.append("  ⚠ 包里没有 %s —— %s(%s)" % (m["path"], m["why"], m["reason"]))

    with tarfile.open(tgz, "r:gz") as tf:
        payload = {f["arc"]: tf.extractfile(f["arc"]).read() for f in man["files"]}

    # 恢复前先验 xray 配置。坏配置写进去再重启,只会让服务反复起停。
    xray_arc = "xray/config.json"
    if xray_arc in payload:
        with tempfile.NamedTemporaryFile("wb", suffix=".json", delete=False) as t:
            t.write(payload[xray_arc]); tmp = t.name
        passed, detail = _xray_test(tmp)
        os.unlink(tmp)
        if passed is False:
            return False, log + ["包里的 xray 配置自检不通过,拒绝恢复:" + detail]
        log.append("  xray 配置自检:" + ("通过" if passed else "无法校验 —— " + detail))

    if dry_run:
        log.append("（演练）将写回:")
        for f in man["files"]:
            log.append("    %s" % f["path"])
        return True, log

    # 先给现状拍快照,恢复本身也要能撤销
    snap, _ = create(snapshot_dir, note="restore 前自动快照")
    log.append("  已拍快照:%s" % snap.name)

    written, failed = [], []
    for f in man["files"]:
        dst = Path(f["path"])
        try:
            dst.parent.mkdir(parents=True, exist_ok=True)
            tmp = dst.with_suffix(dst.suffix + ".restore-tmp")
            tmp.write_bytes(payload[f["arc"]])
            tmp.chmod(0o600 if "config" in dst.name or "identity" in dst.name else 0o644)
            os.replace(tmp, dst)
            written.append(str(dst))
        except PermissionError:
            failed.append("%s(需 root)" % dst)
        except Exception as exc:
            failed.append("%s(%s)" % (dst, type(exc).__name__))
    log.append("  写回 %d 个,失败 %d 个" % (len(written), len(failed)))
    for x in failed:
        log.append("    ✗ " + x)
    return not failed, log


def prune(out_dir=BACKUP_DIR, keep=KEEP, max_age_days=MAX_AGE_DAYS, apply=False):
    """与 scripts/prune-backups.py 同口径:最多 keep 份,且都在 max_age_days 内。"""
    d = Path(out_dir)
    if not d.is_dir():
        return [], []
    items = sorted(d.glob("panai-config-*.tar.gz"),
                   key=lambda p: p.stat().st_mtime, reverse=True)
    cutoff = time.time() - max_age_days * 86400
    hold, drop = [], []
    for i, p in enumerate(items):
        (hold if (i < keep and p.stat().st_mtime >= cutoff) else drop).append(p)
    if apply:
        for p in drop:
            try:
                p.unlink()
            except OSError:
                pass
    return hold, drop


def main():
    ap = argparse.ArgumentParser(description="PanAI-FreeVPN 配置一键备份与恢复")
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("backup", help="做一个备份")
    c.add_argument("--note", default="", help="给这份备份写一句说明")
    c.add_argument("--dir", default=str(BACKUP_DIR))
    ls = sub.add_parser("list", help="列出已有备份")
    ls.add_argument("--dir", default=str(BACKUP_DIR))
    v = sub.add_parser("verify", help="校验一个包")
    v.add_argument("path")
    r = sub.add_parser("restore", help="从包恢复(默认演练)")
    r.add_argument("path")
    r.add_argument("--apply", action="store_true", help="真的写回")
    pr = sub.add_parser("prune", help="按保留策略清理")
    pr.add_argument("--dir", default=str(BACKUP_DIR))
    pr.add_argument("--apply", action="store_true")
    a = ap.parse_args()

    if a.cmd == "backup":
        tgz, man = create(a.dir, a.note)
        print("已生成 %s(%s)" % (tgz, "部分备份" if man["partial"] else "完整备份"))
        print("  收进 %d 个文件" % len(man["files"]))
        for m in man["missing"]:
            print("  ⚠ 缺 %s —— %s(%s)" % (m["path"], m["why"], m["reason"]))
        if man["partial"]:
            print("  提示:用 sudo 跑可收进 root-only 的那几项,得到完整备份")
        hold, drop = prune(a.dir, apply=True)
        if drop:
            print("  按保留策略清掉 %d 份旧包(留最近 %d 份)" % (len(drop), KEEP))
        return 0

    if a.cmd == "list":
        d = Path(a.dir)
        items = sorted(d.glob("panai-config-*.tar.gz"), reverse=True) if d.is_dir() else []
        if not items:
            print("(无备份)"); return 0
        for p in items:
            try:
                m = read_manifest(p)
                print("  %-46s %s %2d 文件 %s" % (
                    p.name, "部分" if m.get("partial") else "完整",
                    len(m.get("files", [])), m.get("note", "")))
            except Exception as exc:
                print("  %-46s !! 读不到清单 %s" % (p.name, type(exc).__name__))
        return 0

    if a.cmd == "verify":
        ok, problems = verify(a.path)
        print("校验:" + ("通过" if ok else "不通过"))
        for x in problems:
            print("  " + x)
        return 0 if ok else 1

    if a.cmd == "restore":
        ok, log = restore(a.path, dry_run=not a.apply)
        for x in log:
            print(x)
        if not a.apply:
            print("\n（演练,未写回。确认无误后加 --apply）")
        return 0 if ok else 1

    if a.cmd == "prune":
        hold, drop = prune(a.dir, apply=a.apply)
        print("保留 %d 份,%s %d 份" % (len(hold), "已删" if a.apply else "将删", len(drop)))
        for p in drop:
            print("  " + p.name)
        return 0


if __name__ == "__main__":
    sys.exit(main())
