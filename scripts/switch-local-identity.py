#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# PanAI-FreeVPN — 切换本机出口身份
# Copyright (C) 2021 PanAI
"""把本机出口身份从 管理专用-001 切到 服务器专用-001。

风险点写在前面:本机靠这条 VPN 才能对外通信,切错了就是自己把自己挡在外面。
所以顺序是 备份 → 校验 → 重启 → 实测四条出口 → 不通就自动回滚,
而不是"改完重启完事"。

凭据(uuid)只在内存里流转,不打印、不落中间文件。
"""
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

CFG = Path("/etc/xray-client/config.json")
BAK = CFG.with_name(f"config.json.bak-identity-{time.strftime('%Y%m%d-%H%M%S')}")
import os as _os
# 目标身份走环境变量,不写死 —— 写死一个账号名会让下次改身份的人
# 以为改脚本就行,而实际要改的是这一行。
FROM = _os.environ.get("PANAI_FROM", "(当前)")
TO = _os.environ.get("PANAI_TO", "")
if not TO:
    raise SystemExit("✗ 需要 PANAI_TO=<目标账号名> 与 PANAI_TARGET_UUID=<其 uuid>\n"
                     "  uuid 必须由**普通用户身份**先取好再传进来:sudo 下走的是\n"
                     "  root 的 SSH 身份,与 insome 的 known_hosts/密钥不是一套。")
PORTS = {"USA-LAX-A1": 10828, "NZL-AKL-A1": 10848, "USA-IAD-A1": 10858,
         "NZL-AKL-A1": 10848, "NLD-AMS-A1": 10818}
EXPECT = {"USA-LAX-A1": "93.179.112.188", "NZL-AKL-A1": "194.5.147.41", "USA-IAD-A1": "45.11.230.84",
          "NZL-AKL-A1": "194.5.147.41", "NLD-AMS-A1": "185.239.69.219"}


def sh(cmd, **kw):
    return subprocess.run(cmd, shell=True, capture_output=True, text=True, **kw)


def egress(port, timeout=25):
    r = sh(f"curl -s --max-time {timeout - 5} --socks5-hostname 127.0.0.1:{port} "
           f"https://api.ipify.org", timeout=timeout)
    return (r.stdout or "").strip()


def check_all():
    """四条专用口都必须回到对应节点的出口 IP。"""
    bad = []
    for code, port in PORTS.items():
        ip = egress(port)
        ok = ip == EXPECT[code]
        print(f"    {code:12} :{port} → {ip or '(无响应)':<16} {'✓' if ok else '✗'}")
        if not ok:
            bad.append(code)
    return bad


print(f"=== 本机出口身份:{FROM} → {TO} ===")

print("1/6 取目标身份的 uuid(不打印)")
# 由调用方(普通用户身份)先取好再传进来:sudo 下走的是 root 的 SSH 身份,
# root 的 known_hosts / 密钥与 insome 的不是一套 —— 上次 restore_local_stack.py
# 的 "Host key verification failed" 就是这个根因。
new_uuid = os.environ.get("PANAI_TARGET_UUID", "").strip()
if len(new_uuid) != 36:
    sys.exit(f"✗ 取不到 {TO} 的 uuid,未做任何改动")
print("    已取得")

cfg = json.loads(CFG.read_text(encoding="utf-8"))
vless = [o for o in cfg["outbounds"] if o.get("protocol") == "vless"]
old_uuid = vless[0]["settings"]["vnext"][0]["users"][0]["id"]
if old_uuid == new_uuid:
    sys.exit("  本机已经是目标身份,无需改动")

print("2/6 切换前基线")
before = check_all()
if before:
    sys.exit(f"✗ 切换**前**就有出口不通:{'、'.join(before)} —— 先查清再切,"
             "否则切完分不清是谁的问题")

print("3/6 备份并改写")
shutil.copy2(CFG, BAK)
os.chmod(BAK, 0o600)
n = 0
for o in vless:
    for u in o["settings"]["vnext"][0]["users"]:
        if u.get("id") == old_uuid:
            u["id"] = new_uuid
            n += 1
# 临时文件必须仍以 .json 结尾:xray 按扩展名判断配置格式,
# 用 .tmp 会得到 "Failed to get format" —— 那是格式判定失败,不是配置有错。
tmp = CFG.with_name("config.identity-candidate.json")
tmp.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")
os.chmod(tmp, 0o600)
print(f"    已改 {n} 个出站身份 · 备份 {BAK.name}")

print("4/6 校验配置(不通过就不落地)")
r = sh(f"/usr/local/bin/xray-client run -test -c {tmp}")
out = (r.stdout or "") + (r.stderr or "")
if "Configuration OK" not in out:
    tmp.unlink(missing_ok=True)
    sys.exit("✗ 配置校验未通过,已丢弃改动:" + out.strip()[-200:])
print("    Configuration OK")
os.replace(tmp, CFG)

print("5/6 重启并实测四条出口")
sh("systemctl restart xray-client")
time.sleep(6)
bad = check_all()

print("6/6 判定")
if bad:
    print(f"    ✗ {'、'.join(bad)} 不通 —— 自动回滚")
    shutil.copy2(BAK, CFG)
    sh("systemctl restart xray-client")
    time.sleep(6)
    again = check_all()
    print("    回滚后:" + ("已恢复 ✓" if not again else "仍不通,需人工处理 ✗"))
    sys.exit(1)
# 托盘以普通用户身份运行,而 config.json 是 600 root:root —— 它从来读不到,
# 只能一直显示上次缓存的名字,连"身份被外部改动"告警都永远不会触发。
# 不放宽配置权限(uuid 就是凭据),改为额外落一份**只含账号名与指纹、不含凭据**
# 的状态文件,644 可读。
import hashlib
ident = Path("/etc/xray-client/identity.json")
ident.write_text(json.dumps({
    "name": TO,
    "uuid_fp": hashlib.sha256(new_uuid.encode()).hexdigest()[:12],
    "at": int(time.time()),
}, ensure_ascii=False) + "\n", encoding="utf-8")
os.chmod(ident, 0o644)
print(f"    已写 {ident}(644,只含账号名与指纹)")

print(f"    ✓ 四条出口全部正常,本机身份已是 {TO}")
print(f"    回滚:cp {BAK} {CFG} && systemctl restart xray-client")
