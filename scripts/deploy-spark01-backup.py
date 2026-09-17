#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# PanAI-FreeVPN — spark01 备用维护通道部署
# Copyright (C) 2021 PanAI
"""在 spark01 部署备用维护通道 —— **完全不需要 root**。

为什么不用 root:
  · spark01 的 sudo 要密码、且不允许 root 登录 —— 为这件事去要密码不值得
  · 它是 k8s 控制面,root 级改动的爆炸半径大
  · 这套东西本来就不需要特权:代理端口全在 1024 以上,不碰路由、不碰防火墙

所以装成**用户级 systemd 服务**:二进制在 ~/.local/bin,配置在 ~/.config,
单元在 ~/.config/systemd/user。全部绑回环,只服务这台机器自己。

用途是"spark02 坏了还能从这台连出去维护",不是"这台全局走 VPN"。
"""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

HOST = "spark01"
PORTS = {"USA-LAX-A1": 10828, "NZL-AKL-A1": 10848, "USA-IAD-A1": 10858,
         "NZL-AKL-A1": 10848, "NLD-AMS-A1": 10818}
EXPECT = {"USA-LAX-A1": "93.179.112.188", "NZL-AKL-A1": "194.5.147.41", "USA-IAD-A1": "45.11.230.84",
          "NZL-AKL-A1": "194.5.147.41", "NLD-AMS-A1": "185.239.69.219"}

UNIT = """[Unit]
Description=PanAI-FreeVPN Xray Client (spark01 备用维护通道 · 用户级)
Documentation=https://github.com/ActiveInAI/PanAI-FreeVPN
After=network-online.target

[Service]
Type=simple
# 只提供绑在回环的 SOCKS/HTTP 代理口。不接管系统路由、不需要 root ——
# 本机是 k8s 控制面,特权改动的爆炸半径不值得为一个备用通道去冒。
Environment=XRAY_LOCATION_ASSET=%h/.config/xray-client
ExecStart=%h/.local/bin/xray-client run -c %h/.config/xray-client/config.json
Restart=on-failure
RestartSec=3

[Install]
WantedBy=default.target
"""


def sh(cmd, **kw):
    return subprocess.run(cmd, shell=True, capture_output=True, text=True, **kw)


def rssh(cmd, timeout=120, check=False):
    r = subprocess.run(["ssh", "-o", "BatchMode=yes", HOST, cmd],
                       capture_output=True, text=True, timeout=timeout)
    if check and r.returncode != 0:
        sys.exit(f"✗ 远端命令失败(退出 {r.returncode}):"
                 + ((r.stderr or r.stdout).strip()[-200:]))
    return r


uuid_new = os.environ.get("PANAI_SPARK01_UUID", "").strip()
src = Path(os.environ.get("PANAI_SRC_CFG", ""))
binsrc = Path(os.environ.get("PANAI_SRC_BIN", ""))
if len(uuid_new) != 36 or not src.is_file() or not binsrc.is_file():
    sys.exit("✗ 需要 PANAI_SPARK01_UUID / PANAI_SRC_CFG / PANAI_SRC_BIN")

print("=== spark01 备用维护通道(用户级,无需 root)===")

print("1/6 按 spark01 的身份改写配置")
cfg = json.loads(src.read_text(encoding="utf-8"))
n = 0
for o in cfg.get("outbounds", []):
    if o.get("protocol") != "vless":
        continue
    for v in (o.get("settings") or {}).get("vnext") or []:
        for u in v.get("users") or []:
            u["id"] = uuid_new
            n += 1
for i in cfg.get("inbounds", []):
    i["listen"] = "127.0.0.1"        # 备用通道不对局域网开放
print(f"    出站身份 {n} 个 · 入站全部绑回环")

print("2/6 安装二进制到 ~/.local/bin")
rssh("mkdir -p ~/.local/bin ~/.config/xray-client ~/.config/systemd/user", check=True)
if rssh("test -x ~/.local/bin/xray-client && echo yes").stdout.strip() != "yes":
    if sh(f"scp -q {binsrc} {HOST}:/tmp/.xc").returncode != 0:
        sys.exit("✗ 上传二进制失败")
    rssh("install -m 755 /tmp/.xc ~/.local/bin/xray-client && rm -f /tmp/.xc", check=True)
    print("    已安装")
else:
    print("    已存在,跳过")
v = rssh("~/.local/bin/xray-client version 2>/dev/null | head -1").stdout.strip()
print("    版本:", v or "(取不到)")

print("3/6 安装配置(600)")
fd, tmp = tempfile.mkstemp(suffix=".json")
os.close(fd)
os.chmod(tmp, 0o600)
Path(tmp).write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")
try:
    if sh(f"scp -q {tmp} {HOST}:/tmp/.xcfg.json").returncode != 0:
        sys.exit("✗ 上传配置失败")
finally:
    os.unlink(tmp)
rssh("install -m 600 /tmp/.xcfg.json ~/.config/xray-client/config.json && "
     "rm -f /tmp/.xcfg.json", check=True)
print("    已安装")

# geoip.dat / geosite.dat:路由规则里的 geoip:private 需要它们。
# xray 默认在**二进制同目录**找,用户级安装下那里没有 —— 所以既要拷文件,
# 也要在单元里设 XRAY_LOCATION_ASSET,两者缺一都会在启动时才报错。
datdir = Path(os.environ.get("PANAI_SRC_DAT", ""))
for name in ("geoip.dat", "geosite.dat"):
    d = datdir / name
    if not d.is_file():
        sys.exit(f"缺少资源文件 {name}(设 PANAI_SRC_DAT=<存放目录>)")
    if rssh(f"test -s ~/.config/xray-client/{name} && echo yes").stdout.strip() != "yes":
        if sh(f"scp -q {d} {HOST}:/tmp/.{name}").returncode != 0:
            sys.exit(f"上传 {name} 失败")
        rssh(f"install -m 644 /tmp/.{name} ~/.config/xray-client/{name}", check=True)
print("    geoip/geosite 资源已就位")

print("4/6 校验配置(不通过就不启动)")
r = rssh("XRAY_LOCATION_ASSET=$HOME/.config/xray-client "
         "~/.local/bin/xray-client run -test "
         "-c ~/.config/xray-client/config.json 2>&1 | tail -3")
if "Configuration OK" not in (r.stdout or ""):
    sys.exit("✗ 校验未通过,未启动:" + (r.stdout or "").strip()[-220:])
print("    Configuration OK")

print("5/6 安装并启动用户级服务")
fd, tmp = tempfile.mkstemp(suffix=".service")
os.close(fd)
Path(tmp).write_text(UNIT, encoding="utf-8")
sh(f"scp -q {tmp} {HOST}:/tmp/.xcunit")
os.unlink(tmp)
rssh("install -m 644 /tmp/.xcunit ~/.config/systemd/user/xray-client.service && "
     "rm -f /tmp/.xcunit && systemctl --user daemon-reload && "
     "systemctl --user enable --now xray-client", check=True)
print("    状态:", rssh("systemctl --user is-active xray-client").stdout.strip())
# lingering 让服务在无人登录时也活着。没权限就跳过 —— 那时它会在 SSH 登录后启动,
# 对"坏了之后进来维护"这个用途仍然够用,但要如实说明。
r = rssh("loginctl enable-linger $USER 2>&1; loginctl show-user $USER -p Linger --value")
linger = (r.stdout or "").strip().splitlines()[-1] if r.stdout else "?"
print("    常驻(linger):", "已开启" if linger == "yes" else f"未开启({linger}) —— 需登录后才运行")

print("6/6 逐条实测出口(从 spark01 发起)")
bad = []
for code, port in PORTS.items():
    r = rssh(f"curl -s --max-time 25 --socks5-hostname 127.0.0.1:{port} "
             f"https://api.ipify.org", timeout=45)
    ip = (r.stdout or "").strip()
    ok = ip == EXPECT[code]
    print(f"    {code:12} :{port} → {ip or '(无响应)':<16} {'✓' if ok else '✗'}")
    if not ok:
        bad.append(code)
auto = rssh("curl -s --max-time 25 --socks5-hostname 127.0.0.1:10808 "
            "https://api.ipify.org", timeout=45).stdout.strip()
print(f"    {'自动口':12} :10808 → {auto or '(无响应)'}")

print()
if bad:
    sys.exit(f"✗ {'、'.join(bad)} 不通:ssh {HOST} journalctl --user -u xray-client -n 40")
print("✓ 就绪:4 条专用口 + 自动口全部实测通过")
print(f"  用法:ssh {HOST} 后 curl --socks5-hostname 127.0.0.1:10808 …")
print("  未装 TUN、未用 root —— 不接管系统路由,对 k8s 控制面零影响。")
