#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# PanAI-FreeVPN — Xray Reality VPN 运维与全平台接入工具
# Copyright (C) 2021 PanAI
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, either version 3 of the License, or (at your option) any
# later version. See <https://www.gnu.org/licenses/agpl-3.0.html>.
"""远程编排：厂商 API 重装 → 等 SSH → 推 deploy-reality-node.sh → 抓 vless:// → 出节点。

仅接管「重装 → 部署」。开新机由各厂商驱动决定：KiwiVM 不支持，需手动下单
（见 providers.BANDWAGON_AFFILIATE_URL）。

用法：
    # 离线演练（不触网、不动机器，打印计划）
    python3 deploy-remote.py --provider kiwivm --node-code USA-LAX-A1 \
        --label "美国 洛杉矶" --country US --dry-run

    # 真跑（凭据走环境变量，避免落命令行历史）
    KIWIVM_VEID=... KIWIVM_API_KEY=... \
    python3 deploy-remote.py --provider kiwivm --node-code USA-LAX-A1 \
        --label "美国 洛杉矶" --country US --register

凭据解析优先级：CLI 显式参数 > 环境变量 > --creds 文件(json)。
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

# 同目录脚本导入（安装后平铺在同一目录；开发时为 src/）
sys.path.insert(0, str(Path(__file__).resolve().parent))
import providers  # noqa: E402

HERE = Path(__file__).resolve().parent


def _default_deploy_script() -> Path:
    # 开发期在 ../scripts/；安装后由 install.sh 平铺到同目录（APP_DIR）
    for cand in (HERE.parent / "scripts" / "deploy-reality-node.sh", HERE / "deploy-reality-node.sh"):
        if cand.is_file():
            return cand
    return HERE.parent / "scripts" / "deploy-reality-node.sh"


DEFAULT_DEPLOY_SCRIPT = _default_deploy_script()
VLESS_RE = re.compile(r"vless://\S+")
NODE_CODE_RE = re.compile(r"^[A-Z]{3}-[A-Z0-9]{3}-A[0-9]+$")


def resolve_creds(args) -> dict:
    """按 provider 收集凭据。KiwiVM 需要 veid + api_key。"""
    file_creds = {}
    if args.creds:
        p = Path(args.creds)
        if not p.is_file():
            raise SystemExit(f"凭据文件不存在：{p}")
        file_creds = json.loads(p.read_text(encoding="utf-8"))
    if args.provider == "kiwivm":
        veid = args.veid or os.environ.get("KIWIVM_VEID") or file_creds.get("veid")
        api_key = args.api_key or os.environ.get("KIWIVM_API_KEY") or file_creds.get("api_key")
        if not veid or not api_key:
            raise SystemExit(
                "KiwiVM 需要 veid + api_key。三选一提供：\n"
                "  --veid/--api-key 参数 | 环境变量 KIWIVM_VEID/KIWIVM_API_KEY | --creds 文件\n"
                '  文件格式：{"veid": "...", "api_key": "..."}'
            )
        return {"veid": veid, "api_key": api_key}
    if args.provider == "kuroit":
        return {"ip": os.environ.get("KUROIT_IP") or file_creds.get("ip"),
                "ssh_port": int(os.environ.get("KUROIT_SSH_PORT") or file_creds.get("ssh_port", 22)),
                "password": os.environ.get("KUROIT_ROOT_PASSWORD") or file_creds.get("password")}
    return file_creds


def ssh_deploy(*, ip: str, port: int, password: str, script_text: str, env: dict) -> str:
    """SSH 进新装机器，推部署脚本并执行，返回完整 stdout。"""
    try:
        import paramiko
    except ImportError as exc:
        raise SystemExit(
            "需要 paramiko 做 root 密码 SSH（KiwiVM 重装后无法注入密钥，首跳必须密码）。\n"
            "安装最新稳定版：  pip install --upgrade paramiko"
        ) from exc

    client = paramiko.SSHClient()
    client.load_system_host_keys()
    client.set_missing_host_key_policy(paramiko.RejectPolicy())
    # 重装后 sshd 可能晚于 22 端口可连，重试几轮
    last = None
    for attempt in range(6):
        try:
            client.connect(
                ip, port=port, username="root", password=password,
                timeout=20, allow_agent=False, look_for_keys=False,
            )
            break
        except (paramiko.ssh_exception.NoValidConnectionsError, TimeoutError) as exc:
            last = type(exc).__name__
            if attempt < 5:
                time.sleep(15)
        except paramiko.SSHException:
            client.close()
            raise SystemExit("SSH 身份或认证未通过。请通过厂商控制台独立核对重装后的主机密钥。") from None
    else:
        raise SystemExit(f"SSH 连接失败（重装后未就绪）：{last}")

    try:
        remote = "/root/panai-deploy-reality-node.sh"
        sftp = client.open_sftp()
        with sftp.file(remote, "w") as fh:
            fh.write(script_text)
        sftp.chmod(remote, 0o700)
        sftp.close()
        env_prefix = " ".join(f"{k}={_shquote(v)}" for k, v in env.items())
        stdin, stdout, stderr = client.exec_command(f"{env_prefix} bash {remote}", timeout=600)
        out = stdout.read().decode("utf-8", "replace")
        stderr.read()
        code = stdout.channel.recv_exit_status()
        if code != 0:
            raise SystemExit(f"远程部署脚本退出码 {code}")
        return out
    finally:
        client.close()


def _shquote(value: str) -> str:
    return "'" + str(value).replace("'", "'\\''") + "'"


def extract_vless(output: str) -> str:
    m = VLESS_RE.search(output)
    if not m:
        raise SystemExit("未从部署输出中解析到订阅信息")
    return m.group(0)


def write_node_payload(*, node_code: str, label: str, country: str, ip: str, vless: str,
                       socks: int | None, http: int | None, out_dir: Path) -> Path:
    payload = {
        "node_code": node_code,
        "label": label,
        "country": country,
        "ip": ip,
        "vless": vless,
    }
    if socks:
        payload["socks"] = socks
    if http:
        payload["http"] = http
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{node_code}.node.json"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)
        f.flush()
        os.fsync(fd)
    return path


def _mask_ip(ip: str) -> str:
    parts = str(ip).split(".")
    return ".".join(parts[:2] + ["x", "x"]) if len(parts) == 4 else "(masked)"


def probe(args) -> int:
    """只读字段校验：确认 KiwiVM 真实响应里 ip_addresses / ssh_port / 模板列表的字段名。

    安全：只调 getServiceInfo + getAvailableOS（只读），绝不触发 reinstallOS。
    生产节点上跑也安全。不回显完整 IP / 凭据。
    """
    creds = resolve_creds(args)
    provider = providers.get_provider(args.provider, **creds)
    print(f"=== 只读探针（{args.provider}）—— 不会重装/不改任何东西 ===\n")

    info = provider.service_info()
    print("getServiceInfo 顶层字段:", sorted(info)[:40])
    ip_field = "ip_addresses" if "ip_addresses" in info else (
        "ipAddresses" if "ipAddresses" in info else "(缺失!)")
    ssh_field = "ssh_port" if "ssh_port" in info else ("sshPort" if "sshPort" in info else "(缺省→22)")
    print(f"  IP 字段     : {ip_field}  →  {_mask_ip(provider.public_ip())}")
    print(f"  SSH 端口字段: {ssh_field}  →  {provider.ssh_port()}")

    templates = provider.available_os()
    print(f"\ngetAvailableOS 模板数: {len(templates)}（前 8 个）")
    for t in templates[:8]:
        print(f"  - {t}")
    print(f"\n选中 Ubuntu 模板: {provider.pick_ubuntu(templates)}")

    print("\n[✓] 只读校验完成。若以上字段均命中，reinstall_os/public_ip/ssh_port 可投产；")
    print("    仅 reinstallOS 的 rootpassword 字段需首次真部署（或废机）再确认。")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="PanAI-FreeVPN 远程节点部署编排")
    ap.add_argument("--provider", required=True, choices=providers.available())
    ap.add_argument("--node-code", default="", help="如 USA-LAX-A1（部署必填；--probe 不需要）")
    ap.add_argument("--label", default="", help="如 美国 洛杉矶")
    ap.add_argument("--country", default="", help="ISO-3166 alpha-2，如 US")
    ap.add_argument("--sni", default="www.apple.com", help="Reality 伪装域名(443 可达)")
    ap.add_argument("--port", type=int, default=443)
    ap.add_argument("--socks", type=int, default=None, help="可选：本机专用 socks 入站端口")
    ap.add_argument("--http", type=int, default=None, help="可选：本机专用 http 入站端口")
    ap.add_argument("--veid", default=None)
    ap.add_argument("--api-key", default=None)
    ap.add_argument("--creds", default=None, help="凭据 json 文件路径")
    ap.add_argument("--deploy-script", default=str(DEFAULT_DEPLOY_SCRIPT))
    ap.add_argument("--out-dir", default=str(HERE.parent / ".runtime"), help="节点 payload 输出目录")
    ap.add_argument("--register", action="store_true", help="部署后调用 register-node.py 登记到本机 Xray")
    ap.add_argument("--dry-run", action="store_true", help="离线演练：不触网、不动机器，只打印计划")
    ap.add_argument("--probe", action="store_true",
                    help="只读探针：仅调 getServiceInfo+getAvailableOS 校验字段名，绝不重装")
    args = ap.parse_args()

    if args.probe:
        return probe(args)

    if not args.node_code:
        raise SystemExit("部署需要 --node-code（如 USA-LAX-A1）")
    code = args.node_code.upper()
    if not NODE_CODE_RE.match(code):
        raise SystemExit("节点代码格式错误，应为 USA-LAX-A1")

    script_path = Path(args.deploy_script)
    if not script_path.is_file():
        raise SystemExit(f"找不到部署脚本：{script_path}")
    script_text = script_path.read_text(encoding="utf-8")
    env = {"NODE_LABEL": code, "SNI": args.sni, "PORT": str(args.port)}

    if args.dry_run:
        print("=== 离线演练（dry-run）===")
        print(f"供应商      : {args.provider}（can_create={providers._REGISTRY[args.provider].can_create}）")
        print(f"节点代码    : {code}  标签: {args.label or '(无)'}  国家: {args.country or '(无)'}")
        print(f"部署脚本    : {script_path}（{len(script_text)} 字节）")
        print(f"远程环境    : {env}")
        print(("计划步骤    : 使用已重装的主机，核验 SSH 身份后部署" if args.provider == "kuroit" else
               "计划步骤    : 1) API 重装 Ubuntu  2) 等 SSH:22  3) 推脚本并 root 执行  ") +
              "4) 抓 vless://  5) 写 payload" + ("  6) register-node" if args.register else ""))
        if args.provider == "kiwivm":
            print(f"\n提示：KiwiVM 不支持 API 开机。优惠购买（推广链接，折扣以结账页为准）\n  {providers.BANDWAGON_AFFILIATE_URL}")
        return 0

    creds = resolve_creds(args)
    provider = providers.get_provider(args.provider, **creds)

    if os.path.lexists(Path(args.out_dir) / f"{code}.node.json"):
        raise SystemExit("节点已有部署记录，请人工核对目标。")
    if args.provider == "kuroit":
        root_pwd = provider.root_password()
    else:
        template = provider.pick_ubuntu()
        root_pwd = provider.reinstall_os(template)
    ip = provider.public_ip()
    port = provider.ssh_port()
    print("[✓] 正在等待 SSH 就绪…")
    if not provider.wait_ssh_ready(timeout=900):
        raise SystemExit("等待 SSH 超时（重装可能未完成）")
    print(f"[✓] SSH 就绪，推送并执行部署脚本…")
    output = ssh_deploy(ip=ip, port=port, password=root_pwd, script_text=script_text, env=env)
    vless = extract_vless(output)
    print(f"[✓] 节点已起，vless:// 已捕获（勿提交公开仓库）")

    out_path = write_node_payload(
        node_code=code, label=args.label, country=args.country, ip=ip, vless=vless,
        socks=args.socks, http=args.http, out_dir=Path(args.out_dir),
    )
    print(f"[✓] 节点 payload: {out_path}")

    if args.register:
        reg = HERE / "register-node.py"
        print(f"[*] 登记到本机 Xray（register-node.py）…")
        subprocess.run([sys.executable, str(reg), str(out_path)], check=True)
    print("PANAI_DEPLOY_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
