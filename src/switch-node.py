#!/usr/bin/env python3
"""切换本机 Xray 的默认出口节点。

命名约定:outbound tag 即规范节点码(USA-LAX-A1 等),专用入口为 socks-<节点码>/http-<节点码>。
不使用 proxy-la / proxy-la2 这类缩写——历史上正是它们互相串味,导致切换后流量仍落在旧节点。

规则改写三条铁律:
  1. outboundTag 为 direct/block 的规则永不改写(私有地址、本地域名必须保持直连);
  2. 入口只属于某一节点专用口的规则,钉死到该节点,与当前选择无关;
  3. 其余走代理的规则,跟随本次选定节点。
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

CONFIG_PATH = os.environ.get("XRAY_CONFIG_PATH", "/etc/xray-client/config.json")
APP_DIR = Path(__file__).resolve().parent
REGISTRY_PATH = APP_DIR / "nodes.json"
# 内置节点(未登记在 nodes.json 中的两个原始节点)
BUILTIN_NODES = ("USA-LAX-A1", "NLD-AMS-A1")
NEVER_REWRITE = ("direct", "block")


def load_node_codes():
    codes = list(BUILTIN_NODES)
    try:
        data = json.loads(REGISTRY_PATH.read_text(encoding="utf-8"))
    except Exception:
        data = {}
    for code in (data.get("nodes") or {}):
        code = code.upper()
        if code not in codes:
            codes.append(code)
    return codes


def dedicated_tags(code):
    return (f"socks-{code}", f"http-{code}")


XRAY_BIN = "/usr/local/bin/xray"
XRAY_API = os.environ.get("XRAY_API", "127.0.0.1:10855")
BALANCER_TAG = "auto"


def hot_switch(code):
    """运行时改选出口:不重启进程、不中断已有连接。

    依赖配置里的 api(含 RoutingService)与 routing.balancers。未启用则返回 False,
    由调用方回落到"改配置 + 重启"的老路径。
    code 为 "AUTO" 时撤销覆盖,回到 leastPing 自动选路。
    """
    args = [XRAY_BIN, "api", "bo", f"-s={XRAY_API}", f"-b={BALANCER_TAG}"]
    args += ["-r"] if code == "AUTO" else [code]
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=10)
    except Exception:
        return False
    return r.returncode == 0


def main():
    codes = load_node_codes()
    if len(sys.argv) != 2 or (sys.argv[1].upper() not in codes and sys.argv[1].upper() != "AUTO"):
        raise SystemExit(f"usage: switch-node.py <{' | '.join(codes)} | AUTO>")
    selected = sys.argv[1].upper()

    # 优先热切换:成功即返回,全程零断流
    if hot_switch(selected):
        print(f"active node: {selected} (热切换,未重启)")
        return

    if selected == "AUTO":
        raise SystemExit("AUTO 需要内核 balancer 支持,但运行时 API 不可用;"
                         "请先执行 local_balancer_setup.py --apply 启用")

    pinned_by_tag = {tag: code for code in codes for tag in dedicated_tags(code)}
    node_tags = set(codes)

    with open(CONFIG_PATH, "r", encoding="utf-8") as f:
        config = json.load(f)

    defined = {o.get("tag") for o in config.get("outbounds", [])}
    if selected not in defined:
        raise SystemExit(f"配置中没有名为 {selected} 的 outbound;已定义:{sorted(defined)}")

    for rule in config.get("routing", {}).get("rules", []):
        current = rule.get("outboundTag")
        if current in NEVER_REWRITE:
            continue                                        # 铁律 1
        tags = list(rule.get("inboundTag") or [])
        pinned = sorted({pinned_by_tag[t] for t in tags if t in pinned_by_tag})
        if len(pinned) == 1:
            rule["outboundTag"] = pinned[0]                  # 铁律 2
        elif len(pinned) > 1:
            continue                                        # 多节点专用口混合:非切换语义,保持原样
        elif current in node_tags:
            rule["outboundTag"] = selected                   # 铁律 3

    st = os.stat(CONFIG_PATH)
    shutil.copy2(CONFIG_PATH, f"{CONFIG_PATH}.bak-{time.strftime('%Y%m%d-%H%M%S')}")

    config_dir = os.path.dirname(CONFIG_PATH)
    fd, tmp_path = tempfile.mkstemp(prefix=".config.", suffix=".json", dir=config_dir)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(config, f, ensure_ascii=False, indent=2)
            f.write("\n")
        os.chown(tmp_path, st.st_uid, st.st_gid)
        os.chmod(tmp_path, st.st_mode & 0o777)
        os.replace(tmp_path, CONFIG_PATH)
    finally:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)

    if CONFIG_PATH == "/etc/xray-client/config.json":
        subprocess.run(["systemctl", "restart", "xray-client"], check=True)
    print(f"active node: {selected}")


if __name__ == "__main__":
    main()
