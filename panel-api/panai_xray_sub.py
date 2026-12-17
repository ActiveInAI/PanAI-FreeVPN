#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# PanAI-FreeVPN — Xray 完整配置订阅(observatory + leastPing 自动选路)
# Copyright (C) 2021 PanAI
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, either version 3 of the License, or (at your option) any
# later version. See <https://www.gnu.org/licenses/agpl-3.0.html>.
"""为每个用户生成一份完整 Xray 配置,让客户端内核自行在多节点间自动选路。

路线约束:节点使用 VLESS + ML-KEM-768 后量子加密(encryption=mlkem768x25519plus...),
只有 Xray 内核支持该参数 —— 因此不生成 Clash/sing-box 格式(sing-box 的 VLESS
outbound 根本没有 encryption 字段,mihomo 虽支持但不在本项目路线内)。

自动切换机制:
    observatory 周期性探测各出口延迟 → routing.balancers 以 leastPing 选路。
    节点失效或变慢时,客户端内核自动改走下一个,无需人工、无需换订阅。

已规避的已知陷阱:
    observatory 探测需解析域名 → 若 DNS 请求也走 balancer,则 balancer 等 observatory、
    observatory 等 DNS,形成死锁。故把 DNS 服务器 IP 放在路由规则最前面直连。
"""
import ipaddress
import os
import subprocess
from pathlib import Path
import json
from panai_transport import client_stream, delivery_paths

PROBE_URL = "https://www.gstatic.com/generate_204"
PROBE_INTERVAL = "5m"
BALANCER_TAG = "auto"
# 规避 observatory/balancer/DNS 死锁:这些 DNS 服务器一律直连
DNS_SERVERS = ["223.5.5.5", "114.114.114.114", "1.1.1.1",
               "8.8.8.8", "9.9.9.9", "223.6.6.6", "114.114.115.115"]
SOCKS_PORT = 10808
HTTP_PORT = 10809
# 必须直连的自家域名 —— 只有内网专用子域 in.arch-gpt.com(files.in / office.in / …)。
# 这些名字只在办公网 H3C(192.168.1.1)与 VPN 用户的 VM220 dnsmasq 里有记录,
# 经海外节点出去必然解析失败,所以要直连并交给本机系统 DNS 解析(见 LOCAL_DNS)。
#
# 2026-09-25 用户定命名规范:内外不再同名,公网 @/www/edge/office/ai/design/api/help
# **不得**设直连。此前这里是整域 domain:arch-gpt.com —— 那是 09-23 为绕开"节点间互丢
# 443"加的;该问题已由 LAX/IAD 的 nginx stream 按"来源:SNI"放行兄弟节点解决
# (09-24 四个出口 × 五个子域名 × 两入口实测 200),整域直连不再需要。
DIRECT_DOMAINS = ["domain:in.arch-gpt.com"]
# Xray 的 "localhost" DNS = 操作系统解析器。内网子域若需要由 Xray 解析,只走它,
# 不送给公网 DNS(公网上没有这些记录,还会把内网名泄露给外部解析器)。
LOCAL_DNS = {"address": "localhost", "domains": list(DIRECT_DOMAINS)}


def outbound_for(uid: str, node: dict) -> dict:
    """单个 VLESS + REALITY + 后量子加密出口。tag 即规范节点码。"""
    outbound = {
        "tag": node["code"],
        "protocol": "vless",
        "settings": {
            "vnext": [{
                "address": node["address"],
                "port": int(node["port"]),
                "users": [{
                    "id": uid,
                    "encryption": node["encryption"],   # ML-KEM-768 后量子参数
                }],
            }]
        },
        "streamSettings": {
            "network": "tcp",
            "security": "reality",
            "realitySettings": {
                "serverName": node["sni"],
                "fingerprint": node.get("fp", "chrome"),
                "publicKey": node["pbk"],
                "shortId": node["sid"],
            },
        },
    }
    stream = client_stream(node)
    if stream is not None:
        outbound['streamSettings'] = stream
    return outbound


def _node_ips(nodes: list) -> list[str]:
    """返回可用于 Xray IP 路由规则的节点端点，忽略域名与无效值。"""
    out = set()
    for node in nodes:
        try:
            out.add(str(ipaddress.ip_address(node.get("address", ""))))
        except ValueError:
            continue
    return sorted(out)


def xray_config_for(uid: str, name: str, ordered_nodes: list) -> str:
    nodes = [n for n in ordered_nodes if n.get("encryption")]
    if not nodes:
        return ""
    paths = delivery_paths(nodes)
    tags = [n["code"] for n in paths]
    fallback = paths[len(nodes):]
    node_ips = _node_ips(nodes)
    route_rules = [
        # ① 死锁规避:DNS 直连,绝不经过 balancer
        {"type": "field", "ip": DNS_SERVERS, "outboundTag": "direct"},
        {"type": "field", "port": 53, "outboundTag": "direct"},
    ]
    # 自家域名直连,放在节点 IP 规则之前:域名规则不需要先解析
    route_rules.append({"type": "field", "domain": list(DIRECT_DOMAINS), "outboundTag": "direct"})
    if node_ips:
        # 节点端点不能再被已有代理转送到另一节点，否则会形成二次代理。
        route_rules.append({"type": "field", "ip": node_ips, "outboundTag": "direct"})
    route_rules.extend([
        # ② 私有地址直连
        {"type": "field", "ip": ["geoip:private"], "outboundTag": "direct"},
        # ③ 国内直连
        {"type": "field", "ip": ["geoip:cn"], "outboundTag": "direct"},
        {"type": "field", "domain": ["geosite:cn"], "outboundTag": "direct"},
        # ④ 其余交给 balancer 自动选最快的活节点
        {"type": "field", "network": "tcp,udp", "balancerTag": BALANCER_TAG},
    ])

    config = {
        "remarks": "PanAI-FreeVPN-Auto",
        "log": {"loglevel": "warning"},
        "dns": {"servers": [dict(LOCAL_DNS)] + list(DNS_SERVERS)},
        "inbounds": [
            {"tag": "socks-in", "protocol": "socks", "listen": "127.0.0.1",
             "port": SOCKS_PORT, "settings": {"udp": True}},
            {"tag": "http-in", "protocol": "http", "listen": "127.0.0.1",
             "port": HTTP_PORT, "settings": {}},
        ],
        "outbounds": [outbound_for(uid, n) for n in paths] + [
            {"tag": "direct", "protocol": "freedom", "settings": {}},
            {"tag": "block", "protocol": "blackhole", "settings": {}},
        ],
        "observatory": {
            "subjectSelector": tags,          # 逐个列出,节点码之间无公共前缀
            "probeUrl": PROBE_URL,
            "probeInterval": "30s" if fallback else PROBE_INTERVAL,
            "enableConcurrency": True,
        },
        "routing": {
            "domainStrategy": "IPIfNonMatch",
            "balancers": [{
                "tag": BALANCER_TAG,
                "selector": tags,
                **({"fallbackTag": fallback[0]["code"]} if fallback else {}),
                "strategy": {"type": "leastPing"},
            }],
            "rules": route_rules,
        },
        "stats": {},
    }
    policy = Path('/etc/panai-panel/vision-ports.json')
    if os.path.lexists(policy):
        if policy.resolve()!=policy or policy.stat().st_uid or policy.stat().st_mode & 0o022:
            raise RuntimeError('unsafe Vision policy')
        ports = json.loads(policy.read_bytes())
        request = json.dumps(dict(source=config,ports=ports)).encode()
        return subprocess.run(['/usr/local/libexec/panai-transport','profile'],input=request,
                              capture_output=True,timeout=10,check=True).stdout.decode()
    return json.dumps(config, ensure_ascii=False, indent=2) + "\n"
