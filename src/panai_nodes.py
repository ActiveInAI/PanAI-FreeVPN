#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2021 PanAI
"""本机节点清单的**唯一**推导实现。托盘与诊断脚本共用。

为什么要有这个模块:同一台机器上曾经并存三份写死的清单,各自过期到不同年代 ——

    tray.py 内置              三台(停在 2026-08 之前)
    tray.py OUTBOUND_TO_NODE  四台(和上面那份都对不上)
    vpn-diagnose.py 内置      两台,且 IP 是 RFC 5737 文档地址

于是三个工具对"这台机器有哪些节点"给出三个不同答案。2026-09-17 加
USA-IAD-A1 时,面板、订阅、内核、nft 里它都好好的,唯独这三处都没有它。

清单只能有一处推导,而推导的依据是 /etc/xray-client/config.json:
托盘和诊断都是在驱动/检查本机客户端,配置里没有的节点它们管不着,
有的则必定有对应端口。清单与端口同源,不会出现"清单里有、端口对不上"
这种只能靠人核对的状态。

副作用是好的:这里不再出现任何真实 IP,仓库版与已安装版可以逐字节一致,
不必再为发布单独脱敏一份(vpn-diagnose.py 此前正是这么分叉的)。
"""
import json
import re
import sys
import os
import stat
from pathlib import Path

CLIENT_CONFIG = Path("/etc/xray-client/config.json")


def public_config(data):
    """只导出节点发现需要的字段；认证和传输密钥永不进入用户可读副本。"""
    return {"inbounds": [{k: ib[k] for k in ("tag", "port") if k in ib}
                         for ib in data.get("inbounds", [])],
            "outbounds": [{"tag": ob.get("tag"), "protocol": ob.get("protocol"),
                           "settings": {"vnext": [{k: v[k] for k in ("address", "port") if k in v}
                                                  for v in ob.get("settings", {}).get("vnext", [])]}}
                          for ob in data.get("outbounds", [])]}
NODE_CODE_RE = re.compile(r"^[A-Z]{3}-[A-Z0-9]{3}-A[0-9]+$")

# 只作显示名与归属地。清单本身不依赖它们 —— 认不出的代码原样显示,
# 不会因为少一条映射就少一台节点。
CITY_LABELS = {
    "LAX": "美国 洛杉矶",
    "AMS": "荷兰 阿姆斯特丹",
    "AKL": "新西兰 奥克兰",
    "IAD": "美国 阿什本",
}
# ISO 3166 alpha-3 → alpha-2。诊断脚本拿它和 ip-api 回报的 countryCode 比对,
# 而那边给的是两位码。原来的回落是 code.split("-")[0],得到 "USA"/"NZL" 三位,
# 与两位码永远不相等 —— 归属地核对会对每一台都报不符。
COUNTRY_ALPHA2 = {"USA": "US", "NLD": "NL", "NZL": "NZ", "JPN": "JP",
                  "SGP": "SG", "GBR": "GB", "DEU": "DE", "HKG": "HK",
                  "KOR": "KR", "CAN": "CA", "AUS": "AU", "FRA": "FR"}


def label_for_code(code):
    parts = code.split("-")
    if len(parts) >= 2 and parts[1] in CITY_LABELS:
        return CITY_LABELS[parts[1]]
    return code


def country_for_code(code):
    """两位国家码;认不出就返回 None,由调用方决定怎么处理。

    绝不返回三位码充数 —— 那会让"归属地不符"这个判据永远为真。
    """
    return COUNTRY_ALPHA2.get(code.split("-", 1)[0])


def nodes_from_client_config(path=None):
    """从本机 xray-client 配置推导节点清单。读不到就抛,由调用方显式处理。"""
    # 默认值在调用时取,不写成 path=CLIENT_CONFIG。默认参数在 def 那一刻求值,
    # 之后再改 CLIENT_CONFIG 也没用 —— 常量看着能改,实际改不动。
    path = Path(path) if path else CLIENT_CONFIG
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except PermissionError:
        if path != CLIENT_CONFIG:
            raise
        public = path.with_name("public-config.json")
        st = public.lstat()
        if st.st_uid != 0 or st.st_mode & 0o022 or not stat.S_ISREG(st.st_mode):
            raise PermissionError("节点公开元数据必须是 root 所有且不可由普通用户改写")
        data = json.loads(public.read_text(encoding="utf-8"))

    # 入站 tag 大小写不统一:register-node.py 生成 socks-usa-iad-a1,
    # 早先手工写的是 socks-USA-LAX-A1。一律按小写匹配,否则其中一半
    # 取不到端口、整台从清单里消失,而配置里明明有它们。
    ports = {}
    for ib in data.get("inbounds") or []:
        tag = str(ib.get("tag") or "").lower()
        if tag and ib.get("port"):
            ports[tag] = int(ib["port"])

    nodes = {}
    for ob in data.get("outbounds") or []:
        if ob.get("protocol") != "vless":
            continue
        code = str(ob.get("tag") or "").upper()
        if not NODE_CODE_RE.match(code):
            continue
        socks = ports.get("socks-" + code.lower())
        if not socks:
            continue        # 没有专用口就驱动不了,不摆一个点了没反应的条目
        vnext = ((ob.get("settings") or {}).get("vnext") or [{}])[0]
        nodes[code] = {
            "label": label_for_code(code),
            "country": country_for_code(code),
            "ip": vnext.get("address") or "",
            "socks": socks,
            "http": ports.get("http-" + code.lower()),
            "remote_port": vnext.get("port"),
            "outbound": code,
            "enabled": True,
            "note": "",
        }
    return nodes


def load_nodes(registry_path=None, config_path=None):
    """推导清单 + 套用显示覆盖。读不到配置时返回空并吼一声。

    registry(nodes.json)只能改 label/note/enabled —— 它不再决定有哪些节点,
    也不再提供 ip/端口。留着是为了不丢已有的自定义名称。
    """
    try:
        nodes = nodes_from_client_config(config_path)
    except Exception as exc:
        # 这个文件曾被设成 600 root-only(2026-08 那次"托盘一直显示旧账号")。
        # 静默吞掉会让界面显示空清单 —— 看起来像"没有节点",真相是"读不到"。
        # 两者含义相反,必须分得开。
        cfg = Path(config_path) if config_path else CLIENT_CONFIG
        print(f"[panai_nodes] 读取 {cfg} 失败,节点清单为空:"
              f"{type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
        return {}
    if registry_path is None:
        return nodes
    try:
        data = json.loads(Path(registry_path).read_text(encoding="utf-8"))
    except Exception:
        data = {}
    for code, over in (data.get("nodes") or {}).items():
        code = str(code).upper()
        if code not in nodes or not isinstance(over, dict):
            continue
        for key in ("label", "note", "enabled"):
            if key in over:
                nodes[code][key] = over[key]
    return nodes
