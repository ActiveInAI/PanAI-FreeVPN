#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2021 PanAI
"""账号在 Xray 侧的标识(email 字段)与 uuid 的互转。

## 为什么要有这个模块

节点长期把 **UUID 存进 email 字段**,而 UUID 就是 VLESS 凭据本体 ——
access.log 每一行都带着它,日志外泄即账号外泄。2026-09-09 起改用账号名
(如 ``开发专用-007``)作为 email。

email 是 Xray 的统计主键:``user>>><email>>>traffic>>>uplink``,
``xray api statsonlineiplist -email <email>`` 也按它查。也就是说
**计量、配额、并发封号三件事全都从这里取数**。改它牵动五处代码,
所以互转只在这一个模块里实现 —— 五份各自为政的实现迟早分叉,
而分叉出来的差异不会报错,只会让某一处静默算错。

## 迁移期必须两种都认

节点上的 email 不是一瞬间全部换掉的(229 个账号 × 4 台,逐台热改)。
迁移窗口内两种形态并存,任何只认一种的读取方都会把另一种算成
"这个账号没有流量" —— 空结果被当成零,本项目最爱栽的那个跟头。
所以 :func:`uuid_for` 两种都认,认不出来时返回 None 让调用方显式处理,
**绝不返回一个看似合理的默认值**。
"""

import hashlib
import re


def audit_ref(uid):
    return 'pa1_' + hashlib.sha256(uid.encode()).hexdigest()

UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}"
                     r"-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
# email 会原样出现在 `user>>><email>>>traffic` 这个统计键里,也会被
# shlex 传给 xray api。带这些字符的名字会把键或命令拆坏。
UNSAFE = re.compile(r"[\s\"'\\<>]|>>>")


def future_no_record(meta, cfg):
    """Exact-account prospective exclusion; existing group retention is unchanged."""
    return (meta or {}).get('name', '') in (cfg or {}).get('no_record_names', [])


def is_uuid(s):
    return bool(UUID_RE.match(str(s or "")))


def safe_alias(name):
    """名字能不能当 email 用。不能就返回 None,由调用方回落到 uuid。"""
    n = str(name or "").strip()
    if not n or UNSAFE.search(n) or is_uuid(n):
        return None
    return n


def email_for(uuid, meta):
    """该账号在节点上应当使用的 email。

    名字不可用时回落到 uuid —— 宁可这一个账号继续用旧形态,
    也不要写进一个会把统计键拆坏的值。
    """
    override=(meta or {}).get('node_email_alias')
    if override is not None:
        if not isinstance(override,str) or len(override)>80 or safe_alias(override)!=override:
            raise ValueError('invalid canonical forwarding alias')
        return override
    return safe_alias((meta or {}).get("name")) or uuid


def build_index(roster):
    """{email 或 name 或 uuid: uuid}。迁移期两种形态都要能查到。"""
    idx = {}
    for uuid, meta in (roster or {}).items():
        idx[uuid] = uuid
        alias = safe_alias((meta or {}).get("name"))
        if alias:
            idx[alias] = uuid
        if (meta or {}).get('node_email_alias') is not None:
            idx[email_for(uuid,meta)] = uuid
    return idx


def uuid_for(email, index):
    """把节点回报的 email 映射回 uuid。认不出来返回 None。

    返回 None 时调用方必须当成"这条记录归属不明"显式处理,
    不要静默丢弃 —— 丢掉的是某个人的流量或在线记录。
    """
    if email is None:
        return None
    return (index or {}).get(str(email))
