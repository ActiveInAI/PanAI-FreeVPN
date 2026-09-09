#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2021 PanAI
"""Shared node-placement policy for PanAI-FreeVPN panel jobs."""

import logging

log = logging.getLogger(__name__)


def all_nodes(cfg):
    """全部节点。只认 cfg['nodes'],缺失或为空时**拒绝回落到单节点**。

    2026-09-08 移除了对遗留 cfg['node'] 的回落。那个字段与 nodes[0] 是同一台
    A1(address/pbk/sid/sni 全同),但 encryption 串长期发散;而
    encryption_sentinel 只遍历 all_nodes() 的结果,恰恰看不见它 ——
    于是"漂移哨兵"守不住这个会漂移的字段。一旦 nodes 变空,旧代码会静默降级
    成单节点、并用那串错的 encryption 生成订阅,而链接肉眼看不出差别。

    宁可返回空列表让调用方显式失败(订阅为空是看得见的),
    也不要悄悄降级成一台、还发错密钥。
    """
    nodes = cfg.get("nodes")
    if nodes:
        return nodes
    log.error("config 缺少 nodes —— 拒绝回落到遗留单节点 cfg['node']")
    return []


def is_enabled(meta):
    return bool(meta.get("enable", True)) and not bool(meta.get("quota_disabled"))


def is_limited(meta):
    try:
        return float(meta.get("usage_limit_GB") or 0) > 0
    except (TypeError, ValueError):
        return False


def allowed_codes(meta):
    """用户侧节点白名单(roster 的 nodes 字段);未设置返回 None = 不限制。"""
    codes = meta.get("nodes")
    if not codes:
        return None
    return {str(c).upper() for c in codes if str(c).strip()}


def blocked_codes(meta):
    """因配额用尽被临时封锁的节点(系统自动维护,月度重置清空)。"""
    return {str(c).upper() for c in (meta.get("nodes_blocked") or []) if str(c).strip()}


def _restrict(nodes, meta):
    """先按管理员白名单过滤,再剔除配额用尽的节点。

    白名单命中为空时返回空列表(宁可无节点,也不越权放行);
    配额封锁则只做剔除,不会因此放行本不允许的节点。
    """
    codes = allowed_codes(meta)
    if codes is not None:
        nodes = [n for n in nodes if str(node_code(n)).upper() in codes]
    blocked = blocked_codes(meta)
    if blocked:
        nodes = [n for n in nodes if str(node_code(n)).upper() not in blocked]
    return nodes


def nodes_for_user(cfg, meta, include_disabled=False):
    """Return nodes on which a roster user is allowed to exist.

    ``roster_scope=all`` accepts the full roster. ``unlimited`` accepts only
    accounts without a traffic quota. Missing scope keeps backward-compatible
    full-roster behavior.
    """
    if not include_disabled and not is_enabled(meta):
        return []
    nodes = all_nodes(cfg)
    if allowed_codes(meta) is not None:
        return _restrict(nodes, meta)      # 显式白名单压过节点侧作用域
    if is_limited(meta):
        nodes = [node for node in nodes if node.get("roster_scope", "all") == "all"]
    return _restrict(nodes, meta)          # 无白名单也要剔除配额封锁的节点


def nodes_for_subscription(cfg, meta, include_disabled=False):
    """Return nodes published in a user's subscription.

    Publication is deliberately separate from server-side admission so a node
    can be withdrawn from refreshed subscriptions without dropping an already
    established connection.
    """
    if not include_disabled and not is_enabled(meta):
        return []
    nodes = all_nodes(cfg)
    if allowed_codes(meta) is not None:
        return _restrict(nodes, meta)      # 显式白名单压过节点侧作用域
    if is_limited(meta):
        nodes = [
            node for node in nodes
            if node.get("subscription_scope", node.get("roster_scope", "all")) == "all"
        ]
    return _restrict(nodes, meta)          # 无白名单也要剔除配额封锁的节点


def node_code(node):
    return node.get("code") or node.get("label") or node.get("address") or "node"


def is_local(node):
    return bool(node.get("local"))
