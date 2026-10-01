#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# PanAI-FreeVPN — Xray 路由判读(托盘与切换脚本共用)
# Copyright (C) 2021 PanAI
"""自动入口的流量到底走谁 —— 这件事只能有一份实现。

## 为什么抽出来

这套判读原本只写在 tray.py 里。switch-node.py 做同一件事,却用的是
"``xray api bo`` 退出码为 0 就算切成功"。结果是:

  * 托盘(有判读)  → 诚实地说"已被钉在 USA-LAX-A2,改 balancer 不会动出口"
  * 切换脚本(无)  → 照样打印 "active node: AUTO (热切换,未重启)"

**同一件事两份实现,修了一份。** 而托盘的重启回落路径恰恰调用的是切换
脚本,于是用户点完菜单看到"切换成功",出口纹丝不动。分叉不会报错,
只会让其中一条悄悄说谎。

## Xray 路由的关键语义:首条命中即生效

一旦有一条**无条件**规则把 socks-auto 直接钉到某个 outboundTag,
balancer 就再也收不到这股流量 —— 它身上的 override 是个管不到任何
东西的残留。2026-09-08 托盘"当前节点"与出口 IP 不符就是这么来的:
把残留当成了权威。override 只有在流量真能走到 balancer 时才算数。
"""

# 自动入口(10808/10809)的 inboundTag。
AUTO_INBOUNDS = {"socks-auto", "http-auto"}

# 带这些键的规则只命中一小撮流量,不能代表"新连接总体会走谁"。
_NARROWING = ("ip", "domain", "protocol", "port", "sourcePort",
              "source", "user", "attrs")

# 这两类条件命中的流量**永远**必须直连:私有地址与本机域名走代理
# 等于把局域网访问送去几千公里外,轻则不通重则绕一圈回来。
_MUST_DIRECT = {"geoip:private", "domain:localhost"}

NEVER_REWRITE = ("direct", "block")


def _rule_tags(rule):
    tags = rule.get("inboundTag") or []
    return {tags} if isinstance(tags, str) else set(tags)


def auto_inbound_route(config):
    """自动入口的流量,按 routing 实际会交给谁。

    回 ("outbound", 出站标签) / ("balancer", balancer标签) / (None, None)。
    **必须按规则顺序问**,并且在遇到第一条无条件命中的规则时就停 ——
    那才是 Xray 真正会用的那条。
    """
    for rule in (config.get("routing") or {}).get("rules") or []:
        if not (AUTO_INBOUNDS & _rule_tags(rule)):
            continue
        if any(rule.get(k) for k in _NARROWING):
            continue                      # 只管一小撮,不代表总体走向
        if rule.get("outboundTag"):
            return "outbound", rule["outboundTag"]
        if rule.get("balancerTag"):
            return "balancer", rule["balancerTag"]
    return None, None


def auto_pinned_to(config):
    """自动入口被钉死在哪个出站上?没被钉住回 ""。

    被钉住时 balancer 收不到这股流量,``xray api bo`` 改的是一个管不到
    任何东西的残留 —— **它照样返回 0**,所以退出码不能当判据。
    """
    kind, target = auto_inbound_route(config)
    return str(target) if kind == "outbound" else ""


def has_balancer(config, tag="auto"):
    return any((b or {}).get("tag") == tag
               for b in (config.get("routing") or {}).get("balancers") or [])


def restore_auto_balancer(config, tag="auto"):
    """把自动入口从"钉死在某出站"改回"交给 balancer"。**原地修改 config。**

    回 True 表示确实改了。这是解开死锁的唯一出口:被钉住之后,
    热切换会说"改 balancer 没用",而切换脚本又以"需要 balancer 支持"
    为由拒绝执行 —— 两条路都堵死,节点就永远卡在那一台上。
    """
    if not has_balancer(config, tag):
        return False
    changed = False
    for rule in (config.get("routing") or {}).get("rules") or []:
        if not (AUTO_INBOUNDS & _rule_tags(rule)):
            continue
        if any(rule.get(k) for k in _NARROWING):
            continue                      # 窄规则各有用途,不碰
        if rule.get("outboundTag") in NEVER_REWRITE:
            continue                      # direct/block 永不改写
        if rule.get("outboundTag"):
            rule.pop("outboundTag", None)
            rule["balancerTag"] = tag
            changed = True
    return changed


def must_stay_direct(rule):
    """这条规则命中的是私有地址/本机域名吗?是就必须直连。

    **按条件判,不按当前值判。** 原实现只跳过"当前已经是 direct/block"的
    规则,于是一旦某次改写把 geoip:private 指到了节点上,之后每一次切换
    都会把它当成普通代理规则继续跟着改 —— 错误自我延续,局域网流量
    从此一直在隧道里跑,而且没有任何东西会报错。
    """
    for key in ("ip", "domain"):
        values = rule.get(key) or []
        if isinstance(values, str):
            values = [values]
        if any(v in _MUST_DIRECT for v in values):
            return True
    return False


def repair_direct_rules(config):
    """把被改坏的私有地址/本机域名规则拉回 direct。回修好几条。"""
    fixed = 0
    for rule in (config.get("routing") or {}).get("rules") or []:
        if must_stay_direct(rule) and rule.get("outboundTag") not in NEVER_REWRITE:
            rule.pop("balancerTag", None)
            rule["outboundTag"] = "direct"
            fixed += 1
    return fixed


def ensure_internal_routes(config, office_dns="192.168.1.1"):
    """在所有自动/固定入口之前保护私网及内部域名，并保留公网选路。"""
    direct = next((o for o in config.get("outbounds", [])
                   if o.get("tag") == "direct" and o.get("protocol") == "freedom"), None)
    if direct is None:
        raise ValueError("缺少 direct freedom 出站，拒绝改写内网路由")
    private = {"type": "field", "ip": ["geoip:private", "127.0.0.0/8",
               "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"],
               "outboundTag": "direct"}
    internal = {"type": "field", "domain": ["domain:in.arch-gpt.com",
                "domain:localhost", "regexp:.*\\.local$"], "outboundTag": "direct"}
    rules = config.setdefault("routing", {}).setdefault("rules", [])
    config["routing"]["rules"] = [private, internal] + [
        r for r in rules if r != private and r != internal]
    dns = config.setdefault("dns", {})
    servers = dns.get("servers") or ["localhost"]
    office = {"address": office_dns, "domains": ["domain:in.arch-gpt.com"],
              "skipFallback": True}
    dns["servers"] = [office] + [s for s in servers if s != office]
    direct.setdefault("settings", {})["domainStrategy"] = "UseIPv4"
