#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# PanAI-FreeVPN — 内核视图:把 Xray 的配置面变成四台节点的实时可验证事实
# Copyright (C) 2021 PanAI
"""对标 xtls.github.io 的配置文档,但反过来做:

文档讲的是"某个字段可以怎么写";这里回答的是"在册节点此刻究竟怎么写的、
是否真的生效、各节点是否独立"。三件文档做不到的事:

1. 逐台比较后量子与 REALITY 指纹，区分节点内共用与跨节点复用。
2. 入站、传输、嗅探、策略、路由逐项落到真实取值,与运行中的进程同源。
3. 计量直接取自内核 StatsService,不经任何中间账本。

安全约束:VLESS decryption 与 REALITY privateKey 都含服务端私钥,
只出指纹(SHA-256 前 12 位),原值永不离开节点。
shortIds / serverNames / 公钥本来就写在客户端订阅里,不属机密,照实显示。
"""
import concurrent.futures
from pathlib import Path
import stat
import json
import subprocess
import threading
import time

CFG = {}
_CACHE = {"data": None, "at": 0.0}
_LOCK = threading.Lock()
_REFRESH_LOCK = threading.Lock()
TTL = 60.0

# 在节点上就地执行:只回一行 JSON,私钥与种子在源头就已换成指纹。
PROBE = r'''
import hashlib, json, subprocess, time

def fp(v):
    if not v:
        return None
    return "sha256:" + hashlib.sha256(str(v).encode()).hexdigest()[:12]

def run(*a):
    try:
        r = subprocess.run(a, capture_output=True, text=True, timeout=12)
        return r.stdout if r.returncode == 0 else ""
    except Exception:
        return ""

out = {"ok": True}
try:
    c = json.load(open("/usr/local/etc/xray/config.json"))
except Exception as e:
    print(json.dumps({"ok": False, "error": "读取配置失败: %s" % e}))
    raise SystemExit

out["version"] = (run("/usr/local/bin/xray", "version").splitlines() or [""])[0]
started = run("systemctl", "show", "xray", "-p", "ActiveEnterTimestamp", "--value").strip()
out["started"] = started
out["active"] = run("systemctl", "is-active", "xray").strip()

log = c.get("log") or {}
out["log"] = {"loglevel": log.get("loglevel"), "access": log.get("access"),
              "error": log.get("error"), "dnsLog": log.get("dnsLog")}

inbounds = []
for i in c.get("inbounds", []):
    s = i.get("streamSettings") or {}
    st = (i.get("settings") or {})
    item = {
        "tag": i.get("tag"), "protocol": i.get("protocol"), "port": i.get("port"),
        "listen": i.get("listen"), "network": s.get("network"),
        "security": s.get("security"),
        "clients": len(st.get("clients") or []),
        "sniffing": bool((i.get("sniffing") or {}).get("enabled")),
        "sniff_dest": (i.get("sniffing") or {}).get("destOverride"),
    }
    # VLESS 的 decryption 里带着服务端私钥,绝不能原样外发。
    # 只取算法段(mlkem768x25519plus.native.600s)作为能力证据,密钥段换成指纹。
    dec = st.get("decryption")
    if isinstance(dec, str) and dec not in ("", "none"):
        seg = dec.split(".")
        item["encryption"] = {
            "scheme": ".".join(seg[:3]) if len(seg) > 3 else seg[0],
            "key_fp": fp(seg[-1]) if len(seg) > 1 else None,
            "post_quantum": "mlkem" in dec.lower(),
        }
    elif dec:
        item["encryption"] = {"scheme": dec, "key_fp": None, "post_quantum": False}

    r = s.get("realitySettings") or {}
    if r:
        item["reality"] = {
            "show": r.get("show"), "dest": r.get("dest") or r.get("target"),
            "xver": r.get("xver"), "serverNames": r.get("serverNames") or [],
            "shortIds": len(r.get("shortIds") or []),
            "maxTimeDiff": r.get("maxTimeDiff"),
            "privateKey_fp": fp(r.get("privateKey")),
            "mldsa65Seed_fp": fp(r.get("mldsa65Seed")),
            "post_quantum": bool(r.get("mldsa65Seed")),
        }
    for key in ("tcpSettings", "wsSettings", "grpcSettings", "kcpSettings",
                "httpupgradeSettings", "xhttpSettings", "splithttpSettings"):
        if s.get(key):
            item["transport"] = {"kind": key.replace("Settings", ""), "detail": s[key]}
    inbounds.append(item)
out["inbounds"] = inbounds

out["outbounds"] = [{"tag": o.get("tag"), "protocol": o.get("protocol")}
                    for o in c.get("outbounds", [])]

rt = c.get("routing") or {}
rules = []
for r in rt.get("rules", []):
    rules.append({k: r.get(k) for k in
                  ("type", "inboundTag", "outboundTag", "balancerTag", "domain",
                   "ip", "port", "network", "protocol", "user", "source")
                  if r.get(k) is not None})
out["routing"] = {"domainStrategy": rt.get("domainStrategy"),
                  "rules": rules,
                  "balancers": rt.get("balancers") or []}
out["dns"] = c.get("dns") or {}
out["policy"] = c.get("policy") or {}
out["api"] = c.get("api") or {}

# 计量直接问内核,不经任何中间账本
api_port = None
for i in c.get("inbounds", []):
    if i.get("tag") == (c.get("api") or {}).get("tag"):
        api_port = i.get("port")
stats = {"inbound": {}, "outbound": {}, "user_total": {"up": 0, "down": 0},
         "online": 0, "users_counted": 0}
if api_port:
    txt = run("/usr/local/bin/xray", "api", "statsquery",
              "-s=127.0.0.1:%s" % api_port, "-pattern=")
    try:
        for st_item in (json.loads(txt or "{}").get("stat") or []):
            name, val = st_item.get("name") or "", int(st_item.get("value") or 0)
            parts = name.split(">>>")
            if len(parts) != 4:
                continue
            kind, who, _, field = parts
            if kind == "inbound":
                stats["inbound"].setdefault(who, {})[field] = val
            elif kind == "outbound":
                stats["outbound"].setdefault(who, {})[field] = val
            elif kind == "user":
                if field == "uplink":
                    stats["user_total"]["up"] += val
                    stats["users_counted"] += 1
                elif field == "downlink":
                    stats["user_total"]["down"] += val
    except Exception as e:
        stats["error"] = str(e)
    stats["api_port"] = api_port
# 在线数不能用内核的 statsUserOnline:实测四台该计数恒为 0,而同期 ss 显示
# 每台 20~73 条已建立连接。改为直接数 443 上的已建立连接与独立客户端 IP ——
# 一个恒为 0 的指标比没有指标更危险,它会让人以为"现在没人在用"。
def _norm(v):
    v = v.strip()
    if v.startswith("["):
        v = v[1:].split("]")[0]
    elif v.count(":") == 1:
        v = v.split(":")[0]
    return v[7:] if v.lower().startswith("::ffff:") else v

conns = run("bash", "-c", "ss -tnH state established '( sport = :443 )' | awk '{print $4}'")
peers = [_norm(x) for x in conns.splitlines() if x.strip()]
stats["established"] = len(peers)
stats["client_ips"] = len(set(peers))
stats.pop("online", None)
out["stats"] = stats
print(json.dumps(out, ensure_ascii=False))
'''


def init(cfg):
    global CFG
    CFG = cfg


def _probe(node):
    """在单台节点上取内核事实。失败返回带 error 的占位,不让一台拖垮整页。"""
    code = node.get("code")
    base = {"code": code, "address": node.get("address"), "label": node.get("label"),
            "provider": node.get("provider")}
    key = CFG.get("node_ssh_key", "/root/.ssh/id_ed25519")
    try:
        if node.get("local"):
            r = subprocess.run(["python3", "-"], input=PROBE,
                               capture_output=True, text=True, timeout=60)
        else:
            r = subprocess.run(
                ["ssh", "-i", key, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
                 "-o", "ConnectTimeout=8", "root@%s" % node.get("address"), "python3 -"],
                input=PROBE, capture_output=True, text=True, timeout=75)
        line = (r.stdout or "").strip().splitlines()
        if not line:
            base.update({"ok": False, "error": (r.stderr or "无输出")[-160:]})
            return base
        base.update(json.loads(line[-1]))
    except Exception as e:
        base.update({"ok": False, "error": "%s: %s" % (type(e).__name__, e)})
    return base


def quality_view(path=Path('/var/lib/panai-panel-quality.json')):
    """Only return validated aggregate probe data. Never expose addresses or identifiers."""
    try:
        info = path.lstat()
        if (info.st_uid != 0 or info.st_mode & 0o077 or not stat.S_ISREG(info.st_mode)
                or info.st_size > 65536):
            raise ValueError
        data = json.loads(path.read_bytes())
        if type(data['at']) is not int or data['at'] > time.time() + 30:
            raise ValueError
        expected = {(node['code'], network) for node in CFG['nodes'] for network in ('tcp','h3')}
        rows = []
        for row in data['rows']:
            expected.remove((row['code'], row['transport']))
            if type(row['ok']) is not bool:
                raise ValueError
            for field, upper in [('targets',2),('samples',30),('success',100),('ms',10000),
                                 ('median',10000),('jitter',10000),('score',20000)]:
                value = row[field]
                if field in ('ms','median','jitter','score') and value is None:
                    continue
                minimum = -20000 if field == 'score' else 0
                if type(value) not in (int,float) or not minimum <= value <= upper:
                    raise ValueError
            rows.append({k:row[k] for k in ('code','transport','ok','ms','median','jitter',
                                             'samples','targets','success','score')})
        if expected or not rows:
            raise ValueError
        eligible = {r['code'] + '-' + r['transport'] for r in rows if r['ok']}
        stale = time.time() - data['at'] > 300
        preferred = data.get('preferred')
        return dict(at=data['at'], rows=rows, stale=stale,
                    preferred=preferred if not stale and preferred in eligible else None)
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        return dict(at=None, rows=[], stale=True, preferred=None)


def kernel_view(force=False):
    # A cold cache must trigger one fleet probe, even across concurrent pages.
    with _REFRESH_LOCK:
        return _kernel_view(force=force)


def _kernel_view(force=False):
    with _LOCK:
        if not force and _CACHE["data"] and time.time() - _CACHE["at"] < TTL:
            return _CACHE["data"]
    nodes = CFG.get("nodes") or []
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(nodes) or 1) as ex:
        rows = list(ex.map(_probe, nodes))

    # 比较不同节点。同一节点的多个入站可以使用同一指纹。
    fps, repeated, pq = {}, set(), set()
    complete = bool(rows) and len({r.get("code") for r in rows}) == len(rows)
    for r in rows:
        code = r.get("code")
        if not code or not r.get("ok"):
            complete = False
            continue
        seen = set()
        listeners = [i for i in r.get("inbounds") or [] if i.get("protocol") == "vless"]
        if not listeners:
            complete = False
        elif all((i.get("encryption") or {}).get("post_quantum") is True for i in listeners):
            pq.add(code)
        for i in r.get("inbounds") or []:
            enc = i.get("encryption") or {}
            private = (i.get("reality") or {}).get("privateKey_fp")
            if i.get("protocol") == "vless" and not enc.get("key_fp"):
                complete = False
            if i.get("security") == "reality" and not private:
                complete = False
            for fp in {private, enc.get("key_fp")} - {None, ""}:
                if fp in seen:
                    repeated.add(fp)
                seen.add(fp)
                fps.setdefault(fp, set()).add(code)
        if not seen:
            complete = False
    shared = {fp: sorted(codes) for fp, codes in fps.items() if len(codes) > 1}
    data = {
        "generated": int(time.time()),
        "nodes": rows,
        "assurance": {
            "keys_distinct": False if shared else (True if complete else None),
            "local_repeats": len(repeated.difference(shared)),
            "shared_keys": shared,
            "post_quantum_nodes": sorted(pq),
            "nodes_total": len(rows),
            "nodes_ok": sum(1 for r in rows if r.get("ok")),
        },
    }
    with _LOCK:
        _CACHE["data"], _CACHE["at"] = data, time.time()
    return data
