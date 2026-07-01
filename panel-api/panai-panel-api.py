#!/usr/bin/env python3
# Arch-GPT-VPN 面板后端 —— 替代 Hiddify,直管本机 raw xray(VLESS Reality + mlkem768)。
# 把原 8770(user-manage.py)的用户管理逻辑,以 Hiddify-v2 兼容形状暴露给 React 面板(8443)。
# 零第三方依赖(标准库 http.server),部署在 CA 节点本地,直接读写本机 xray 配置。
#
# 鉴权:请求头 Hiddify-API-Key 必须等于 ADMIN_KEY(也即登录链接里的 <admin_uuid> 段)。
# 端点(nginx 把 /api/v2/ 剥到 /):
#   GET    /panel/info/            -> {version}
#   GET    /admin/me/              -> 管理员
#   GET    /admin/admin_user/      -> [管理员]
#   GET    /admin/user/            -> 用户列表(ApiUser[])
#   POST   /admin/user/            -> 新增用户
#   PATCH  /admin/user/<uuid>/     -> 改用户(名/备注/启停/限额/天数)
#   DELETE /admin/user/<uuid>/     -> 删用户
#   GET    /admin/server_status/   -> CPU/内存/连接
import json
import os
import re
import secrets
import subprocess
import threading
import time
import uuid as uuidlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

# ---------------- 配置(部署时由 /etc/panai-panel/config.json 覆盖) ----------------
DEFAULTS = {
    "listen_host": "127.0.0.1",
    "listen_port": 9009,
    "admin_key": "",                       # 必填:登录用的密钥(也是 admin link 里的段)
    "admin_name": "Arch-GPT-VPN Admin",
    "version": "1.0.0-arch-gpt-vpn",
    "xray_config": "/usr/local/etc/xray/config.json",
    "xray_bin": "/usr/local/bin/xray",
    "xray_service": "xray",
    "xray_api": "127.0.0.1:10085",         # xray API(HandlerService)地址,用于热加/热删,免重启
    "inbound_tag": "vless-in",             # 主 VLESS inbound 的 tag
    "roster": "/etc/panai-panel/roster.json",
    "sub_dir": "/var/www/sub",             # 订阅文件目录(可选)
    "sub_base": "https://sub.ko.tw.cn:2096",  # 订阅基址(短链=扫码内容)
    "sub_peers": ["104.194.83.102", "185.239.69.219"],  # 订阅冗余:写/删时同步到这几台
    "sub_ssh_key": "/root/.ssh/id_ed25519",   # 推送订阅用的 SSH 私钥
    # 本节点(CA)VLESS Reality + mlkem768 链接参数:
    "node": {
        "label": "Arch-GPT-VPN-USA-LAX-A1",
        "address": "93.179.112.188",
        "port": 443,
        "sni": "www.apple.com",
        "pbk": "f5hW1vsWbFbq0Oyw28o0Ee4KIexFXAsULJD2hkNXK24",
        "sid": "30157495c65cc8d7",
        "fp": "chrome",
        "encryption": "",                  # 必填:mlkem768 client encryption 串(.0rtt...)
    },
}

CFG_PATH = os.environ.get("PANAI_PANEL_CONFIG", "/etc/panai-panel/config.json")


def load_cfg():
    cfg = json.loads(json.dumps(DEFAULTS))
    try:
        ext = json.loads(Path(CFG_PATH).read_text(encoding="utf-8"))
        for k, v in ext.items():
            if isinstance(v, dict) and isinstance(cfg.get(k), dict):
                cfg[k].update(v)
            else:
                cfg[k] = v
    except FileNotFoundError:
        pass
    return cfg


CFG = load_cfg()


# ---------------- 自动部署后端(可选集成 deploy_core)----------------
# deploy_core = server/deploy-api-handler.py(改名),框架无关核心:校验/异步任务/调 deploy-remote.py。
# 缺文件/缺依赖时优雅降级(deploy_core=None),不影响用户管理主功能。
import sys as _sys

_DEPLOY_DIR = CFG.get("deploy_dir", "/opt/panai-panel/deploy")
os.environ.setdefault("DEPLOY_REMOTE_SCRIPT", os.path.join(_DEPLOY_DIR, "deploy-remote.py"))
try:
    if _DEPLOY_DIR not in _sys.path:
        _sys.path.insert(0, _DEPLOY_DIR)
    import deploy_core  # noqa: E402
except Exception:
    deploy_core = None

# 连接画像采集器(每用户·每 IP·客户端/系统家族);缺文件优雅降级。
try:
    if "/opt/panai-panel" not in _sys.path:
        _sys.path.insert(0, "/opt/panai-panel")
    import panai_conn  # noqa: E402
except Exception:
    panai_conn = None

# 管理动作层(nftables 拉黑/解封 + 每IP流量 + 最大IP自动封 + 踢下线);缺文件优雅降级。
try:
    import panai_admin  # noqa: E402
except Exception:
    panai_admin = None

# 异常告警引擎(多国IP/超并发/新IP/异地/自动封 → 飞书App+企业微信);缺文件优雅降级。
try:
    import panai_alert  # noqa: E402
except Exception:
    panai_alert = None


# ---------------- 名册(uuid -> 元数据,xray 只存 uuid) ----------------
def load_roster():
    try:
        return json.loads(Path(CFG["roster"]).read_text(encoding="utf-8"))
    except Exception:
        return {}


def save_roster(r):
    p = Path(CFG["roster"])
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(r, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, p)


# ---------------- xray 配置读写 ----------------
def xray_load():
    return json.loads(Path(CFG["xray_config"]).read_text(encoding="utf-8"))


def main_inbound(c):
    tag = CFG["inbound_tag"]
    for ib in c["inbounds"]:
        if ib.get("tag") == tag:
            return ib
    return c["inbounds"][0]


def xray_clients(c):
    return main_inbound(c)["settings"].setdefault("clients", [])


def persist_config(c):
    """写盘 + 校验,但【不重启】。实时生效靠 xray API(adu/rmu)。"""
    p = Path(CFG["xray_config"])
    try:
        (p.with_suffix(f".json.bak-{time.strftime('%Y%m%d-%H%M%S')}")
         ).write_text(p.read_text(encoding="utf-8"), encoding="utf-8")
    except Exception:
        pass
    tmp = p.parent / f".panai-xraytest-{os.getpid()}-{int(time.time())}.json"
    tmp.write_text(json.dumps(c, ensure_ascii=False, indent=2), encoding="utf-8")
    t = subprocess.run([CFG["xray_bin"], "run", "-test", "-format", "json", "-config", str(tmp)],
                       capture_output=True, text=True)
    if t.returncode != 0:
        tmp.unlink(missing_ok=True)
        raise RuntimeError("xray 配置校验失败: " + (t.stderr or t.stdout)[:300])
    os.replace(tmp, p)


def xray_api_add(client):
    """热加一个 client 到运行中的 inbound(免重启)。client 需含 id + email。"""
    c = xray_load()
    ib = json.loads(json.dumps(main_inbound(c)))
    ib["settings"]["clients"] = [client]
    fd = Path(f"/tmp/.panai-adu-{os.getpid()}-{int(time.time()*1000)}.json")
    fd.write_text(json.dumps({"inbounds": [ib]}), encoding="utf-8")
    try:
        r = subprocess.run([CFG["xray_bin"], "api", "adu", "-s", CFG["xray_api"], str(fd)],
                           capture_output=True, text=True, timeout=15)
        if "Added 1 user" not in (r.stdout + r.stderr):
            raise RuntimeError("xray api adu 失败: " + (r.stderr or r.stdout)[:200])
    finally:
        fd.unlink(missing_ok=True)


def xray_api_remove(email):
    """按 email 热删(免重启)。"""
    subprocess.run([CFG["xray_bin"], "api", "rmu", "-s", CFG["xray_api"],
                    f"-tag={CFG['inbound_tag']}", email],
                   capture_output=True, text=True, timeout=15)


def all_nodes():
    """全部节点(用于生成订阅 + 多机加删)。优先 CFG['nodes'];回退单 CFG['node']。"""
    ns = CFG.get("nodes")
    if ns:
        return ns
    n = dict(CFG.get("node", {}))
    n.setdefault("local", True)
    return [n]


def vless_link_for(uid, name, n, marker=""):
    from urllib.parse import quote
    base = n.get("code") or n.get("label") or "node"
    tag = f"{base}·{marker}" if marker else base   # marker=默认/备用
    q = (f"encryption={quote(n['encryption'], safe='')}"
         f"&security=reality&sni={n['sni']}&fp={n.get('fp', 'chrome')}"
         f"&pbk={n['pbk']}&sid={n['sid']}&type=tcp")
    return f"vless://{uid}@{n['address']}:{n['port']}?{q}#{quote(tag)}-{quote(name)}"


def ordered_nodes_for_role(role):
    """按角色排序节点:该角色默认节点排第一(客户端默认选它),备用节点(104)排末尾。"""
    nodes = [x for x in all_nodes() if x.get("encryption")]
    roles = CFG.get("roles", {})
    order = roles.get(role) or roles.get(CFG.get("default_role", "business"))
    if not order:
        return nodes
    by_code = {n.get("code"): n for n in nodes}
    out = [by_code[c] for c in order if c in by_code]
    out += [n for n in nodes if n.get("code") not in order]  # 配置没列到的兜底
    return out


def vless_link(uid, name):
    """主节点(第一个)的单条链接,用于 subscription 字段回退。"""
    ns = [x for x in all_nodes() if x.get("encryption")]
    return vless_link_for(uid, name, ns[0]) if ns else ""


def _sync_user_to_nodes(uid, op):
    """op=add/del:在所有节点(93 本地 + 104/185 远程)用 panai-node-user 加删。返回成功节点数。"""
    key = CFG.get("node_ssh_key", "/root/.ssh/id_ed25519")
    helper = CFG.get("node_user_helper", "/usr/local/bin/panai-node-user")
    ok = 0
    for n in all_nodes():
        try:
            if n.get("local"):
                r = subprocess.run([helper, op, uid], capture_output=True, text=True, timeout=20)
            else:
                r = subprocess.run(
                    ["ssh", "-i", key, "-o", "StrictHostKeyChecking=no",
                     "-o", "ConnectTimeout=8", "-o", "BatchMode=yes",
                     f"root@{n['address']}", f"{helper} {op} {uid}"],
                    capture_output=True, text=True, timeout=25)
            if "OK" in (r.stdout or ""):
                ok += 1
        except Exception:
            pass
    return ok


# ---------------- 业务:用户 CRUD ----------------
def now_ts():
    return int(time.time())


def to_api_user(uid, meta, online=None):
    created = meta.get("created", 0)
    days = meta.get("package_days")
    remaining = None
    if days:
        elapsed = (now_ts() - created) / 86400 if created else 0
        remaining = max(0, int(days - elapsed))
    on = online or {}
    is_online = bool(on.get("nodes"))
    # 在 备注 列追加一行实时/历史 IP 摘要(不改存储的 comment,只改返回值)
    comment = meta.get("comment", "")
    if panai_conn is not None:
        try:
            s = panai_conn.ip_summary(uid)
            if s:
                comment = (comment + " ｜ " + s) if comment else s
        except Exception:
            pass
    return {
        "uuid": uid,
        "name": meta.get("name", uid[:8]),
        "comment": comment,
        "current_usage_GB": meta.get("current_usage_GB", 0),
        "usage_limit_GB": meta.get("usage_limit_GB", 0),
        "package_days": days,
        "remaining_days": remaining,
        "last_online": meta.get("last_online"),
        "enable": meta.get("enable", True),
        "is_active": is_online,                       # 真实在线(有活跃连接)
        "online_nodes": on.get("nodes", []),          # 连在哪些节点
        "online_ips": len(set(on.get("ips", []))),    # 在线 IP 数
        "mode": "no_reset",
        "added_by_uuid": "admin",
        "role": meta.get("role", CFG.get("default_role", "business")),
        "subscription": vless_link(uid, meta.get("name", uid[:8])),
        # 订阅短链(=扫码内容;客户端扫这个导入订阅,拿全部节点)。无 subid 则回退 vless 链接
        "sub_url": (f"{CFG['sub_base'].rstrip('/')}/{meta['subid']}"
                    if meta.get("subid") and CFG.get("sub_base")
                    else vless_link(uid, meta.get("name", uid[:8]))),
    }


def list_users():
    c = xray_load()
    server_ids = {cl.get("id") for cl in xray_clients(c)}
    roster = load_roster()
    om = online_map()
    out = []
    for uid in server_ids:
        meta = roster.get(uid, {})
        if not meta:
            meta = {"name": "（共享订阅·老用户合用）", "comment": "同事扫老订阅都在此身份,IP数=在连人数;建议改发独立用户", "enable": True}
        out.append(to_api_user(uid, meta, online=om.get(uid)))
    return out


def add_user(body):
    name = (body.get("name") or "").strip() or f"user-{secrets.token_hex(3)}"
    if not re.match(r"^[\w.\- 一-鿿]{1,40}$", name):
        raise ValueError("用户名仅限字母数字中文 . _ - 空格,≤40")
    uid = str(uuidlib.uuid4())
    role = body.get("role") if body.get("role") in (CFG.get("roles") or {}) else CFG.get("default_role", "business")
    _sync_user_to_nodes(uid, "add")      # 三节点一起加(本地+远程,免重启)
    roster = load_roster()
    roster[uid] = {
        "name": name,
        "comment": body.get("comment", ""),
        "role": role,
        "created": now_ts(),
        "package_days": body.get("package_days"),
        "usage_limit_GB": body.get("usage_limit_GB", 0),
        "enable": True,
        "subid": "u" + secrets.token_hex(8),
    }
    save_roster(roster)
    write_sub(uid, roster[uid])
    return to_api_user(uid, roster[uid])


def update_user(uid, body):
    roster = load_roster()
    meta = roster.get(uid)
    if meta is None:
        meta = {"name": uid[:8], "created": now_ts(), "enable": True}
    role_changed = "role" in body and body["role"] in (CFG.get("roles") or {}) and body["role"] != meta.get("role")
    for k in ("name", "comment", "usage_limit_GB", "package_days", "enable", "role", "max_ips"):
        if k in body:
            meta[k] = body[k]
    roster[uid] = meta
    save_roster(roster)
    # enable -> 三节点确保存在;disable -> 三节点移除。全程免重启
    _sync_user_to_nodes(uid, "add" if meta.get("enable", True) else "del")
    if role_changed:                       # 角色变了,订阅节点顺序要重排
        write_sub(uid, meta)
    return to_api_user(uid, meta)


def del_user(uid):
    _sync_user_to_nodes(uid, "del")      # 三节点一起删
    roster = load_roster()
    meta = roster.pop(uid, None)
    save_roster(roster)
    if meta and meta.get("subid"):
        remove_sub(meta["subid"])
    return {"status": "deleted", "uuid": uid}


# ---------------- 订阅(写 base64 vless 到 sub_dir,并同步到冗余节点)----------------
def _sub_sync_to_peers(subid, content=None):
    """把订阅文件推到 sub_peers(content=None 表示删除)。best-effort,失败不影响主流程。"""
    key = CFG.get("sub_ssh_key")
    sshopt = ["-i", key, "-o", "StrictHostKeyChecking=no", "-o", "ConnectTimeout=8", "-o", "BatchMode=yes"]
    remote_dir = CFG.get("sub_dir", "/var/www/sub")
    for ip in CFG.get("sub_peers", []):
        try:
            if content is None:
                subprocess.run(["ssh", *sshopt, f"root@{ip}", f"rm -f {remote_dir}/{subid}"],
                               capture_output=True, timeout=15)
            else:
                # 经 ssh 管道写文件(免 scp 多握手)
                subprocess.run(["ssh", *sshopt, f"root@{ip}",
                                f"mkdir -p {remote_dir} && cat > {remote_dir}/{subid}"],
                               input=content.encode(), capture_output=True, timeout=15)
        except Exception:
            pass


def write_sub(uid, meta):
    if not CFG.get("sub_dir") or not meta.get("subid"):
        return
    import base64
    try:
        d = Path(CFG["sub_dir"])
        d.mkdir(parents=True, exist_ok=True)
        name = meta.get("name", uid[:8])
        # 订阅含全部节点,按角色排序:默认节点排第一,备用(104)末尾
        ordered = ordered_nodes_for_role(meta.get("role"))
        links = []
        for i, n in enumerate(ordered):
            marker = "默认" if i == 0 else ("备用" if i == len(ordered) - 1 else "")
            links.append(vless_link_for(uid, name, n, marker))
        b64 = base64.b64encode("\n".join(links).encode()).decode()
        (d / f"{meta['subid']}").write_text(b64, encoding="utf-8")
        _sub_sync_to_peers(meta["subid"], b64)   # 订阅文件同步到 104/185
    except Exception:
        pass


def remove_sub(subid):
    try:
        (Path(CFG["sub_dir"]) / subid).unlink(missing_ok=True)
        _sub_sync_to_peers(subid, None)           # 三台一起删
    except Exception:
        pass


# ---------------- 在线用户(xray statsgetallonlineusers,按 email=uuid)----------------
_ONLINE_CACHE = {"ts": 0.0, "data": {}}


def _extract_ips(v):
    if isinstance(v, dict):
        ips = v.get("ips", v)
        return list(ips.keys()) if isinstance(ips, dict) else list(ips or [])
    if isinstance(v, list):
        return v
    return []


def _run_xray_api(node, args):
    """在节点(本地或远程)跑 xray api 命令,返回 stdout。"""
    key = CFG.get("node_ssh_key", "/root/.ssh/id_ed25519")
    xbin = CFG.get("xray_bin", "/usr/local/bin/xray")
    api = CFG.get("xray_api", "127.0.0.1:10085")
    if node.get("local"):
        r = subprocess.run([xbin, "api", *args, "-s", api], capture_output=True, text=True, timeout=12)
    else:
        r = subprocess.run(
            ["ssh", "-i", key, "-o", "StrictHostKeyChecking=no", "-o", "ConnectTimeout=8",
             "-o", "BatchMode=yes", f"root@{node['address']}",
             f"{xbin} api {' '.join(args)} -s {api}"],
            capture_output=True, text=True, timeout=18)
    return r.stdout or ""


def online_map():
    """{uuid: {"nodes":[code...], "ips":[ip...]}}。查每节点 xray 在线用户(含每用户 IP 数)。缓存 20s。"""
    now = time.time()
    if now - _ONLINE_CACHE["ts"] < 20 and _ONLINE_CACHE["data"]:
        return _ONLINE_CACHE["data"]
    m = {}
    for n in all_nodes():
        try:
            data = json.loads(_run_xray_api(n, ["statsgetallonlineusers"]) or "{}")
            for s in data.get("users", []):
                # s = "user>>><email>>>online"
                parts = str(s).split(">>>")
                email = parts[1] if len(parts) >= 2 else str(s)
                e = m.setdefault(email, {"nodes": [], "ips": []})
                if n.get("code") not in e["nodes"]:
                    e["nodes"].append(n.get("code"))
                # 查该用户在本节点的在线 IP 列表
                try:
                    od = json.loads(_run_xray_api(n, ["statsonline", "-email", email]) or "{}")
                    e["ips"].extend(_extract_ips(od.get("ips", od)))
                except Exception:
                    pass
        except Exception:
            pass
    _ONLINE_CACHE["ts"] = now
    _ONLINE_CACHE["data"] = m
    return m


# ---------------- 节点剩余流量(KiwiVM)+ 低流量告警 ----------------
_TRAFFIC_CACHE = {"ts": 0.0, "data": []}


def node_traffic():
    """各节点剩余月流量(GB)。需节点配 veid+kiwivm_api_key;缺则 remaining_gb=None。缓存 5 分钟。"""
    now = time.time()
    if now - _TRAFFIC_CACHE["ts"] < 300 and _TRAFFIC_CACHE["data"]:
        return _TRAFFIC_CACHE["data"]
    try:
        import providers
    except Exception:
        providers = None
    threshold = float(CFG.get("traffic_alert_gb", 100))
    out = []
    for n in all_nodes():
        item = {"code": n.get("code"), "label": n.get("label"), "address": n.get("address"),
                "remaining_gb": None, "used_gb": None, "quota_gb": None,
                "low": False, "threshold_gb": threshold}
        veid, key = n.get("veid"), n.get("kiwivm_api_key")
        if providers and veid and key:
            try:
                info = providers.KiwiVMProvider(veid=str(veid), api_key=str(key)).service_info()
                quota = float(info.get("plan_monthly_data", 0) or 0)
                mult = float(info.get("monthly_data_multiplier", 1) or 1)
                used = float(info.get("data_counter", 0) or 0) * mult
                rem = max(0.0, quota - used)
                item.update(quota_gb=round(quota / 1e9, 1), used_gb=round(used / 1e9, 1),
                            remaining_gb=round(rem / 1e9, 1), low=(rem / 1e9) <= threshold)
            except Exception as e:
                item["error"] = str(e)[:100]
        out.append(item)
    _TRAFFIC_CACHE["ts"] = now
    _TRAFFIC_CACHE["data"] = out
    return out


# ---------------- server_status ----------------
def server_status():
    def read_int(path):
        try:
            return int(Path(path).read_text().strip())
        except Exception:
            return 0
    # 内存
    mem = {}
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            k, _, v = line.partition(":")
            mem[k] = int(v.strip().split()[0]) * 1024
    except Exception:
        pass
    ram_total = mem.get("MemTotal", 0)
    ram_used = ram_total - mem.get("MemAvailable", 0)
    # CPU(粗略一次采样)
    cpu = 0.0
    try:
        def snap():
            p = Path("/proc/stat").read_text().splitlines()[0].split()[1:]
            v = list(map(int, p))
            idle = v[3] + v[4]
            return sum(v), idle
        t1, i1 = snap(); time.sleep(0.15); t2, i2 = snap()
        dt = t2 - t1
        cpu = round(100 * (1 - (i2 - i1) / dt), 1) if dt else 0.0
    except Exception:
        pass
    return {
        "stats": {
            "system": {
                "cpu_percent": cpu,
                "ram_used": ram_used,
                "ram_total": ram_total,
                "bytes_recv": 0, "bytes_sent": 0,
                "bytes_recv_cumulative": 0, "bytes_sent_cumulative": 0,
                "total_connections": 0, "total_unique_ips": 0,
            },
            "top5": [],
        },
        "usage_history": [],
    }


# ---------------- HTTP ----------------
class H(BaseHTTPRequestHandler):
    server_version = "ArchGptVpnPanelAPI"

    def _send(self, code, obj):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _auth(self):
        key = self.headers.get("Hiddify-API-Key", "")
        return CFG.get("admin_key") and key == CFG["admin_key"]

    def _body(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        if not n:
            return {}
        try:
            return json.loads(self.rfile.read(n).decode("utf-8") or "{}")
        except Exception:
            return {}

    def _path(self):
        return self.path.split("?", 1)[0].rstrip("/") + "/"

    def log_message(self, *a):
        pass

    def do_GET(self):
        p = self._path()
        if p == "/panel/info/":
            return self._send(200, {"version": CFG["version"]})
        if not self._auth():
            return self._send(401, {"detail": "unauthorized"})
        if p == "/admin/me/":
            return self._send(200, {"name": CFG["admin_name"], "mode": "super_admin",
                                    "can_add_admin": True, "comment": "Arch-GPT-VPN"})
        if p == "/admin/admin_user/":
            return self._send(200, [{"name": CFG["admin_name"], "mode": "super_admin",
                                     "can_add_admin": True}])
        if p == "/admin/user/":
            return self._send(200, list_users())
        if p == "/admin/server_status/":
            return self._send(200, server_status())
        if p == "/admin/connections/":
            if panai_conn is None:
                return self._send(503, {"detail": "连接画像模块未就绪(缺 panai_conn.py)"})
            try:
                return self._send(200, panai_conn.connections_view())
            except Exception as e:
                return self._send(500, {"detail": str(e)})
        if p == "/admin/alert_config/":
            if panai_alert is None:
                return self._send(503, {"detail": "告警引擎未就绪"})
            return self._send(200, panai_alert.get_settings())
        if p == "/admin/traffic_report/":
            if panai_conn is None:
                return self._send(503, {"detail": "连接画像模块未就绪"})
            days = 14
            try:
                from urllib.parse import parse_qs, urlparse
                days = int(parse_qs(urlparse(self.path).query).get("days", ["14"])[0])
            except Exception:
                pass
            try:
                return self._send(200, panai_conn.traffic_report(days))
            except Exception as e:
                return self._send(500, {"detail": str(e)})
        if p == "/nodes/traffic/":
            return self._send(200, {"nodes": node_traffic(), "roles": CFG.get("roles", {})})
        if p == "/deploy/health/":
            return self._send(200, {"ok": True, "ready": deploy_core is not None})
        m = re.match(r"^/deploy/status/([0-9a-fA-F]+)/$", p)
        if m:
            if deploy_core is None:
                return self._send(503, {"detail": "deploy 后端未就绪"})
            job = deploy_core.get_job(m.group(1))
            return self._send(200, job) if job else self._send(404, {"detail": "未知 job_id"})
        return self._send(404, {"detail": "not found"})

    def do_POST(self):
        if not self._auth():
            return self._send(401, {"detail": "unauthorized"})
        p = self._path()
        if p == "/admin/user/":
            try:
                return self._send(200, add_user(self._body()))
            except Exception as e:
                return self._send(400, {"detail": str(e)})
        if p in ("/admin/block_ip/", "/admin/unblock_ip/"):
            if panai_admin is None:
                return self._send(503, {"detail": "管理层未就绪(缺 panai_admin.py)"})
            b = self._body()
            try:
                if p == "/admin/block_ip/":
                    return self._send(200, panai_admin.block_ip(
                        (b.get("ip") or "").strip(), b.get("reason", ""), uuid=b.get("uuid")))
                return self._send(200, panai_admin.unblock_ip((b.get("ip") or "").strip()))
            except Exception as e:
                return self._send(400, {"detail": str(e)})
        m = re.match(r"^/admin/kick/([0-9a-fA-F-]{36})/$", p)
        if m:
            if panai_admin is None:
                return self._send(503, {"detail": "管理层未就绪"})
            try:
                return self._send(200, panai_admin.kick(m.group(1)))
            except Exception as e:
                return self._send(400, {"detail": str(e)})
        if p == "/admin/alert_test/":
            if panai_alert is None:
                return self._send(503, {"detail": "告警引擎未就绪"})
            try:
                return self._send(200, panai_alert.test_alert())
            except Exception as e:
                return self._send(400, {"detail": str(e)})
        if p == "/admin/alert_config/":
            if panai_alert is None:
                return self._send(503, {"detail": "告警引擎未就绪"})
            try:
                return self._send(200, panai_alert.set_settings(self._body()))
            except Exception as e:
                return self._send(400, {"detail": str(e)})
        if p == "/deploy/kiwivm/":
            if deploy_core is None:
                return self._send(503, {"detail": "deploy 后端未就绪(缺 deploy_core/依赖)"})
            body = self._body()
            body["register"] = False   # 93 上不做本机 xray-client 登记(那是本机的事)
            try:
                job_id = deploy_core.start_deploy_job(body)
                return self._send(202, {"job_id": job_id, "status": "queued"})
            except deploy_core.DeployError as e:
                return self._send(400, {"detail": str(e)})
            except Exception as e:
                return self._send(500, {"detail": str(e)})
        return self._send(404, {"detail": "not found"})

    def _uuid_from_path(self):
        m = re.match(r"^/admin/user/([0-9a-fA-F-]{36})/$", self._path())
        return m.group(1) if m else None

    def do_PATCH(self):
        if not self._auth():
            return self._send(401, {"detail": "unauthorized"})
        uid = self._uuid_from_path()
        if uid:
            try:
                return self._send(200, update_user(uid, self._body()))
            except Exception as e:
                return self._send(400, {"detail": str(e)})
        return self._send(404, {"detail": "not found"})

    def do_DELETE(self):
        if not self._auth():
            return self._send(401, {"detail": "unauthorized"})
        uid = self._uuid_from_path()
        if uid:
            try:
                return self._send(200, del_user(uid))
            except Exception as e:
                return self._send(400, {"detail": str(e)})
        return self._send(404, {"detail": "not found"})


def main():
    if not CFG.get("admin_key"):
        raise SystemExit("config 缺 admin_key")
    if not any(n.get("encryption") for n in all_nodes()):
        raise SystemExit("config 缺节点 encryption(nodes[].encryption 或 node.encryption)")
    if panai_admin is not None:
        try:
            panai_admin.init(CFG)
            panai_admin.sync_all()           # 开机建表 + 重灌黑名单(自愈)
            print("admin/firewall layer ready")
        except Exception as e:
            print("admin init failed:", e)
    if panai_alert is not None:
        try:
            panai_alert.init(CFG)
            print("alert engine ready")
        except Exception as e:
            print("alert init failed:", e)
    if panai_conn is not None:
        try:
            panai_conn.init(CFG)
            panai_conn.start_collector()
            print("connection-intelligence collector started")
        except Exception as e:
            print("conn collector init failed:", e)
    srv = ThreadingHTTPServer((CFG["listen_host"], CFG["listen_port"]), H)
    print(f"Arch-GPT-VPN panel API on {CFG['listen_host']}:{CFG['listen_port']}")
    srv.serve_forever()


if __name__ == "__main__":
    main()
