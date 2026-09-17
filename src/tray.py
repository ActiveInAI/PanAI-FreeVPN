#!/usr/bin/env python3
# PanAI-FreeVPN · 桌面托盘指示器
# 依赖: python3-gi, gir1.2-ayatanaappindicator3-0.1

import gi, os, signal, subprocess, threading, time, urllib.request, socket, json, warnings, html, re, tempfile, sys
import http.server
from datetime import datetime
from pathlib import Path
warnings.filterwarnings("ignore", category=DeprecationWarning)
gi.require_version('Gtk', '3.0')
gi.require_version('Gdk', '3.0')
gi.require_version('GdkPixbuf', '2.0')
gi.require_version('AyatanaAppIndicator3', '0.1')
from gi.repository import Gtk, GLib, Gdk, GdkPixbuf, AyatanaAppIndicator3 as AppIndicator

def re_match_ip(text):
    parts = text.split(".")
    if len(parts) != 4:
        return False
    try:
        return all(0 <= int(part) <= 255 for part in parts)
    except ValueError:
        return False

# 节点清单在 refresh_node_globals() 里从 /etc/xray-client/config.json 推导。
# 这里**不再写死任何一台** —— 原先内置三台 + nodes.json 覆盖档的做法,
# 意味着每加一台机器要手工补两处,漏补的那台在托盘里就不存在。
NODES = {}
DEFAULT_NODE = "USA-LAX-A1"
AUTO_SOCKS_PORT = 10808
AUTO_HTTP_PORT = 10809
# 这两个同样由 refresh_node_globals() 填。此处留空,不留第二份会过期的名单 ——
# OUTBOUND_TO_NODE 原先写死四个代码,和上面的三台内置清单已经对不上了。
VPS_IPS = set()
OUTBOUND_TO_NODE = {}
APP_DIR = Path(__file__).resolve().parent
DOWNLOAD_DIR = Path.home() / "下载"
REGISTRY_PATH = APP_DIR / "nodes.json"
IDENTITY_CACHE = APP_DIR / "identity-cache.json"
REGISTER_SCRIPT = str(APP_DIR / "register-node.py")
DEFAULT_TEMPLATE_PATHS = [
    DOWNLOAD_DIR / "PanAI-FreeVPN-运维管理文档.html",
    DOWNLOAD_DIR / "PanAI-FreeVPN-安全版双文档" / "PanAI-FreeVPN-安全运维与隐私保护指南-管理员版.html",
    DOWNLOAD_DIR / "PanAI-FreeVPN-安全版双文档" / "PanAI-FreeVPN-团队安全接入指南-全平台用户版.html",
]
SWITCH_SCRIPT = str(APP_DIR / "switch-node.py")
DIAG_SCRIPT = str(APP_DIR / "vpn-diagnose.py")
MODE_SCRIPT = str(APP_DIR / "vpn-mode.py")
WEBRTC_CHECK = APP_DIR / "webrtc-check.html"
WEBRTC_HOST = "127.0.0.1"
WEBRTC_PORT = 18765
WEBRTC_URL = f"http://{WEBRTC_HOST}:{WEBRTC_PORT}/webrtc-check.html"
CHECK_INTERVAL = 30  # 秒
SCRIPT_PATH = str(Path(__file__).resolve())
MODE_LABELS = {
    "privacy": "全局代理",
    "tun": "国内直连",
    "proxy": "系统代理（高级兜底）",
}
# outbound tag 即规范节点码,不再有 proxy-la / proxy-la2 这类缩写别名


# 自动入口的判读**与 switch-node.py 共用同一份**(src/xray_routing.py)。
# 这里原本自带一份,而切换脚本用的是"xray api bo 退出码为 0 就算成功" ——
# 同一件事两份实现,修了一份,于是托盘的重启回落路径调到切换脚本又开始说谎。
#
# path 必须在 import 之前就位:本文件既被安装到 ~/.local/share/panai-freevpn
# 直接运行,也会被测试以文件路径加载 —— 后者的 sys.path 里没有本目录,
# 不显式加就是 ModuleNotFoundError。
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from xray_routing import (  # noqa: E402
    AUTO_INBOUNDS, auto_inbound_route, auto_pinned_to,
)


def node_outbound_tag(code, node=None):
    node = node or {}
    return node.get("outbound") or code


def normalized_node(code, node):
    result = dict(node)
    result.setdefault("label", code)
    result.setdefault("ip", "")
    result.setdefault("enabled", True)
    result.setdefault("note", "")
    result["outbound"] = node_outbound_tag(code, result)
    for key in ("socks", "http", "remote_port"):
        value = result.get(key)
        if isinstance(value, str) and value.isdigit():
            result[key] = int(value)
    return result


NODE_CODE_RE = re.compile(r"^[A-Z]{3}-[A-Z0-9]{3}-A[0-9]+$")
CLIENT_CONFIG = Path("/etc/xray-client/config.json")
# 面板宿主机。它恰好也是 USA-LAX-A1,但这是**两个概念**:节点清单是推导出来的,
# 面板地址是固定的运维入口。混在一起写死,就分不清哪个 IP 该随节点增减而变。
PANEL_HOST = "93.179.112.188"
PANEL_URL = f"https://{PANEL_HOST}:8443/"
# 只作显示名。清单本身不依赖它 —— 认不出的代码原样显示,不会因此少一台。
CITY_LABELS = {
    "LAX": "美国 洛杉矶",
    "AMS": "荷兰 阿姆斯特丹",
    "AKL": "新西兰 奥克兰",
    "IAD": "美国 阿什本",
}


def label_for_code(code):
    parts = code.split("-")
    if len(parts) >= 2 and parts[1] in CITY_LABELS:
        return CITY_LABELS[parts[1]]
    return code


def nodes_from_client_config(path=None):
    """从本机 xray-client 配置推导节点清单。读不到就抛,由调用方显式处理。

    为什么以它为准:托盘的职责是驱动本机客户端。客户端配置里没有的节点,
    托盘点了也没用;有的则必定有对应的 socks 口。清单与端口同源,不会出现
    "清单里有、端口对不上"这种只能靠人核对的状态。

    原来是「tray.py 里写死 3 台 + nodes.json 覆盖档」,每加一台要手工补两处。
    2026-09-17 加 USA-IAD-A1 时两处都没补,那台节点在托盘里根本不存在 ——
    而面板、订阅、内核里它都好好的,只有这一处停在三节点的年代。
    """
    # 默认值在调用时取,不写成 path=CLIENT_CONFIG。默认参数在 def 那一刻求值,
    # 之后再改 CLIENT_CONFIG 也没用 —— 常量看着能改,实际改不动。
    path = Path(path) if path else CLIENT_CONFIG
    data = json.loads(path.read_text(encoding="utf-8"))
    # 入站 tag 大小写不统一:register-node.py 生成 socks-usa-iad-a1,
    # 早先手工写的是 socks-USA-LAX-A1。一律按小写匹配,否则新节点取不到端口。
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
            "ip": vnext.get("address") or "",
            "socks": socks,
            "http": ports.get("http-" + code.lower()),
            "remote_port": vnext.get("port"),
            "enabled": True,
            "note": "",
        }
    return nodes


def load_nodes():
    try:
        nodes = {code: normalized_node(code, node)
                 for code, node in nodes_from_client_config().items()}
    except Exception as exc:
        # 这个文件曾被设成 600 root-only(2026-08 那次"托盘一直显示旧账号")。
        # 静默吞掉会让界面显示一个空清单 —— 看起来像"没有节点",真相是"读不到"。
        # 两者要分得开,所以这里必须吼出来。
        print(f"[tray] 读取 {CLIENT_CONFIG} 失败,节点清单为空:"
              f"{type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
        return {}
    # nodes.json 降级为**纯显示覆盖**:可改名字/备注/隐藏,但不再决定有哪些节点。
    # 保留它是为了不丢已有的自定义名称,而不是让它再当一份节点清单。
    try:
        data = json.loads(REGISTRY_PATH.read_text(encoding="utf-8"))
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




def refresh_node_globals():
    global NODES, VPS_IPS, OUTBOUND_TO_NODE
    NODES = load_nodes()
    VPS_IPS = {node["ip"] for node in NODES.values() if node.get("ip")}
    OUTBOUND_TO_NODE = {node_outbound_tag(code, node): code for code, node in NODES.items()}


refresh_node_globals()


class WebRTCCheckHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path not in {"/", "/webrtc-check.html"}:
            self.send_error(404)
            return
        try:
            body = WEBRTC_CHECK.read_bytes()
        except OSError:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        return

class ArchITokenVPNTray:
    def __init__(self):
        self.indicator = AppIndicator.Indicator.new(
            "panai-freevpn",
            "network-vpn-symbolic",
            AppIndicator.IndicatorCategory.SYSTEM_SERVICES
        )
        self.indicator.set_status(AppIndicator.IndicatorStatus.ACTIVE)
        self.indicator.set_title("Arch-GPT-VPN")

        self.current_ip = "检测中..."
        self.service_active = False
        self.tun_active = False
        self.mode_status = {"mode": "tun", "label": MODE_LABELS["tun"]}
        self.active_node = None
        self.node_source = "unknown"
        self.identity_name = None
        self.identity_list = {}
        self.last_uuid = None
        self.identity_alert = False
        self.node_reachable = {}        # code -> bool(节点 443 是否可达),由 update_status 本地探测填充
        self.webrtc_server = None
        self.dot_pixbufs = {}
        self.install_theme()
        self.ensure_webrtc_server()
        self.build_menu()

        # 启动后台状态检测 + 断网自愈看门狗
        threading.Thread(target=self.status_loop, daemon=True).start()
        threading.Thread(target=self.watchdog_loop, daemon=True).start()
    
    def run_cmd(self, cmd, timeout=5):
        try:
            result = subprocess.run(cmd, shell=True, capture_output=True, 
                                    text=True, timeout=timeout)
            return result.stdout.strip(), result.returncode
        except Exception as e:
            return str(e), -1

    def install_theme(self):
        settings = Gtk.Settings.get_default()
        if settings:
            try:
                settings.set_property("gtk-menu-images", True)
            except Exception:
                pass
        css = b"""
        menu {
            background: #0b1220;
            color: #eef6ff;
            border: 1px solid #334155;
            font-family: "Noto Sans CJK SC", "Microsoft YaHei", "Inter", sans-serif;
        }
        menuitem {
            padding: 8px 15px;
            color: #eef6ff;
            font-family: "Noto Sans CJK SC", "Microsoft YaHei", "Inter", sans-serif;
        }
        menuitem:hover {
            background: #1d4ed8;
            color: #ffffff;
        }
        menuitem:disabled {
            color: #94a3b8;
        }
        separator {
            color: #334155;
        }
        textview, textview text {
            background: #0b1220;
            color: #eef2f8;
            font-family: "JetBrains Mono", "Noto Sans Mono CJK SC", monospace;
        }
        scrolledwindow {
            background: #0b1220;
        }
        """
        provider = Gtk.CssProvider()
        provider.load_from_data(css)
        screen = Gdk.Screen.get_default()
        if screen:
            Gtk.StyleContext.add_provider_for_screen(
                screen,
                provider,
                Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION,
            )

    def ensure_webrtc_server(self):
        if self.webrtc_server:
            return True
        try:
            server = http.server.ThreadingHTTPServer((WEBRTC_HOST, WEBRTC_PORT), WebRTCCheckHandler)
        except OSError:
            return True
        self.webrtc_server = server
        threading.Thread(target=server.serve_forever, daemon=True).start()
        return True
    
    def check_service(self):
        out, _ = self.run_cmd("systemctl is-active xray-client")
        return out.strip() == "active"

    def check_tun_service(self):
        out, _ = self.run_cmd("systemctl is-active panai-freevpn-xray-tun.service")
        return out.strip() == "active"

    def get_mode_status(self):
        try:
            result = subprocess.run(
                ["/usr/bin/python3", MODE_SCRIPT, "status", "--json"],
                capture_output=True,
                text=True,
                timeout=8,
            )
            if result.returncode == 0 and result.stdout.strip():
                return json.loads(result.stdout)
        except Exception:
            pass
        tun_active = self.check_tun_service()
        return {
            "mode": "tun" if tun_active else "proxy",
            "label": MODE_LABELS["tun"] if tun_active else MODE_LABELS["proxy"],
            "tun_active": tun_active,
            "system_proxy": self.read_gsetting("org.gnome.system.proxy mode"),
        }
    
    def current_mode(self):
        """当前模式。读的是 vpn-mode.py 写的那份 state,与它同源。

        注意 STATE 路径是**脚本自己所在目录**下的 mode.json —— 装好的副本在
        ~/.local/share/panai-freevpn/,仓库副本在 src/。从仓库副本跑 `vpn-mode.py status`
        会读到一份不存在的 state、回落到默认值,给出与实际相反的答案。
        2026-09-07 我就这么误判过一次:机器记录的是 tun,探针说的是"系统代理"。
        """
        try:
            return json.loads((APP_DIR / "mode.json").read_text(encoding="utf-8")).get("mode")
        except Exception:
            return None

    def _auto_outbound_missing(self):
        """auto 入口(10808/10809)的路由若指向不存在的出站,返回那个 tag,否则 ""。

        这是 2026-09-07 那次错误修复的判据。当时 `xray-default lax` 把
        {inboundTag:[socks-auto,http-auto], balancerTag:"auto"} 删掉,换成指向
        `proxy-la` 的规则,而配置里的出站叫 USA-LAX-A1/A2、NLD-AMS-A1、NZL-AKL-A1。
        服务照样 active、端口照样监听 —— 只看这两样什么都发现不了,
        必须核对路由指向的出站是否真的存在。
        """
        try:
            with open("/etc/xray-client/config.json", "r", encoding="utf-8") as f:
                cfg = json.load(f)
        except Exception:
            return ""
        outs = {o.get("tag") for o in cfg.get("outbounds") or []}
        pinned = auto_pinned_to(cfg)     # 共用判读,不再自己遍历一遍
        if not pinned:
            return ""                    # 走 balancer 或无规则 = 正常
        return "" if pinned in outs else pinned

    def check_port(self, port):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(1)
            r = s.connect_ex(('127.0.0.1', port))
            s.close()
            return r == 0
        except:
            return False

    def read_gsetting(self, schema_key):
        out, _ = self.run_cmd(f"gsettings get {schema_key}")
        return out.strip().strip("'")

    def balancer_selection(self):
        """内核 balancer 的真实选路结果:(被覆盖钉住的节点, leastPing 选中的节点)。

        没有 balancer 或运行时 API 不可达时返回 (None, None)。
        """
        out, rc = self.run_cmd(
            "/usr/local/bin/xray api bi -s=127.0.0.1:10855 auto", timeout=8)
        if rc != 0 or not out:
            return None, None
        override = selected = None
        section = ""
        for line in out.splitlines():
            low = line.strip().lower()
            if low.startswith("- selecting override"):
                section = "override"; continue
            if low.startswith("- selects"):
                section = "selects"; continue
            for code in NODES:
                if code in line:
                    if section == "override":
                        override = code
                    elif section == "selects" and selected is None:
                        selected = code
        return override, selected

    def get_active_node_code(self):
        """返回 (节点码, 来源)。测不出时返回 (None, "unknown") —— 绝不拿默认节点
        冒充事实,菜单显示与实际出口不符就是这么来的。

        来源优先级:pinned(被钉住) > auto(leastPing 自选) > egress(实际出口 IP
        反查) > config(按配置推断)。前两者来自内核,是"新连接会走谁"的权威答案;
        egress 是"刚才实际走了谁"的实测证据,比读配置文件可靠。
        """
        # 先问"自动入口的流量实际被交给谁"。这一步必须在 balancer 之前 ——
        # 见 auto_inbound_route 的说明:路由首条命中即生效,一条无条件的
        # outboundTag 规则会让 balancer 完全收不到流量,它的 override 就成了
        # 管不到任何东西的残留。照旧先读 override,显示的就是一个没人走的节点。
        kind = target = None
        try:
            with open("/etc/xray-client/config.json", "r", encoding="utf-8") as f:
                config = json.load(f)
            kind, target = auto_inbound_route(config)
        except Exception:
            config = None

        if kind == "outbound":
            code = OUTBOUND_TO_NODE.get(target)
            if code:
                return code, "pinned"

        if kind == "balancer" or kind is None:
            # 流量确实交给 balancer(或读不到配置,无从判断),这时它才是权威
            override, selected = self.balancer_selection()
            if override:
                return override, "pinned"
            if selected:
                return selected, "auto"

        for code, node in NODES.items():
            if node.get("ip") and self.current_ip == node["ip"]:
                return code, "egress"

        socks_port = self.read_gsetting("org.gnome.system.proxy.socks port")
        for code, node in NODES.items():
            if socks_port == str(node["socks"]):
                return code, "config"
        return None, "unknown"

    def get_active_ports(self):
        return AUTO_SOCKS_PORT, AUTO_HTTP_PORT
    
    def get_proxy_ip(self):
        mode = self.mode_status.get("mode")
        if mode in {"privacy", "tun"} and self.tun_active:
            commands = [
                "curl -fsS --connect-timeout 3 --max-time 8 --noproxy '*' -4 https://api.ipify.org",
                "curl -fsS --connect-timeout 3 --max-time 8 --noproxy '*' -4 https://ifconfig.me",
                "curl -fsS --connect-timeout 3 --max-time 8 --noproxy '*' -4 https://1.1.1.1/cdn-cgi/trace | awk -F= '/^ip=/{print $2; exit}'",
            ]
        else:
            socks_port, _ = self.get_active_ports()
            commands = [
                f"curl -fsS --connect-timeout 3 --max-time 8 --socks5-hostname 127.0.0.1:{socks_port} -4 https://api.ipify.org",
                f"curl -fsS --connect-timeout 3 --max-time 8 --socks5-hostname 127.0.0.1:{socks_port} -4 https://ifconfig.me",
                f"curl -fsS --connect-timeout 3 --max-time 8 --socks5-hostname 127.0.0.1:{socks_port} -4 https://1.1.1.1/cdn-cgi/trace | awk -F= '/^ip=/{{print $2; exit}}'",
            ]
        for cmd in commands:
            out, rc = self.run_cmd(cmd, timeout=10)
            if rc == 0 and out and re_match_ip(out.strip()):
                return out.strip()
        return None
    
    def update_status(self):
        self.service_active = self.check_service()
        self.mode_status = self.get_mode_status()
        self.tun_active = bool(self.mode_status.get("tun_active"))
        socks_port, http_port = self.get_active_ports()
        socks_ok = self.check_port(socks_port)
        http_ok = self.check_port(http_port)
        
        if self.service_active and socks_ok:
            ip = self.get_proxy_ip()
            self.current_ip = ip if ip else "测试失败"
        else:
            self.current_ip = "服务未运行"
        
        # 出口 IP 测完之后再判定节点,让"实际出口"这一档拿到的是本轮实测值
        self.active_node, self.node_source = self.get_active_node_code()

        # 身份解析放在这里(后台线程),菜单渲染时只读结果,不会卡住界面
        uid_now = self.local_uuid()
        if uid_now and self.last_uuid and uid_now != self.last_uuid:
            # 托盘自己从不改身份,所以变化一定来自外部。只告警不阻止:
            # 锁定会让正常切换也失败,把一次能一眼看见的意外变成一个故障。
            old_name = self.identity_name or self.last_uuid[:8]
            self.identity_name = None
            self.identity_alert = True
            new_name = self.resolve_identity() or uid_now[:8]
            self.notify(f"⚠ 本机出网账号被外部改动：{old_name} → {new_name}")
        self.last_uuid = uid_now
        if not self.identity_name:
            self.identity_name = self.resolve_identity()
        if not self.identity_list:
            self.identity_list = self.list_identities() or {}
        # 读不到 uuid(config.json 是 root-only)时退到 identity.json;
        # 两者都拿不到就如实显示"读不到",不拿旧缓存冒充当前值。
        if not uid_now:
            fname, _fp = self.local_identity_file()
            self.identity_name = fname or "读不到(权限)"

        # 更新图标状态
        # 托盘上直接写出节点码,不必展开菜单就能看见走的是哪个节点;
        # 📌 表示被钉住(手动或配额守护),没有则是 leastPing 自动选路。
        tag = self.active_node or "节点未知"
        if self.node_source == "pinned":
            tag += " 📌"
        if self.service_active and (self.current_ip in VPS_IPS or self.tun_active):
            self.indicator.set_icon_full("network-vpn-symbolic", "已连接")
            self.indicator.set_label(f" 🟢 {tag}", "")
        elif self.service_active:
            self.indicator.set_icon_full("network-vpn-acquiring-symbolic", "连接中")
            self.indicator.set_label(f" 🟡 {tag}", "")
        else:
            self.indicator.set_icon_full("network-vpn-disconnected-symbolic", "已断开")
            self.indicator.set_label(" 🔴 已断开", "")
        self.indicator.set_title(
            f"Arch-GPT-VPN · {self.active_node or '节点未知'} · {self.current_ip}")
        
        # 本地探测各节点 443 可达性(TCP connect,短超时;供菜单显示在线/不可达)
        reach = {}
        for code, node in NODES.items():
            ip = node.get("ip")
            if ip:
                reach[code] = self.check_remote_port(ip, 443, timeout=2)
        self.node_reachable = reach

        GLib.idle_add(self.rebuild_menu)
        return False

    def status_loop(self):
        while True:
            self.update_status()
            time.sleep(CHECK_INTERVAL)

    def _proxy_ok(self):
        """经本机代理 10809 做一次轻量连通检测(204=通)。"""
        _, rc = self.run_cmd(
            "curl -s -o /dev/null -m 5 -x http://127.0.0.1:10809 http://www.gstatic.com/generate_204",
            timeout=8,
        )
        return rc == 0

    def _local_stack_broken(self):
        """判断"本机组件是否真的坏了",而不是上游断了。

        返回 (是否损坏, 原因)。四项本地证据任一不成立即判损坏:
          xray-client 在跑 / TUN 服务在跑 / TUN 网卡存在 / 10808 与 10809 在监听。
        上游(机场、家宽、运营商)故障时这四项全是好的 —— 那种情况下重启本机服务
        既救不回来,还会打断全部在建连接(手机 SSH 隧道、正在跑的任务都会被踢),
        代价远大于收益。
        """
        checks = [
            ("xray-client 未运行", is_active("xray-client")),
            ("TUN 服务未运行", is_active("panai-freevpn-xray-tun.service")),
            ("TUN 网卡不存在", Path("/sys/class/net/panai-freevpn").exists()),
            ("socks 10808 未监听", self.check_port(10808)),
            ("http 10809 未监听", self.check_port(10809)),
        ]
        bad = [why for why, ok in checks if not ok]
        return (bool(bad), "、".join(bad))

    def watchdog_loop(self):
        """断网自愈:仅在本机组件确实损坏时才重启;上游故障只提示不动手。

        2026-08-21 教训:上游短暂全断(四节点与厂商 API 同时不可达)时,原逻辑无差别
        重启 TUN + xray,把手机 SSH 隧道等在建连接全部打断,而问题本不在本机。
        """
        time.sleep(45)  # 开机后等服务就绪
        fails = 0
        while True:
            if self._proxy_ok():
                fails = 0
            else:
                fails += 1
                if fails >= 2:  # 连续两轮(约 2.5 分钟)不通才处置
                    broken, why = self._local_stack_broken()
                    if broken:
                        self.notify(f"本机组件异常({why}),正在自动修复…")
                        # 不再重设 gsettings 系统代理:该层已退役,重设只会让
                        # 用户手动关掉的东西被自愈流程悄悄打开。
                        self.run_cmd("sudo -n /usr/local/bin/panai-freevpn-repair-root", timeout=60)
                        time.sleep(6)
                        self.notify("自动修复完成 ✅" if self._proxy_ok()
                                    else "自动修复后仍异常,请手动排查")
                    else:
                        # 本机一切正常 → 上游问题,不重启(重启只会踢掉在建连接)
                        self.notify("外网不通,但本机服务与网卡均正常 —— "
                                    "判定为上游故障,已跳过重启以免打断在建连接")
                    fails = 0
            time.sleep(75)
    
    # ---- 出网身份切换 ----------------------------------------------------
    # 节点热切换走运行时 API,不重启、不断连;身份切换做不到 ——
    # uuid 写在出站配置里,只能改配置再重启 Xray,现有连接会全断。
    # 所以这里**明确告知并要求确认**,而不是做成一个看起来同样轻巧的菜单项。
    IDENTITY_CANDIDATES = ("管理专用-", "服务器专用-", "AI专用-", "CTO专用-",
                           "全栈专用-", "架构专用-")

    def list_identities(self):
        """从面板名册取可选身份(只取无限量组:它们不限速、不限网络)。"""
        try:
            r = subprocess.run(
                ["ssh", "-i", str(Path.home() / ".ssh/id_ed25519"),
                 "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
                 "-o", "ConnectTimeout=6",
                 "-o", f"UserKnownHostsFile={Path.home()}/.ssh/known_hosts",
                 f"root@{PANEL_HOST}",
                 "python3 -c \"import json;r=json.load("
                 "open('/etc/panai-panel/roster.json'));"
                 "print(json.dumps({m['name']:u for u,m in r.items() if m.get('name')},"
                 "ensure_ascii=False))\""],
                capture_output=True, text=True, timeout=20)
            allm = json.loads((r.stdout or "{}").strip())
        except Exception:
            return {}
        return {n: u for n, u in allm.items()
                if n.startswith(self.IDENTITY_CANDIDATES)}

    def switch_identity(self, _w, name, uuid):
        """确认后调 switch-local-identity.py。脚本自己会备份、校验、实测、失败回滚。"""
        cur, _fp = self.local_identity_file()
        dlg = Gtk.MessageDialog(
            modal=True, message_type=Gtk.MessageType.WARNING,
            buttons=Gtk.ButtonsType.OK_CANCEL,
            text=f"把本机出网身份切换到 {name}?")
        # format_secondary_text 不渲染 markdown —— 写 ** 只会把星号原样显示出来。
        # 要加粗必须用 Pango 标记 + format_secondary_markup;
        # 而用 markup 就得自己转义插值,否则账号名里的 & < > 会让整段标记解析失败。
        dlg.format_secondary_markup(
            f"当前:{GLib.markup_escape_text(cur or '未知')}\n\n"
            "身份写在出站配置里,切换必须重启 Xray —— "
            "<b>当前所有连接会断开</b>,\n"
            "包括正在进行的下载与会话。节点切换不断连,身份切换做不到。\n\n"
            "脚本会先备份并校验配置,重启后逐条实测四个出口;\n"
            "任一条不通会自动回滚到当前身份。")
        ok = dlg.run() == Gtk.ResponseType.OK
        dlg.destroy()
        if not ok:
            return
        self.notify(f"正在切换到 {name}…(会短暂断连)")

        def work():
            script = Path.home() / "dev/PanAI-FreeVPN/scripts/switch-local-identity.py"
            env = dict(os.environ, PANAI_TO=name, PANAI_TARGET_UUID=uuid,
                       PANAI_FROM=(cur or ""),
                       SUDO_ASKPASS=str(Path.home() / ".local/bin/sudo-askpass"))
            r = subprocess.run(["sudo", "-A", "-E", "python3", str(script)],
                               capture_output=True, text=True, timeout=420, env=env)
            if r.returncode == 0:
                self.identity_name = name
                self.notify(f"✓ 已切换到 {name}(四个出口已实测)")
            else:
                tail = ((r.stdout or "") + (r.stderr or "")).strip().splitlines()
                self.notify("✗ 切换失败,已回滚:" + (tail[-1][:80] if tail else "未知原因"))
            GLib.idle_add(self.rebuild_menu)

        threading.Thread(target=work, daemon=True).start()

    def build_menu(self):
        self.menu = Gtk.Menu()
        self.rebuild_menu()
        self.indicator.set_menu(self.menu)

    def append_submenu(self, label, entries):
        """一个顶层项 + 一个子菜单。entries 为 (标签, 回调, *参数) 元组列表;
        标签为 None 时插一条分隔线。"""
        item = Gtk.MenuItem(label=label)
        sub = Gtk.Menu()
        for e in entries:
            if e[0] is None:
                sub.append(Gtk.SeparatorMenuItem())
                continue
            lab, cb, *extra = e
            sit = Gtk.MenuItem(label=lab)
            if cb:
                sit.connect("activate", cb, *extra)
            else:
                sit.set_sensitive(False)
            sub.append(sit)
        item.set_submenu(sub)
        self.menu.append(item)
        return item

    def append_item(self, label, callback=None, *args, sensitive=True, markup=False):
        item = Gtk.MenuItem()
        text = Gtk.Label()
        text.set_xalign(0)
        if markup:
            text.set_markup(label)
        else:
            text.set_text(label)
        item.add(text)
        item.set_sensitive(sensitive)
        if callback:
            item.connect('activate', callback, *args)
        self.menu.append(item)
        return item

    def append_status_item(self, level, label, callback=None, *args, sensitive=True, markup=False):
        item = Gtk.ImageMenuItem.new_with_label(label)
        dot = Gtk.Image.new_from_pixbuf(self.status_pixbuf(level))
        item.set_image(dot)
        item.set_always_show_image(True)
        item.set_sensitive(sensitive)
        if callback:
            item.connect('activate', callback, *args)
        self.menu.append(item)
        return item

    def status_color(self, level):
        return {
            "ok": (34, 197, 94),
            "warn": (250, 204, 21),
            "bad": (239, 68, 68),
        }.get(level, (250, 204, 21))

    def status_pixbuf(self, level):
        if level in self.dot_pixbufs:
            return self.dot_pixbufs[level]

        size = 14
        center = (size - 1) / 2
        radius = 5.4
        edge = 1.2
        red, green, blue = self.status_color(level)
        data = bytearray(size * size * 4)
        for y in range(size):
            for x in range(size):
                distance = ((x - center) ** 2 + (y - center) ** 2) ** 0.5
                offset = (y * size + x) * 4
                if distance <= radius:
                    alpha = 255
                elif distance <= radius + edge:
                    alpha = int(255 * (1 - (distance - radius) / edge))
                else:
                    alpha = 0
                data[offset] = red
                data[offset + 1] = green
                data[offset + 2] = blue
                data[offset + 3] = alpha

        pixbuf = GdkPixbuf.Pixbuf.new_from_bytes(
            GLib.Bytes.new(bytes(data)),
            GdkPixbuf.Colorspace.RGB,
            True,
            8,
            size,
            size,
            size * 4,
        )
        self.dot_pixbufs[level] = pixbuf
        return pixbuf
    
    def rebuild_menu(self):
        refresh_node_globals()
        # 清空
        for child in self.menu.get_children():
            self.menu.remove(child)
        
        # 标题
        self.append_item('<b>Arch-GPT-VPN 控制台</b>', markup=True)
        self.append_item('<span foreground="#93c5fd">主 USA-LAX-A1</span> · <span foreground="#c4b5fd">备 USA-LAX-A2 / NLD-AMS-A1 / NZL-AKL-A1</span>', markup=True)
        self.menu.append(Gtk.SeparatorMenuItem())
        
        # 状态
        status_text = "正常运行" if self.service_active else "服务未运行"
        status_level = "ok" if self.service_active else "bad"
        self.append_status_item(status_level, f"连接状态：{status_text}")
        
        SRC = {"pinned": "已钉住", "auto": "自动选路选中",
               "egress": "按实际出口 IP 判定", "config": "按配置文件推断"}
        if self.active_node:
            node = NODES.get(self.active_node, {})
            node_text = (f"当前节点：{self.active_node} · {node.get('label', '')}"
                         f" · {SRC.get(self.node_source, '')}")
            # 判定出来的节点被实测出口证伪时,必须**说出来**。
            # 原先只是把这行标黄,正文照样断言那个节点 —— 于是菜单上并排
            # 摆着两个互相矛盾的事实,谁也不知道该信哪个。
            if (re_match_ip(str(self.current_ip)) and node.get("ip")
                    and self.current_ip != node["ip"]):
                real = next((c for c, n in NODES.items()
                             if n.get("ip") == self.current_ip), None)
                node_text += ("\n    ⚠ 与实际出口不符：流量实走 "
                              + (real or self.current_ip)
                              + "，上面这个判定不可信")
                node_level = "bad"
            else:
                node_level = "ok" if self.current_ip == node.get("ip") else "warn"
        else:
            node_text = "当前节点：未知 · 运行时 API 不可达且出口 IP 未匹配,不做猜测"
            node_level = "bad"
        self.append_status_item(node_level, node_text)

        # 出问题时第一个要确认的就是"我现在用的是哪个号" —— 原先菜单里看不到,
        # 得去翻配置文件。名册在面板那边,本机只有 uuid,所以显示前 8 位;
        # 拿这 8 位到面板「用户管理」一搜即可对上。
        self.append_status_item(
            "bad" if self.identity_alert else ("ok" if self.identity else "warn"),
            f"本机身份：{self.identity or '读取失败'}"
            + ("  ⚠ 本轮运行期间被外部改动过" if self.identity_alert else ""))

        ip_text = f"出口 IP：{self.current_ip}"
        if self.current_ip in VPS_IPS:
            ip_text += " · 已通过"
            ip_level = "ok"
        elif self.current_ip in {"检测中...", "测试失败"}:
            ip_level = "warn"
        else:
            ip_level = "bad"
        self.append_status_item(ip_level, ip_text)

        mode_code = self.mode_status.get("mode", "proxy")
        mode_label = MODE_LABELS.get(mode_code, self.mode_status.get("label") or mode_code)
        mode_level = "ok" if mode_code in {"privacy", "tun"} and self.service_active else "warn"
        if not self.service_active:
            mode_level = "bad"
        self.append_status_item(mode_level, f"当前模式：{mode_label}")

        mode_out, _ = self.run_cmd("gsettings get org.gnome.system.proxy mode")
        manual_proxy = "manual" in mode_out
        tun_text = "已启用" if self.tun_active else "未启用"
        proxy_text = "开启（高级兜底）" if manual_proxy else "关闭"
        tun_level = "ok" if self.tun_active else ("warn" if mode_code == "proxy" else "bad")
        proxy_level = "warn" if manual_proxy else "ok"
        self.append_status_item(tun_level, f"TUN 路由层：{tun_text} · panai-freevpn")
        # 这一行既是状态也是开关。上一版把它做成纯显示、另开一个可点击行,
        # 结果用户点的是这行、没反应 —— 显示了就该能动,不该让人猜哪个是活的。
        self.append_status_item(
            proxy_level,
            f"系统代理：{proxy_text}　（点击切换 · 本层已退役，TUN 已接管全部流量）",
            self.toggle_system_proxy, manual_proxy)
        
        self.menu.append(Gtk.SeparatorMenuItem())

        self.append_item('<span foreground="#94a3b8">代理模式 · '
                         'TUN 路由层（二选一）</span>', markup=True)

        mode_descriptions = {
            "privacy": "TUN 接管全部公网流量，所有出口走 Xray",
            "tun": "TUN 接管系统流量，国内直连 / 国外代理，日常推荐",
        }
        for code in ("privacy", "tun"):
            selected = code == mode_code
            self.append_status_item(
                "ok" if selected else "warn",
                f"{MODE_LABELS[code]}：{mode_descriptions[code]}",
                self.select_mode,
                code,
            )



        self.menu.append(Gtk.SeparatorMenuItem())

        self.append_item('<span foreground="#94a3b8">节点选择（点击即切换，热切换不断流）</span>', markup=True)

        auto_on = self.node_source == "auto"
        self.append_status_item(
            "ok" if auto_on else "warn",
            "自动选路：由内核按探测延迟选最快的节点"
            + ("（当前）" if auto_on else "（点此撤销钉住）"),
            self.select_node, "AUTO")

        for code, node in NODES.items():
            selected = code == self.active_node
            role = "主节点" if code == DEFAULT_NODE else "备用"
            reach = self.node_reachable.get(code)  # True/False/None(未探测)
            dot = "● 在线" if reach else ("○ 不可达" if reach is False else "")
            if not node.get("enabled", True):
                level = "bad"
                health = "暂停"
            elif reach is False:
                level = "bad"
                health = "不可达"
            elif selected and self.current_ip == node["ip"]:
                level = "ok"
                health = "当前出口" + ("（已钉住）" if self.node_source == "pinned"
                                    else "（自动选中）" if self.node_source == "auto" else "")
            elif selected:
                level = "warn"
                health = "已选择，待检测"
            else:
                level = "ok" if reach else "warn"
                health = "可切换"
            tail = f' · {dot}' if dot and health not in ("不可达",) else ''
            self.append_status_item(
                level,
                f'{role}：{code} · {node["label"]} · {node["ip"]} · {health}{tail}',
                self.select_node,
                code,
            )
        
        self.menu.append(Gtk.SeparatorMenuItem())
        
        # 操作菜单
        # 顶层只放高频的两项,其余按"要做什么"收进三个子菜单。
        # 只读后台线程填好的缓存 —— 菜单渲染跑在 GTK 主线程上,
        # 在这里发起 SSH 会把界面卡住(本文件上方对身份解析已经这么处理过)。
        ids = self.identity_list or {}
        cur_name = self.identity_name
        self.append_submenu(
            f"🪪 出网身份：{cur_name or '读不到'}",
            [(f"{'● ' if n == cur_name else '○ '}{n}",
              (None if n == cur_name else self.switch_identity), n, u)
             for n, u in sorted(ids.items())]
            or [("（取不到名册,检查到面板的 SSH）", None)])
        self.append_submenu("🔧 诊断与修复", [
            ("一键排查修复（离线，自动修复常见故障）", self.diagnose_repair),
            ("详细连接测试（逐节点实测出口）", self.test_connection),
            ("立即刷新状态", lambda w: threading.Thread(
                target=self.update_status, daemon=True).start()),
            (None, None),
            ("查看实时日志", self.open_log),
            ("WebRTC 泄漏检测", self.open_webrtc_check),
        ])
        self.append_submenu("💾 配置备份与恢复", [
            ("一键备份当前配置", self.backup_config),
            ("查看已有备份", self.list_backups),
            ("从备份恢复（先演练，需确认）", self.restore_config),
        ])
        self.append_submenu("📋 复制代理地址", [
            (f"SOCKS5  127.0.0.1:{AUTO_SOCKS_PORT}", self.copy_socks),
            (f"HTTP    127.0.0.1:{AUTO_HTTP_PORT}", self.copy_http),
            (None, None),
            ("两者一起复制", self.copy_both),
            (None, None),
            ("节点专用端口一览", self.show_node_ports),
        ])
        self.append_submenu("⚙️ 高级", [
            ("打开配置文件", self.open_config),
            (None, None),
            ("重启 Xray / TUN 服务（会断开现有连接）", self.restart_service),
        ])
        self.menu.append(Gtk.SeparatorMenuItem())
        for label, cb in (("打开管理面板（账号 / 配额 / 审计）", self.open_panel_web),
                          ("打开运维文档", self.open_ops_doc)):
            item = Gtk.MenuItem(label=label)
            item.connect('activate', cb)
            self.menu.append(item)

        self.menu.append(Gtk.SeparatorMenuItem())

        quit_keep = Gtk.MenuItem(label="退出托盘（代理继续运行,仍可上网）")
        quit_keep.connect('activate', self.quit)
        self.menu.append(quit_keep)
        quit_stop = Gtk.MenuItem(label="退出并停止代理（断开 VPN,走直连）")
        quit_stop.connect('activate', self.quit_and_stop)
        self.menu.append(quit_stop)
        
        self.menu.show_all()

    def select_mode(self, widget, code):
        label = MODE_LABELS.get(code, code)
        def do_switch():
            self.notify(f"正在切换 → {label}")
            result = subprocess.run(
                ["/usr/bin/python3", MODE_SCRIPT, code],
                capture_output=True,
                text=True,
                timeout=120,
            )
            if result.returncode != 0:
                msg = result.stderr.strip() or result.stdout.strip() or "模式切换失败"
                self.notify(msg[:180])
                GLib.idle_add(self.show_dialog, "Arch-GPT-VPN ·模式切换失败", msg)
                return
            self.notify(f"已切换 → {label}")
            self.update_status()
        threading.Thread(target=do_switch, daemon=True).start()
        GLib.idle_add(self.rebuild_menu)
    
    def toggle_system_proxy(self, widget, is_on):
        # 切完立刻重画菜单:否则要等下一轮状态刷新(最长 30 秒)才看到变化,
        # 用户会以为没生效而反复点。
        GLib.timeout_add(400, lambda: (self.rebuild_menu(), False)[1])
        if is_on:
            self.run_cmd("gsettings set org.gnome.system.proxy mode 'none'")
            self.notify("系统代理已关闭")
        else:
            # 清单改为从客户端配置推导后,DEFAULT_NODE 不再保证存在
            # (那台被摘掉、或配置读不到时清单为空)。原来的 NODES[DEFAULT_NODE]
            # 会直接 KeyError,把"开系统代理"这个动作整个打断。
            node = (NODES.get(self.active_node) or NODES.get(DEFAULT_NODE)
                    or next(iter(NODES.values()), None))
            if node is None:
                self.notify("没有可用节点,系统代理未开启")
                return
            cmds = [
                "gsettings set org.gnome.system.proxy mode 'manual'",
                "gsettings set org.gnome.system.proxy use-same-proxy false",
                "gsettings set org.gnome.system.proxy autoconfig-url ''",
                "gsettings set org.gnome.system.proxy ignore-hosts ['localhost','127.0.0.0/8','::1','10.0.0.0/8','172.16.0.0/12','192.168.0.0/16','100.64.0.0/10','*.local']",
                "gsettings set org.gnome.system.proxy.http enabled true",
                "gsettings set org.gnome.system.proxy.http host '127.0.0.1'",
                f"gsettings set org.gnome.system.proxy.http port {AUTO_HTTP_PORT}",
                "gsettings set org.gnome.system.proxy.https host '127.0.0.1'",
                f"gsettings set org.gnome.system.proxy.https port {AUTO_HTTP_PORT}",
                "gsettings set org.gnome.system.proxy.socks host '127.0.0.1'",
                f"gsettings set org.gnome.system.proxy.socks port {AUTO_SOCKS_PORT}",
            ]
            for c in cmds: self.run_cmd(c)
            self.notify(f"系统代理已开启 → {self.active_node}")
        GLib.idle_add(self.rebuild_menu)

    def hot_switch(self, code):
        """经运行时 API 改选出口:不重启进程、已有连接不中断、也不需要 root。
        code 为 AUTO 时撤销钉住,回到 leastPing 自动选路。

        前提是流量真的走得到 balancer。routing 里若有一条无条件规则把
        socks-auto 直接钉到某个 outboundTag,balancer 就收不到这股流量,
        这时 `xray api bo` **照样返回 0**,出口却纹丝不动 —— 而托盘会据此
        报"已切换出口 →(热切换,已有连接不中断)"。

        2026-09-08 查到的那个 USA-LAX-A1 override 残留正是这么来的:
        有人切过一次 A1,托盘说切好了,流量从头到尾在 A2。
        报告 API 的退出码,不等于报告那件事真的发生了。
        """
        try:
            with open("/etc/xray-client/config.json", "r", encoding="utf-8") as f:
                kind, target = auto_inbound_route(json.load(f))
        except Exception:
            kind = target = None
        if kind == "outbound":
            return False, (f"自动入口已被 routing 直接钉在 {target},"
                           f"balancer 收不到这股流量 —— 改 balancer 不会动出口。"
                           f"要换节点得改那条规则,走下面的重启路径。")
        arg = "-r" if code == "AUTO" else code
        out, rc = self.run_cmd(
            f"/usr/local/bin/xray api bo -s=127.0.0.1:10855 -b=auto {arg}", timeout=10)
        return rc == 0, out

    def confirm_restart_switch(self, code, label, err):
        """热切换不可用时才问。回落路径要重启 Xray,已有连接会全断 ——
        这正是此前造成断网的动作,所以绝不静默执行。"""
        dlg = Gtk.MessageDialog(
            modal=True, message_type=Gtk.MessageType.WARNING,
            buttons=Gtk.ButtonsType.NONE,
            text=f"无法热切换到 {label}")
        dlg.format_secondary_text(
            "运行时 API（127.0.0.1:10855）不可达，通常是 /etc/xray-client/config.json 里的 "
            "api / observatory / routing.balancers 段丢失。\n\n"
            "退而求其次的办法是改配置再重启 Xray —— 但重启会把当前所有连接全部断开，"
            "包括正在进行的会话。\n\n"
            f"错误：{(err or '')[:200]}")
        dlg.add_button("取消（保持现状）", Gtk.ResponseType.CANCEL)
        dlg.add_button("仍要切换（会断流）", Gtk.ResponseType.OK)
        dlg.set_default_response(Gtk.ResponseType.CANCEL)
        resp = dlg.run()
        dlg.destroy()
        if resp != Gtk.ResponseType.OK or code == "AUTO":
            return

        def do_restart():
            r = subprocess.run(["pkexec", "/usr/bin/python3", SWITCH_SCRIPT, code],
                               capture_output=True, text=True, timeout=45)
            if r.returncode != 0:
                msg = r.stderr.strip() or r.stdout.strip() or "切换失败"
                self.notify(msg[:180])
                GLib.idle_add(self.show_dialog, "Arch-GPT-VPN ·切换失败", msg)
                return
            self.notify(f"已切换出口 → {label}（经重启）")
            self.update_status()
        threading.Thread(target=do_restart, daemon=True).start()

    def select_node(self, widget, code):
        node = NODES.get(code, {}) if code != "AUTO" else {}
        if code != "AUTO" and not node.get("enabled", True):
            msg = (
                f"{code} · {node['ip']} 当前未启用，已暂停切换。\n\n"
                "请先在托盘脚本中恢复 enabled 状态，再重新切换。"
            )
            self.notify(f"{code} 当前未启用，未切换")
            GLib.idle_add(self.show_dialog, "Arch-GPT-VPN ·节点未启用", msg)
            return
        label = "自动选路" if code == "AUTO" else f"{code} · {node.get('label', '')}"

        def do_switch():
            self.notify(f"正在切换出口 → {label}")
            ok, out = self.hot_switch(code)
            if ok:
                self.notify(f"已切换出口 → {label}（热切换，未重启，已有连接不中断）")
                self.update_status()
                return
            GLib.idle_add(self.confirm_restart_switch, code, label, out)
        threading.Thread(target=do_switch, daemon=True).start()
    
    def test_connection(self, widget):
        def do_test():
            self.notify("正在执行详细连接测试...")
            result = subprocess.run(
                ["/usr/bin/python3", DIAG_SCRIPT],
                capture_output=True,
                text=True,
                timeout=90,
            )
            out = result.stdout.strip() or result.stderr.strip() or "测试失败"
            GLib.idle_add(self.show_dialog, "Arch-GPT-VPN ·连接测试", out)
        threading.Thread(target=do_test, daemon=True).start()
    
    def show_dialog(self, title, msg):
        dialog = Gtk.Dialog(title=title, flags=Gtk.DialogFlags.MODAL)
        dialog.set_title(title)
        dialog.set_default_size(980, 720)
        dialog.set_resizable(True)
        dialog.add_button("关闭", Gtk.ResponseType.CLOSE)

        text = Gtk.TextView()
        text.set_editable(False)
        text.set_cursor_visible(False)
        text.set_monospace(True)
        text.set_wrap_mode(Gtk.WrapMode.WORD_CHAR)
        text.get_buffer().set_text(msg)

        scroll = Gtk.ScrolledWindow()
        scroll.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
        scroll.add(text)

        content = dialog.get_content_area()
        content.set_border_width(12)
        content.pack_start(scroll, True, True, 0)
        dialog.show_all()
        dialog.run()
        dialog.destroy()
















    
    # 这一层已退役:TUN 接管全部流量后,gsettings 系统代理不再参与转发。
    # 实测清空代理环境变量后 TUN 单独跑通 google/github/ipify,出口 IP 一致。
    GSETTINGS_PROXY_RETIRED = True

    def set_manual_proxy(self):
        """已退役,不再启用 gsettings 系统代理。

        保留函数而不是删掉:调用点消失会让人以为是漏改。真要恢复这一层,
        把下面这行 return 去掉即可 —— 但先想清楚为什么需要三套并存。
        """
        return

    def _set_manual_proxy_legacy(self):
        """系统代理 -> 手动 10809/10808(本机浏览器命根子;纯本地,离线可用)。"""
        for c in (
            "gsettings set org.gnome.system.proxy mode manual",
            "gsettings set org.gnome.system.proxy.http host 127.0.0.1",
            "gsettings set org.gnome.system.proxy.http port 10809",
            "gsettings set org.gnome.system.proxy.https host 127.0.0.1",
            "gsettings set org.gnome.system.proxy.https port 10809",
            "gsettings set org.gnome.system.proxy.socks host 127.0.0.1",
            "gsettings set org.gnome.system.proxy.socks port 10808",
        ):
            self.run_cmd(c)

    REPAIR_HELPER = "/usr/local/bin/panai-freevpn-repair-root"
    REPAIR_CONTRACT = "panai-repair/2 no-node-change"

    def _repair_helper_ok(self):
        """机器上装的特权脚本是不是修好的那版。

        必须读文件内容判断,**不能**用 `--version` 去问它:旧版没有子命令,
        任何参数都会被忽略,然后它照样执行那个破坏性的重置
        (`xray-default lax` → 换掉用户选的节点 + 把自动选路规则删掉,
        换成指向不存在出站的规则)。问一句话的代价是触发一次故障。
        """
        try:
            return self.REPAIR_CONTRACT in Path(self.REPAIR_HELPER).read_text(
                encoding="utf-8", errors="ignore")
        except Exception:
            return False

    def diagnose_repair(self, widget):
        """离线排查修复:全程本地检查,不发任何网络请求,断网也能用。

        判据与处置都在 vpn_selfcheck 模块里,由测试覆盖。这里只做三件事:
        跑一遍、按结果决定要不要调特权脚本、把结果讲给人听。
        """
        def work():
            import time as _t
            self.notify("开始离线排查修复…（全程不联网）")
            try:
                sys.path.insert(0, str(APP_DIR))
                import vpn_selfcheck as sc
                import importlib
                importlib.reload(sc)
            except Exception as exc:
                GLib.idle_add(self.show_dialog, "Arch-GPT-VPN ·离线排查修复",
                              f"自检模块加载失败:{type(exc).__name__}: {exc}\n"
                              f"(应为 {APP_DIR}/vpn_selfcheck.py)")
                return

            mode_state = str(APP_DIR / "mode.json")
            before = sc.collect(mode_state=mode_state)
            wanted = []
            for r in before:
                if r.failed and r.repair and r.repair not in wanted:
                    wanted.append(r.repair)

            acted, blocked = [], []
            if wanted:
                if not self._repair_helper_ok():
                    # 装的是旧版。宁可不修,也不能调它 —— 它会把用户选的节点
                    # 换掉,还可能换成一个不存在的出站(2026-09-07 就是这么坏的)。
                    blocked = wanted
                else:
                    flags = {"restart_xray": "--restart-xray",
                             "restart_tun": "--restart-tun",
                             "stop_tun": "--stop-tun",
                             "restore_balancer": "--restore-balancer"}
                    argv = [flags[w] for w in wanted if w in flags]
                    if argv:
                        out, _ = self.run_cmd(
                            "sudo -n %s %s" % (self.REPAIR_HELPER, " ".join(argv)),
                            timeout=90)
                        acted = argv
                        _t.sleep(2)

            after = sc.collect(mode_state=mode_state) if acted else before
            head, fatal, degraded, unknown = sc.summarize(after)

            lines = ["【离线排查修复】(全程未联网)", "", sc.format_report(after), ""]
            if acted:
                lines.append("已执行:" + "、".join(acted))
            elif blocked:
                lines += [
                    "⚠ 检出问题但**未自动处置**:机器上装的特权脚本是旧版。",
                    "",
                    "旧版会把你选定的出口节点重置成 LA1,并把自动选路规则删掉、",
                    "换成一条指向不存在出站的规则 —— 2026-09-07 就是这么坏的。",
                    "在它被替换之前,托盘不会调用它。",
                    "",
                    "安装修好的版本(一次即可):",
                    f"  sudo install -m755 {APP_DIR}/panai-freevpn-repair-root \\",
                    f"       {self.REPAIR_HELPER}",
                ]
            else:
                lines.append("无需处置。")
            lines += ["", "本次不改动你选定的出口节点,也不改模式。",
                      "换节点请用「切换节点」菜单;联网侧实测见「详细连接测试」。"]

            self.notify("排查完成" + ("，全绿 ✅" if not fatal and not degraded
                                     else "，请看详情弹窗"))
            GLib.idle_add(self.show_dialog, "Arch-GPT-VPN ·离线排查修复",
                          "\n".join(lines))
            self.update_status()

        threading.Thread(target=work, daemon=True).start()

    # ---------------- 配置备份与恢复 ----------------
    def _backup_mod(self):
        sys.path.insert(0, str(APP_DIR))
        import vpn_backup as vb
        import importlib
        importlib.reload(vb)
        return vb

    def backup_config(self, widget):
        """一键备份。用户身份跑读不到 /etc/sing-box,产出的是**部分备份** ——
        这件事必须在界面上说出来,不能让人以为手里有全套。"""
        def work():
            try:
                vb = self._backup_mod()
                tgz, man = vb.create()
            except Exception as exc:
                GLib.idle_add(self.show_dialog, "配置备份",
                              f"备份失败:{type(exc).__name__}: {exc}")
                return
            lines = ["【配置备份完成】", "",
                     f"文件:{tgz}",
                     f"类型:{'部分备份' if man['partial'] else '完整备份'}",
                     f"收进 {len(man['files'])} 个文件", ""]
            for f in man["files"]:
                lines.append(f"  ✅ {f['path']}")
            if man["missing"]:
                lines += ["", "以下没能收进来:"]
                for m in man["missing"]:
                    lines.append(f"  ⚠ {m['path']}")
                    lines.append(f"       {m['why']} —— {m['reason']}")
                lines += ["",
                          "这是**部分备份**。要拿到完整的,请在终端执行:",
                          f"  sudo python3 {APP_DIR}/vpn_backup.py backup"]
            hold, drop = vb.prune(apply=True)
            lines += ["", f"保留策略:最多 {vb.KEEP} 份且都在 3 个月内"
                          f"（现存 {len(hold)} 份，本次清掉 {len(drop)} 份）"]
            self.notify("配置备份完成" + ("（部分）" if man["partial"] else ""))
            GLib.idle_add(self.show_dialog, "Arch-GPT-VPN · 配置备份", "\n".join(lines))
        threading.Thread(target=work, daemon=True).start()

    def list_backups(self, widget):
        def work():
            try:
                vb = self._backup_mod()
                items = sorted(vb.BACKUP_DIR.glob("panai-config-*.tar.gz"), reverse=True)
            except Exception as exc:
                GLib.idle_add(self.show_dialog, "已有备份", f"读取失败:{exc}")
                return
            if not items:
                GLib.idle_add(self.show_dialog, "已有备份",
                              "还没有备份。用「一键备份当前配置」做一个。")
                return
            lines = [f"备份目录:{vb.BACKUP_DIR}", ""]
            for p in items:
                try:
                    m = vb.read_manifest(p)
                    ok, _ = vb.verify(p)
                    lines.append(
                        f"{'✅' if ok else '❌'} {p.name}\n"
                        f"     {'部分' if m.get('partial') else '完整'} · "
                        f"{len(m.get('files', []))} 个文件 · "
                        f"{'校验通过' if ok else '校验不通过,不可用于恢复'}"
                        + (f" · {m['note']}" if m.get("note") else ""))
                except Exception as exc:
                    lines.append(f"❌ {p.name}\n     读不到清单:{type(exc).__name__}")
            GLib.idle_add(self.show_dialog, "Arch-GPT-VPN · 已有备份", "\n".join(lines))
        threading.Thread(target=work, daemon=True).start()

    def restore_config(self, widget):
        """恢复。**先演练给人看,确认后才写回。**

        恢复是会改动生产配置的动作,而且改的是"能不能上网"这一层。
        直接写回一份没验过的配置,后果是服务以坏配置反复起停 ——
        RUNBOOK 第 2 节写着"配置校验不过就不要重启"。
        所以流程固定为:验包 → 验 xray 配置 → 演练给人看 → 确认 → 拍快照 → 写回。
        """
        def work():
            try:
                vb = self._backup_mod()
                items = sorted(vb.BACKUP_DIR.glob("panai-config-*.tar.gz"), reverse=True)
            except Exception as exc:
                GLib.idle_add(self.show_dialog, "从备份恢复", f"读取失败:{exc}")
                return
            if not items:
                GLib.idle_add(self.show_dialog, "从备份恢复", "还没有任何备份。")
                return
            newest = items[0]
            ok, log = vb.restore(newest, dry_run=True)
            body = "\n".join(log)
            if not ok:
                GLib.idle_add(self.show_dialog, "从备份恢复 · 演练未通过",
                              body + "\n\n未做任何改动。")
                return
            GLib.idle_add(self._confirm_restore, newest, body)
        threading.Thread(target=work, daemon=True).start()

    def _confirm_restore(self, path, preview):
        d = Gtk.MessageDialog(transient_for=None, flags=0,
                              message_type=Gtk.MessageType.WARNING,
                              buttons=Gtk.ButtonsType.OK_CANCEL,
                              text="从备份恢复配置?")
        # 纯文本对话框不渲染 markdown。写 ** 只会把星号原样显示出来 ——
        # 本项目在托盘确认框上栽过一次,这里不再用任何标记语法。
        d.format_secondary_text(
            f"将用 {path.name} 覆盖当前配置。\n"
            f"写回前会自动给现状拍一张快照,可以再撤销回来。\n"
            f"需要 root 的文件若写不进去会逐条列出,不会假装成功。\n\n"
            + preview[:1200])
        resp = d.run(); d.destroy()
        if resp != Gtk.ResponseType.OK:
            self.notify("已取消,未做任何改动")
            return
        def work():
            vb = self._backup_mod()
            ok, log = vb.restore(path, dry_run=False)
            self.notify("配置恢复完成" if ok else "配置恢复未完全成功,请看详情")
            GLib.idle_add(self.show_dialog, "Arch-GPT-VPN · 配置恢复",
                          "\n".join(log) +
                          "\n\n恢复后建议跑一次「一键排查修复」确认状态。")
            self.update_status()
        threading.Thread(target=work, daemon=True).start()

    def restart_service(self, widget):
        self.run_cmd("pkexec systemctl restart xray-client", timeout=15)
        if self.tun_active:
            self.run_cmd("pkexec systemctl restart panai-freevpn-xray-tun.service", timeout=15)
            self.notify("Xray 与 TUN 服务已重启")
        else:
            self.notify("Xray 服务已重启")
        threading.Thread(target=self.update_status, daemon=True).start()
    
    def local_identity_file(self):
        """从 /etc/xray-client/identity.json 读当前身份(账号名 + uuid 指纹)。

        为什么需要这个文件:托盘以普通用户身份运行,而 config.json 是 600 root:root ——
        local_uuid() 打开它会 PermissionError,被 except 吞掉后返回 None,
        于是托盘一直显示**上次缓存的名字**,连"身份被外部改动"告警都永远不会触发。
        一个读不到真相却照常显示旧值的界面,比显示"读不到"危险得多。

        文件由 scripts/switch-local-identity.py 写,644 可读,
        只含账号名与 uuid 的 sha256 前 12 位 —— 不含任何凭据。
        """
        try:
            d = json.loads(Path("/etc/xray-client/identity.json")
                           .read_text(encoding="utf-8"))
            return d.get("name") or None, d.get("uuid_fp") or None
        except Exception:
            return None, None

    def local_uuid(self):
        """本机当前用哪个 uuid 出网。读不到返回 None(权限或文件缺失)。"""
        try:
            with open("/etc/xray-client/config.json", "r", encoding="utf-8") as f:
                cfg = json.load(f)
            for o in cfg.get("outbounds", []):
                if o.get("protocol") == "vless":
                    for v in (o.get("settings") or {}).get("vnext") or []:
                        for u in v.get("users") or []:
                            if u.get("id"):
                                return u["id"]
        except Exception:
            pass
        return None

    def resolve_identity(self):
        """uuid -> 账号名。只在后台线程里调用。

        缓存以 uuid 为键:身份一变缓存自然失效,不必手动清理;
        命中缓存就完全不走网络,菜单每次弹出都不会因此变慢。
        """
        uid = self.local_uuid()
        if not uid:
            return None
        cache = {}
        try:
            cache = json.loads(IDENTITY_CACHE.read_text(encoding="utf-8"))
        except Exception:
            pass
        if uid in cache:
            return cache[uid]
        name = None
        try:
            r = subprocess.run(
                ["ssh", "-i", str(Path.home() / ".ssh/id_ed25519"),
                 "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
                 "-o", "ConnectTimeout=6",
                 "-o", f"UserKnownHostsFile={Path.home()}/.ssh/known_hosts",
                 f"root@{PANEL_HOST}",
                 "python3 -c \"import json,sys;r=json.load("
                 "open('/etc/panai-panel/roster.json'));"
                 "print((r.get(sys.argv[1]) or {}).get('name') or '')\" " + uid],
                capture_output=True, text=True, timeout=20)
            name = (r.stdout or "").strip() or None
        except Exception:
            name = None
        if name:
            cache[uid] = name
            try:
                IDENTITY_CACHE.parent.mkdir(parents=True, exist_ok=True)
                IDENTITY_CACHE.write_text(json.dumps(cache, ensure_ascii=False),
                                          encoding="utf-8")
            except Exception:
                pass
        return name

    @property
    def identity(self):
        """菜单里显示的身份。解析不到就回落到 uuid 前 8 位 ——
        那仍然能拿去面板搜到,比显示"未知"有用。"""
        if self.identity_name:
            return self.identity_name
        uid = self.local_uuid()
        return uid[:8] if uid else None

    def copy_both(self, widget):
        text = (f"SOCKS5  127.0.0.1:{AUTO_SOCKS_PORT}\n"
                f"HTTP    127.0.0.1:{AUTO_HTTP_PORT}")
        self.run_cmd(f"printf %s {shlex.quote(text)} | xclip -selection clipboard")
        self.notify("已复制 SOCKS5 与 HTTP 代理地址")

    def show_node_ports(self, widget):
        """四个节点各自的专用端口。走这些端口可以绕开自动选路,直连指定节点 ——
        排查"某个节点是不是坏了"时最直接的办法。"""
        lines = ["自动选路(受配额守护与手动钉住影响):",
                 f"    SOCKS5  127.0.0.1:{AUTO_SOCKS_PORT}",
                 f"    HTTP    127.0.0.1:{AUTO_HTTP_PORT}",
                 "",
                 "节点专用端口(固定直连该节点,不受选路影响):"]
        for code, node in NODES.items():
            s, h = node.get("socks"), node.get("http")
            if s:
                lines.append(f"    {code:12} SOCKS5 {s}   HTTP {h or '-'}   → {node.get('ip','')}")
        lines += ["", "用法示例:",
                  f"    curl --socks5-hostname 127.0.0.1:{AUTO_SOCKS_PORT} https://api.ipify.org"]
        self.show_dialog("Arch-GPT-VPN · 代理端口一览", "\n".join(lines))

    def open_ops_doc(self, widget):
        for p in DEFAULT_TEMPLATE_PATHS:
            if p.is_file():
                subprocess.Popen(["xdg-open", str(p)])
                return
        self.notify("未找到运维文档(~/下载/PanAI-FreeVPN-运维管理文档.html)")

    def copy_socks(self, widget):
        socks_port, _ = self.get_active_ports()
        text = f"127.0.0.1:{socks_port}"
        self.run_cmd(f"echo -n '{text}' | xclip -selection clipboard 2>/dev/null || echo -n '{text}' | xsel -ib 2>/dev/null")
        self.notify(f"已复制: {text}")

    def copy_http(self, widget):
        text = "127.0.0.1:10809"
        self.run_cmd(f"echo -n '{text}' | xclip -selection clipboard 2>/dev/null || echo -n '{text}' | xsel -ib 2>/dev/null")
        self.notify(f"已复制 HTTP 代理: {text}")
    
    def open_config(self, widget):
        subprocess.Popen(["gnome-terminal", "--", "bash", "-c", "sudo nano /etc/xray-client/config.json; read -p '按回车关闭...'"])
    
    def open_panel_web(self, widget):
        # 新的统一管理面板(Arch-GPT-VPN,节点 93,取代已退役的本机 8770)
        subprocess.Popen(["xdg-open", PANEL_URL])

    def open_log(self, widget):
        subprocess.Popen(["gnome-terminal", "--", "bash", "-c", "sudo journalctl -u xray-client -u panai-freevpn-xray-tun.service -f"])

    def check_remote_port(self, host, port, timeout=3):
        try:
            with socket.create_connection((host, port), timeout=timeout):
                return True
        except OSError:
            return False
    

    def open_webrtc_check(self, widget):
        if not WEBRTC_CHECK.exists():
            self.notify(f"WebRTC 检测页不存在: {WEBRTC_CHECK}")
            return
        self.ensure_webrtc_server()
        subprocess.Popen(["xdg-open", WEBRTC_URL])
    
    def notify(self, msg):
        subprocess.Popen(["notify-send", "Arch-GPT-VPN", msg, "-i", "network-vpn"])
    
    def quit(self, widget):
        Gtk.main_quit()

    def quit_and_stop(self, widget):
        """退出托盘并停止代理(断开 VPN),系统代理设回 none 走直连。二次确认防误点。"""
        dlg = Gtk.MessageDialog(
            transient_for=None, modal=True,
            message_type=Gtk.MessageType.QUESTION, buttons=Gtk.ButtonsType.YES_NO,
            text="退出并停止代理(断开 VPN)?",
        )
        dlg.format_secondary_text(
            "将停止 xray-client 与 TUN 并切回直连。之后浏览器走本地真实网络,"
            "可能打不开被墙的站点。确定?")
        resp = dlg.run()
        dlg.destroy()
        if resp != Gtk.ResponseType.YES:
            return
        # 免密停止;手动代理会指向死口 -> 设回 none 让浏览器直连
        self.run_cmd("sudo -n /usr/local/bin/panai-freevpn-stop-root", timeout=30)
        self.run_cmd("gsettings set org.gnome.system.proxy mode none")
        self.notify("已断开 VPN 并停止代理,走直连。托盘退出。")
        Gtk.main_quit()

if __name__ == "__main__":
    try:
        current_pid = os.getpid()
        result = subprocess.run(
            ["ps", "-C", "python3", "-o", "pid=,args="],
            capture_output=True,
            text=True,
            timeout=3,
        )
        for line in result.stdout.splitlines():
            parts = line.strip().split(None, 1)
            if len(parts) != 2:
                continue
            pid = int(parts[0])
            if pid != current_pid and SCRIPT_PATH in parts[1]:
                os.kill(pid, signal.SIGTERM)
        time.sleep(0.2)
    except Exception:
        pass
    app = ArchITokenVPNTray()
    try:
        Gtk.main()
    except KeyboardInterrupt:
        pass
