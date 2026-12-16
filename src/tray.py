#!/usr/bin/env python3
# PanAI-FreeVPN · 桌面托盘指示器
# 依赖: python3-gi, gir1.2-ayatanaappindicator3-0.1

import gi, os, signal, subprocess, threading, time, urllib.request, socket, json, warnings, re, tempfile, sys
import http.server
import concurrent.futures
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
OUTBOUND_TO_NODE = {}
APP_DIR = Path(__file__).resolve().parent
DOWNLOAD_DIR = Path.home() / "下载"
REGISTRY_PATH = APP_DIR / "nodes.json"
# 手动钉住的持久化记录。故障转移守护(root,每分钟)读同一个文件 ——
# 改这里要同步改 /usr/local/lib/panai-freevpn/quota-failover.py 的 PIN_PATH。
PIN_PATH = APP_DIR / "pinned-node.json"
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
from xray_routing import auto_inbound_route, auto_pinned_to  # noqa: E402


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


# 节点清单的推导实现在 panai_nodes.py —— 托盘与 vpn-diagnose 共用一份。
# 各自抄一份的后果已经见过:同一台机器上三份写死的清单,过期到三个不同年代。
import panai_nodes
from panai_nodes import CLIENT_CONFIG
from tray_observation import (
    balancer_route,
    connection_status,
    identity_name as verified_identity_name,
    probe_node_exit,
    runtime_identity_fp,
)

# 面板宿主机。它恰好也是 USA-LAX-A1,但这是**两个概念**:节点清单是推导出来的,
# 面板地址是固定的运维入口。混在一起写死,就分不清哪个 IP 该随节点增减而变。
PANEL_HOST = "192.0.2.231"
PANEL_URL = "https://vpn.arch-gpt.com/"


def load_nodes():
    return {code: normalized_node(code, node)
            for code, node in panai_nodes.load_nodes(REGISTRY_PATH).items()}


def refresh_node_globals():
    global NODES, OUTBOUND_TO_NODE
    NODES = load_nodes()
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

        self.current_ip = "待检测"
        self.service_active = None
        self.tun_active = False
        self.mode_status = {}
        self.active_node = None
        self.node_source = "unknown"
        self.identity_name = None
        self.identity_list = {}
        self.last_identity_fp = None
        self.identity_verified = False
        self.status_refresh = threading.Event()
        self.status_revision = 0
        self.status_time = None
        self.connection_level = "warn"
        self.connection_text = "正在检测"
        self.observed_node = None
        self.active_operation = None
        self.identity_alert = False
        self.node_reachable = {}        # code -> bool/None，节点专用代理的真实出口核验
        self.webrtc_server = None
        self.settings_window = None
        self.dot_pixbufs = {}
        self.install_theme()
        self.ensure_webrtc_server()
        self.build_menu()
        self.render_indicator()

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
        `proxy-la` 的规则,而配置里的出站叫 USA-LAX-A1/A2、NZL-AKL-A1。
        服务照样 active、端口照样监听 —— 只看这两样什么都发现不了,
        必须核对路由指向的出站是否真的存在。
        """
        try:
            with CLIENT_CONFIG.open(encoding="utf-8") as f:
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
        return balancer_route(out, OUTBOUND_TO_NODE)

    def get_active_node_code(self, current_ip, system_proxy):
        """反馈选路及证据来源，实测出口在状态中单独展示。"""
        kind = target = None
        try:
            with CLIENT_CONFIG.open(encoding="utf-8") as f:
                config = json.load(f)
            kind, target = auto_inbound_route(config)
        except Exception:
            config = None

        if kind == "outbound":
            code = OUTBOUND_TO_NODE.get(target)
            if code:
                return code, "config-pin"

        if (kind, target) == ("balancer", "auto") or config is None:
            # 配置不可读时仍可展示均衡器选择，由实测出口验证最终流向。
            override, selected = self.balancer_selection()
            if override:
                return override, "pinned"
            if selected:
                return selected, "auto"

        for code, node in NODES.items():
            if node.get("ip") and current_ip == node["ip"]:
                return code, "egress"

        if system_proxy == "manual":
            socks_port = self.read_gsetting("org.gnome.system.proxy.socks port")
            for code, node in NODES.items():
                if socks_port == str(node["socks"]):
                    return code, "config"
        return None, "unknown"

    def get_active_ports(self):
        return AUTO_SOCKS_PORT, AUTO_HTTP_PORT
    
    def get_proxy_ip(self, mode, tun_active):
        if mode in {"privacy", "tun"} and tun_active:
            commands = [
                "curl -fsS --connect-timeout 3 --max-time 8 --noproxy '*' -4 https://api.ipify.org",
                "curl -fsS --connect-timeout 3 --max-time 8 --noproxy '*' -4 https://ifconfig.me",
                "curl -fsS --connect-timeout 3 --max-time 8 --noproxy '*' -4 https://1.1.1.1/cdn-cgi/trace | awk -F= '/^ip=/{print $2; exit}'",
            ]
        else:
            socks_port, _ = self.get_active_ports()
            commands = [
                f"curl -fsS --connect-timeout 3 --max-time 8 --noproxy '' --socks5-hostname 127.0.0.1:{socks_port} -4 https://api.ipify.org",
                f"curl -fsS --connect-timeout 3 --max-time 8 --noproxy '' --socks5-hostname 127.0.0.1:{socks_port} -4 https://ifconfig.me",
                f"curl -fsS --connect-timeout 3 --max-time 8 --noproxy '' --socks5-hostname 127.0.0.1:{socks_port} -4 https://1.1.1.1/cdn-cgi/trace | awk -F= '/^ip=/{{print $2; exit}}'",
            ]
        for cmd in commands:
            out, rc = self.run_cmd(cmd, timeout=10)
            if rc == 0 and out and re_match_ip(out.strip()):
                return out.strip()
        return None
    
    def update_status(self):
        revision = self.status_revision
        refresh_node_globals()
        service_active = self.check_service()
        mode_status = self.get_mode_status()
        mode = mode_status.get("mode")
        tun_active = bool(mode_status.get("tun_active") and mode_status.get("tun_interface_exists", True))
        socks_port, http_port = self.get_active_ports()
        socks_ok = self.check_port(socks_port)
        http_ok = self.check_port(http_port)
        ip = self.get_proxy_ip(mode, tun_active) if service_active and socks_ok else None
        status_time = datetime.now()
        active_node, source = self.get_active_node_code(ip, mode_status.get("system_proxy"))
        nodes = NODES.copy()
        observed_node = next((code for code, node in nodes.items()
                              if ip and node.get("ip") == ip), None)
        level, description = connection_status(
            service_active, mode, tun_active, socks_ok, http_ok, active_node, observed_node,
        )

        GLib.idle_add(self.apply_status, revision, {
            "service_active": service_active, "mode_status": mode_status, "tun_active": tun_active,
            "current_ip": ip or ("未测到" if service_active else "服务未运行"),
            "active_node": active_node, "node_source": source, "observed_node": observed_node,
            "connection_level": level, "connection_text": description,
            "status_time": status_time,
        })

        fp_now = runtime_identity_fp(nodes)
        identity = (verified_identity_name(fp_now) or f"身份指纹 {fp_now[:12]}") if fp_now else "身份暂无法核验"
        identities = self.identity_list or self.list_identities()
        items = {code: node for code, node in nodes.items() if node.get("enabled", True)}
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            reachable = dict(zip(items, pool.map(probe_node_exit, items.values())))
        GLib.idle_add(self.apply_status, revision, {
            "identity_verified": fp_now is not None, "identity_name": identity,
            "identity_list": identities, "node_reachable": reachable,
        }, fp_now)

    def apply_status(self, revision, values, fingerprint=None):
        if revision != self.status_revision or self.active_operation:
            return False
        if fingerprint:
            if self.last_identity_fp and fingerprint != self.last_identity_fp:
                self.identity_alert = True
                self.notify("本机出网身份已变化，请核对当前身份")
            self.last_identity_fp = fingerprint
        self.__dict__.update(values)
        self.render_indicator()
        self.rebuild_menu()
        return False

    def render_indicator(self):
        tag = self.observed_node if self.connection_level == "ok" else self.connection_text
        if self.connection_level == "ok" and self.node_source in {"pinned", "config-pin"}:
            tag += " 📌"
        icon, dot = {
            "ok": ("network-vpn-symbolic", "🟢"),
            "warn": ("network-vpn-acquiring-symbolic", "🟡"),
            "bad": ("network-vpn-disconnected-symbolic", "🔴"),
        }[self.connection_level]
        self.indicator.set_icon_full(icon, self.connection_text)
        self.indicator.set_label(f" {dot} {tag}", "")
        self.indicator.set_title(f"Arch-GPT-VPN · {self.connection_text} · {self.current_ip}")

    def request_status_refresh(self):
        self.status_refresh.set()

    def status_loop(self):
        while True:
            self.status_refresh.clear()
            try:
                self.update_status()
            except Exception as exc:
                print(f"[tray] 状态检测失败 ({type(exc).__name__})", file=sys.stderr)
            self.status_refresh.wait(CHECK_INTERVAL)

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

    def append_status_item(self, level, label, callback=None, *args, sensitive=True):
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
        if self.settings_window is not None:
            self.settings_window.refresh(NODES)
        for child in self.menu.get_children():
            self.menu.remove(child)

        can_switch = self.active_operation is None
        self.append_item('<b>Arch-GPT-VPN 控制台</b>', markup=True)
        self.append_status_item(self.connection_level, self.connection_text, sensitive=False)
        self.append_item("打开设置…", self.open_settings)
        route_sources = {
            "pinned": "均衡器已固定", "auto": "均衡器自动选择",
            "config-pin": "自动入口配置已固定", "config": "按本机配置推断",
        }
        if can_switch and self.active_node and self.node_source in route_sources:
            route = f"{self.active_node} · {route_sources[self.node_source]}"
        else:
            route = "待确认"
        self.append_item(f"当前选路  {route}", sensitive=False)
        exit_text = f"{self.observed_node} · {self.current_ip}" if self.observed_node else self.current_ip
        if self.status_time:
            exit_text += f' · {self.status_time:%H:%M:%S}'
        self.append_item(f"最近实测出口  {exit_text}", sensitive=False)
        self.menu.append(Gtk.SeparatorMenuItem())

        self.append_status_item(
            "bad" if self.identity_alert else ("ok" if self.identity_verified else "warn"),
            f"本机身份  {self.identity or '待确认'}"
            + ("  ⚠ 本轮运行期间被外部改动过" if self.identity_alert else ""))

        mode_code = self.mode_status.get("mode")
        mode_label = MODE_LABELS.get(mode_code, self.mode_status.get("label") or "待确认")
        self.append_item(f"当前模式  {mode_label}")

        proxy_mode = self.mode_status.get("system_proxy")
        proxy_label = {"manual": "手动", "auto": "自动配置（PAC）", "none": "关闭"}.get(proxy_mode, "待确认")
        tun_text = ("已启用" if self.tun_active else "未启用") if self.mode_status else "待确认"
        self.append_item(f"TUN 路由  {tun_text}")
        proxy_toggle = can_switch and proxy_mode in {"manual", "none"}
        self.append_status_item(
            "ok" if proxy_mode == "none" else "warn",
            f"系统代理  {proxy_label}" + ("（点击切换）" if proxy_toggle else ""),
            self.toggle_system_proxy, proxy_mode == "manual", sensitive=proxy_toggle)

        self.menu.append(Gtk.SeparatorMenuItem())

        self.append_item('<span foreground="#94a3b8">代理模式</span>', markup=True)

        mode_descriptions = {
            "privacy": "TUN 接管全部公网流量，所有出口走 Xray",
            "tun": "TUN 接管系统流量，国内直连 / 国外代理，日常推荐",
        }
        for code in ("privacy", "tun"):
            selected = code == mode_code
            self.append_status_item(
                "ok" if selected and self.tun_active else "warn",
                f"{MODE_LABELS[code]} · {mode_descriptions[code]}",
                self.select_mode,
                code,
                sensitive=can_switch,
            )

        self.menu.append(Gtk.SeparatorMenuItem())
        self.append_item('<span foreground="#94a3b8">节点选择</span>', markup=True)

        auto_on = self.node_source == "auto"
        self.append_status_item(
            "ok" if auto_on else "warn",
            "自动选路" + ("（当前）" if auto_on else "（按探测延迟选择）"),
            self.select_node, "AUTO", sensitive=can_switch)

        for code, node in NODES.items():
            enabled = node.get("enabled", True)
            level, health = {
                True: ("ok", "节点出口已验证"),
                False: ("bad", "节点出口探测失败"),
                None: ("warn", "节点出口待确认"),
            }[self.node_reachable.get(code)]
            if not enabled:
                level, health = "warn", "已暂停"
            self.append_status_item(
                level,
                f'{code} · {node["label"]} · {node["ip"]} · {health}',
                self.select_node,
                code,
                sensitive=can_switch and enabled,
            )

        self.menu.append(Gtk.SeparatorMenuItem())

        # 操作菜单
        # 顶层只放高频的两项,其余按"要做什么"收进三个子菜单。
        # 只读后台线程填好的缓存 —— 菜单渲染跑在 GTK 主线程上,
        # 在这里发起 SSH 会把界面卡住(本文件上方对身份解析已经这么处理过)。
        ids = self.identity_list or {}
        cur_name = self.identity_name
        self.append_submenu(
            f"🪪 出网身份：{cur_name or '待确认'}",
            [(f"{'● ' if n == cur_name else '○ '}{n}",
              (self.switch_identity if can_switch and n != cur_name else None), n, u)
             for n, u in sorted(ids.items())]
            or [("（取不到名册,检查到面板的 SSH）", None)])
        self.append_item("立即刷新状态", lambda _item: self.request_status_refresh())
        self.append_submenu("🔧 诊断与修复", [
            ("一键排查修复（离线，自动修复常见故障）", self.diagnose_repair),
            ("详细连接测试（逐节点实测出口）", self.test_connection),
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
            ("重启 Xray / TUN 服务（会断开现有连接）", self.confirm_restart_service),
        ])
        self.menu.append(Gtk.SeparatorMenuItem())
        for label, cb in (("打开管理面板（账号 / 配额 / 审计）", self.open_panel_web),
                          ("打开运维文档", self.open_ops_doc)):
            item = Gtk.MenuItem(label=label)
            item.connect('activate', cb)
            self.menu.append(item)

        self.menu.append(Gtk.SeparatorMenuItem())

        quit_keep = Gtk.MenuItem(label="退出托盘（VPN 继续运行）")
        quit_keep.connect('activate', self.quit)
        self.menu.append(quit_keep)
        quit_stop = Gtk.MenuItem(label="退出并停止代理（断开 VPN）")
        quit_stop.connect('activate', self.quit_and_stop)
        self.menu.append(quit_stop)

        self.menu.show_all()

    def begin_operation(self, label):
        if self.active_operation:
            return False
        self.active_operation = label
        self.status_revision += 1
        self.connection_level, self.connection_text = "warn", label
        self.render_indicator()
        self.rebuild_menu()
        return True

    def finish_operation(self):
        self.active_operation = None
        self.status_revision += 1
        self.connection_level, self.connection_text = "warn", "正在复测出口"
        self.render_indicator()
        self.rebuild_menu()
        self.request_status_refresh()
        return False

    def select_mode(self, widget, code):
        label = MODE_LABELS.get(code, code)
        if not self.begin_operation(f"正在切换模式 · {label}"):
            return

        def do_switch():
            try:
                result = subprocess.run(
                    ["/usr/bin/python3", MODE_SCRIPT, code],
                    capture_output=True, text=True, timeout=120,
                )
                if result.returncode:
                    msg = result.stderr.strip() or result.stdout.strip() or "模式切换失败"
                    GLib.idle_add(self.show_dialog, "Arch-GPT-VPN · 模式切换失败", msg)
                else:
                    state = self.get_mode_status()
                    if state.get("mode") == code and state.get("tun_active") and state.get("tun_interface_exists", True):
                        self.notify(f"模式已确认 · {label}，正在复测出口")
                    else:
                        self.notify(f"模式待确认 · {label}")
            except (OSError, subprocess.TimeoutExpired):
                self.notify("模式切换结果待确认，请查看刷新后的状态")
            finally:
                GLib.idle_add(self.finish_operation)

        threading.Thread(target=do_switch, daemon=True).start()
    
    def toggle_system_proxy(self, widget, is_on):
        if self.active_operation:
            return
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
        self.request_status_refresh()

    def hot_switch(self, code):
        """用运行时 API 选路。结果为 None 时，命令结果或路由仍待核验。"""
        node = NODES.get(code)
        if code != "AUTO" and (not node or not node.get("enabled", True)):
            return None, "目标节点不可用"
        try:
            with CLIENT_CONFIG.open(encoding="utf-8") as f:
                kind, target = auto_inbound_route(json.load(f))
        except (OSError, ValueError):
            kind = target = None
        if kind == "outbound":
            return False, f"自动入口配置已固定到 {target}，运行时选路无法生效。"
        if kind == "balancer" and target != "auto":
            return None, f"自动入口配置使用均衡器 {target}，请核对选路配置。"
        arg = "-r" if code == "AUTO" else node_outbound_tag(code, node)
        try:
            result = subprocess.run(
                ["/usr/local/bin/xray", "api", "bo", "-s=127.0.0.1:10855", "-b=auto", arg],
                capture_output=True, text=True, timeout=10,
            )
        except (OSError, subprocess.TimeoutExpired):
            return None, "运行时选路结果待确认"
        if result.returncode:
            return False, "Xray 运行时 API 返回错误。"

        override, selected = self.balancer_selection()
        if code == "AUTO":
            confirmed = override is None and selected is not None
        else:
            confirmed = override == code
        if not confirmed:
            return None, "命令已接受，运行时选路尚未核验"
        if not self.persist_pin(None if code == "AUTO" else code):
            return True, "均衡器选择已确认，固定节点记录保存失败，正在复测出口"
        return True, "均衡器选择已确认，正在复测出口"

    def persist_pin(self, code):
        """把手动选择落盘,供故障转移守护读取。

        `xray api bo` 设的是**运行时**状态:xray-client 一重启就没了,出口
        悄悄回到自动选路 —— 用户会看成"钉了又自己跑掉"。而每分钟跑一次的
        quota-failover 守护是 root、本来就在管这个 override,让它按这份记录
        补回去,比另起一个服务干净。

        选"自动选路"(code=None)时删除记录,守护恢复全自动。
        """
        temporary = None
        try:
            if code is None:
                PIN_PATH.unlink(missing_ok=True)
            else:
                with tempfile.NamedTemporaryFile(
                    mode="w", encoding="utf-8", dir=PIN_PATH.parent, prefix=".pin-", delete=False,
                ) as pending:
                    temporary = Path(pending.name)
                    json.dump({"node": code}, pending)
                temporary.replace(PIN_PATH)
                temporary = None
        except OSError:
            return False
        finally:
            if temporary is not None:
                try:
                    temporary.unlink(missing_ok=True)
                except OSError:
                    print("[tray] 固定节点临时记录未能移除", file=sys.stderr)
        return True

    def confirm_restart_switch(self, code, label, err):
        """热切换不可用时才问。回落路径要重启 Xray,已有连接会全断 ——
        这正是此前造成断网的动作,所以绝不静默执行。"""
        dlg = Gtk.MessageDialog(
            modal=True, message_type=Gtk.MessageType.WARNING,
            buttons=Gtk.ButtonsType.NONE,
            text=f"无法热切换到 {label}")
        dlg.format_secondary_text(
            f"{err}\n\n可以尝试改配置并重启 Xray。"
            "重启会中断当前连接，包括正在进行的会话。")
        dlg.add_button("取消（保持现状）", Gtk.ResponseType.CANCEL)
        dlg.add_button("仍要切换（会断流）", Gtk.ResponseType.OK)
        dlg.set_default_response(Gtk.ResponseType.CANCEL)
        resp = dlg.run()
        dlg.destroy()
        if resp != Gtk.ResponseType.OK or not self.begin_operation(f"正在重启切换 · {label}"):
            return

        def do_restart():
            try:
                r = subprocess.run(["pkexec", "/usr/bin/python3", SWITCH_SCRIPT, code],
                                   capture_output=True, text=True, timeout=45)
                if r.returncode:
                    msg = r.stderr.strip() or r.stdout.strip() or "切换失败"
                    GLib.idle_add(self.show_dialog, "Arch-GPT-VPN · 切换失败", msg)
                else:
                    self.notify(f"切换命令已完成 · {label}，正在复测出口")
            except (OSError, subprocess.TimeoutExpired):
                self.notify("重启切换结果待确认，请查看刷新后的状态")
            finally:
                GLib.idle_add(self.finish_operation)
        threading.Thread(target=do_restart, daemon=True).start()

    def select_node(self, widget, code):
        node = NODES.get(code)
        if code != "AUTO" and (not node or not node.get("enabled", True)):
            self.notify(f"{code} 当前不可用")
            return
        label = "自动选路" if code == "AUTO" else code
        if not self.begin_operation(f"正在切换选路 · {label}"):
            return

        def do_switch():
            try:
                ok, message = self.hot_switch(code)
            finally:
                GLib.idle_add(self.finish_operation)
            if ok is False and code != "AUTO":
                GLib.idle_add(self.confirm_restart_switch, code, label, message)
            else:
                self.notify(f"{label} · {message}")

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
        dialog = Gtk.Dialog(
            title=title, flags=Gtk.DialogFlags.MODAL,
        )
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
            self.request_status_refresh()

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
        d = Gtk.MessageDialog(modal=True,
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
            self.request_status_refresh()
        threading.Thread(target=work, daemon=True).start()

    def confirm_restart_service(self, widget):
        dialog = Gtk.MessageDialog(
            modal=True, message_type=Gtk.MessageType.WARNING,
            buttons=Gtk.ButtonsType.CANCEL, text="重启 VPN 服务？",
        )
        dialog.format_secondary_text("重启 Xray 和已启用的 TUN 会中断现有连接。")
        dialog.add_button("重启", Gtk.ResponseType.OK)
        dialog.set_default_response(Gtk.ResponseType.CANCEL)
        response = dialog.run()
        dialog.destroy()
        if response == Gtk.ResponseType.OK:
            self.restart_service(widget)

    def restart_service(self, widget):
        self.run_cmd("pkexec systemctl restart xray-client", timeout=15)
        if self.tun_active:
            self.run_cmd("pkexec systemctl restart panai-freevpn-xray-tun.service", timeout=15)
            self.notify("Xray 与 TUN 服务已重启")
        else:
            self.notify("Xray 服务已重启")
        self.request_status_refresh()
    



    @property
    def identity(self):
        """Only a verified label or a non-secret runtime fingerprint is displayed."""
        return self.identity_name or (f"身份指纹 {self.last_identity_fp[:12]}" if self.last_identity_fp else None)

    def copy_both(self, widget):
        socks, http = self.get_active_ports()
        self.copy_address(f"SOCKS5  127.0.0.1:{socks}\nHTTP    127.0.0.1:{http}",
                          "已复制 SOCKS5 与 HTTP 代理地址")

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
        self.copy_address(f"127.0.0.1:{socks_port}", "已复制 SOCKS5 代理地址")

    def copy_http(self, widget):
        _, http_port = self.get_active_ports()
        self.copy_address(f"127.0.0.1:{http_port}", "已复制 HTTP 代理地址")

    def copy_address(self, text, message):
        clipboard = Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD)
        clipboard.set_text(text, -1)
        self.notify(message)
    
    def open_config(self, widget):
        subprocess.Popen(["gnome-terminal", "--", "bash", "-c", "sudo nano /etc/xray-client/config.json; read -p '按回车关闭...'"])
    
    def open_settings(self, widget):
        if self.settings_window is None:
            from tray_settings import SettingsWindow
            self.settings_window = SettingsWindow(self, NODES)
            self.settings_window.connect("destroy", self._settings_closed)
        self.settings_window.refresh(NODES)
        self.settings_window.show_all()
        self.settings_window.present()

    def _settings_closed(self, window):
        if self.settings_window is window:
            self.settings_window = None

    def open_panel_web(self, widget):
        subprocess.Popen(["xdg-open", PANEL_URL])

    def open_log(self, widget):
        subprocess.Popen(["gnome-terminal", "--", "bash", "-c", "sudo journalctl -u xray-client -u panai-freevpn-xray-tun.service -f"])

    

    def open_webrtc_check(self, widget):
        if not WEBRTC_CHECK.exists():
            self.notify(f"WebRTC 检测页不存在: {WEBRTC_CHECK}")
            return
        self.ensure_webrtc_server()
        subprocess.Popen(["xdg-open", WEBRTC_URL])
    
    def notify(self, msg):
        try:
            subprocess.Popen(["notify-send", "Arch-GPT-VPN", msg, "-i", "network-vpn"])
        except OSError:
            print("[tray] 桌面通知不可用", file=sys.stderr)
    
    def quit(self, widget):
        Gtk.main_quit()

    def quit_and_stop(self, widget):
        """退出托盘并停止代理(断开 VPN),系统代理设回 none 走直连。二次确认防误点。"""
        dlg = Gtk.MessageDialog(
            modal=True,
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

def replace_existing_tray():
    """替换本用户通过同一脚本启动的托盘实例。"""
    try:
        result = subprocess.run(
            ["ps", "-C", "python3", "-o", "pid="],
            capture_output=True,
            text=True,
            timeout=3,
        )
    except (OSError, subprocess.TimeoutExpired):
        return
    script = os.fsencode(SCRIPT_PATH)
    for value in result.stdout.split():
        pid = int(value)
        if pid == os.getpid():
            continue
        try:
            proc = Path("/proc") / value
            if proc.stat().st_uid != os.getuid():
                continue
            args = (proc / "cmdline").read_bytes().rstrip(b"\0").split(b"\0")
            if args[1:] in ([script], [b"-B", script]):
                os.kill(pid, signal.SIGTERM)
        except OSError:
            continue
    time.sleep(0.2)


if __name__ == "__main__":
    replace_existing_tray()
    app = ArchITokenVPNTray()
    try:
        Gtk.main()
    except KeyboardInterrupt:
        pass
