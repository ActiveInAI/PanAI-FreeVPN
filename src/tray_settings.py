"""Native GTK settings for the desktop indicator."""

from gi.repository import Gtk, Pango


class SettingsWindow(Gtk.Window):
    def __init__(self, tray, nodes):
        super().__init__(title="Arch-GPT VPN 设置")
        self.tray = tray
        self.set_name("panai-settings")
        self.set_default_size(860, 620)
        self.set_size_request(620, 430)
        self.set_icon_name("network-vpn")
        self.install_styles()

        header = Gtk.HeaderBar(title="Arch-GPT VPN 设置", show_close_button=True)
        self.set_titlebar(header)
        refresh = Gtk.Button.new_from_icon_name("view-refresh-symbolic", Gtk.IconSize.BUTTON)
        refresh.set_tooltip_text("立即刷新状态")
        refresh.get_accessible().set_name("立即刷新状态")
        refresh.connect("clicked", lambda _button: tray.request_status_refresh())
        header.pack_end(refresh)

        stack = Gtk.Stack(hhomogeneous=False, vhomogeneous=False)
        self.stack = stack
        sidebar = Gtk.StackSidebar(stack=stack, width_request=148)
        sidebar.get_style_context().add_class("panel-sidebar")
        frame = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL)
        frame.pack_start(sidebar, False, False, 0)
        frame.pack_start(stack, True, True, 0)
        self.add(frame)

        self.build_connection(self.add_page("connection", "连接", "VPN 连接"))
        self.build_nodes(self.add_page("nodes", "节点", "节点与选路"))
        self.build_identity(self.add_page("identity", "身份", "出网身份"))
        self.build_diagnostics(self.add_page("diagnostics", "诊断", "诊断与修复"))
        self.build_backups(self.add_page("backups", "备份", "配置备份与恢复"))
        self.build_advanced(self.add_page("advanced", "高级", "高级设置"))
        self.refresh(nodes)

    def add_page(self, name, title, heading):
        page = Gtk.Box(
            orientation=Gtk.Orientation.VERTICAL, spacing=11,
            margin_start=24, margin_end=24, margin_top=18, margin_bottom=22,
        )
        page.pack_start(self.text(heading, "panel-title"), False, False, 0)
        scroll = Gtk.ScrolledWindow(hexpand=True, vexpand=True)
        scroll.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        scroll.add(page)
        self.stack.add_titled(scroll, name, title)
        return page

    def install_styles(self):
        provider = Gtk.CssProvider()
        provider.load_from_data(b"""
            @define-color panai_view #1e2124;
            @define-color panai_chrome #2a2e32;
            @define-color panai_border #3d4247;
            @define-color panai_text #f1f3f4;
            @define-color panai_accent #00a489;

            #panai-settings {
                background-color: @panai_view;
                color: @panai_text;
                font-size: 11pt;
            }
            /* Keep the settings text scale within 4 pt, including theme-provided labels. */
            #panai-settings label { font-size: 11pt; }
            #panai-settings headerbar {
                background: @panai_chrome; color: @panai_text; border-color: @panai_border;
                box-shadow: none;
            }
            #panai-settings scrolledwindow,
            #panai-settings viewport { background-color: @panai_view; }
            #panai-settings .panel-sidebar {
                background-color: @panai_chrome;
                border-right: 1px solid @panai_border;
                box-shadow: none;
            }
            #panai-settings .panel-sidebar scrolledwindow,
            #panai-settings .panel-sidebar viewport,
            #panai-settings .panel-sidebar list {
                background-color: @panai_chrome;
                border: 0;
                box-shadow: none;
            }
            #panai-settings .panel-sidebar list { padding: 7px 0; }
            #panai-settings .panel-sidebar row {
                margin: 2px 7px;
                padding: 5px 9px;
                min-height: 0;
                background-image: none;
                border: 0;
                border-left: 2px solid transparent;
                border-radius: 4px;
                box-shadow: none;
                color: #d3d9dc;
            }
            #panai-settings .panel-sidebar row:hover { background-color: #353b3e; }
            #panai-settings .panel-sidebar row:focus {
                outline: 1px solid @panai_accent;
                outline-offset: -2px;
            }
            #panai-settings .panel-sidebar row:selected {
                background-color: #25433e;
                border-left-color: @panai_accent;
                color: #e0f5ee;
            }
            #panai-settings .panel-sidebar row:selected label { font-weight: 600; }
            #panai-settings .panel-title { font-size: 14pt; font-weight: 600; }
            #panai-settings .panel-section { font-size: 12pt; font-weight: 600; }
            #panai-settings .panel-muted { color: #b7bfc3; }
            #panai-settings .panel-card {
                background-color: #272b2e; border: 1px solid @panai_border;
                border-radius: 6px; padding: 12px 15px;
            }
            #panai-settings .panel-status { font-weight: bold; }
            #panai-settings .panel-status.ok { color: #7ee1a7; }
            #panai-settings .panel-status.warn { color: #ffda81; }
            #panai-settings .panel-status.bad { color: #ffaaa7; }
            #panai-settings button {
                background: #31363b; color: @panai_text; border-color: #4a5155;
                box-shadow: none;
                text-shadow: none;
            }
            #panai-settings button:hover { background: #3b4446; }
            #panai-settings button:focus { border-color: @panai_accent; }
            #panai-settings button:disabled { background: #272b2e; color: #a6afb4; }
            #panai-settings button.destructive-action {
                background: #482936; color: #ffd7dd; border-color: #805064;
            }
            #panai-settings button.destructive-action:hover { background: #633646; }
        """)
        Gtk.StyleContext.add_provider_for_screen(
            self.get_screen(), provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION,
        )

    @staticmethod
    def text(value="", style=None):
        label = Gtk.Label(label=value, xalign=0)
        label.set_line_wrap(True)
        label.set_line_wrap_mode(Pango.WrapMode.WORD_CHAR)
        if style:
            label.get_style_context().add_class(style)
        return label

    def card(self, page):
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=9)
        box.get_style_context().add_class("panel-card")
        page.pack_start(box, False, False, 0)
        return box

    def row(self, page, title, detail, action, callback, *args, destructive=False):
        card = self.card(page)
        line = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=13)
        card.add(line)
        copy = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        copy.pack_start(self.text(title, "panel-section"), False, False, 0)
        info = self.text(detail, "panel-muted")
        copy.pack_start(info, False, False, 0)
        line.pack_start(copy, True, True, 0)

        button = Gtk.Button(label=action, valign=Gtk.Align.CENTER)
        button.connect("clicked", callback, *args)
        if destructive:
            button.get_style_context().add_class("destructive-action")
        line.pack_end(button, False, False, 0)
        return info, button

    def value_row(self, grid, index, title):
        grid.attach(self.text(title, "panel-muted"), 0, index, 1, 1)
        value = self.text()
        value.set_selectable(True)
        grid.attach(value, 1, index, 1, 1)
        return value

    def build_connection(self, page):
        card = self.card(page)
        self.connection = self.text(style="panel-status")
        card.pack_start(self.connection, False, False, 0)
        values = Gtk.Grid(row_spacing=7, column_spacing=22)
        card.pack_start(values, False, False, 0)
        self.exit = self.value_row(values, 0, "实测出口")
        self.route = self.value_row(values, 1, "当前选路")
        self.mode = self.value_row(values, 2, "当前模式")
        self.tun = self.value_row(values, 3, "TUN 路由")
        page.pack_start(self.text("代理模式", "panel-section"), False, False, 1)
        self.modes = {}
        for code, title, detail in (
            ("tun", "国内直连", "国内流量直连，国外流量经 VPN"),
            ("privacy", "全局代理", "公网流量统一经 VPN 出网"),
        ):
            _, self.modes[code] = self.row(page, title, detail, "使用", self.tray.select_mode, code)
        self.proxy, self.proxy_button = self.row(
            page, "系统代理", "", "开启", self.toggle_proxy,
        )

    def toggle_proxy(self, button):
        mode = self.tray.mode_status.get("system_proxy")
        if mode in {"manual", "none"}:
            self.tray.toggle_system_proxy(button, mode == "manual")

    def build_nodes(self, page):
        _, self.auto = self.row(page, "自动选路", "按节点探测延迟选择", "使用",
                                self.tray.select_node, "AUTO")
        self.nodes_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        page.pack_start(self.nodes_box, False, False, 0)
        self.node_keys = None
        self.node_rows = {}
        self.row(page, "节点专用端口", "查看每个节点的 SOCKS5 和 HTTP 地址",
                 "查看", self.tray.show_node_ports)

    def build_identity(self, page):
        card = self.card(page)
        card.pack_start(self.text("当前身份", "panel-section"), False, False, 0)
        self.identity = self.text()
        card.pack_start(self.identity, False, False, 0)
        self.roster = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        page.pack_start(self.roster, False, False, 0)
        self.roster_key = None
        self.identity_buttons = {}
        self.row(page, "VPN 管理面板", "管理账号、配额和审计", "打开", self.tray.open_panel_web)

    def build_diagnostics(self, page):
        for title, detail, action, callback in (
            ("详细连接测试", "逐个实测节点出口", "测试", self.tray.test_connection),
            ("本机排查与修复", "检查本机组件并尝试修复常见异常", "运行", self.tray.diagnose_repair),
            ("实时日志", "在终端查看 Xray 和 TUN 日志", "打开", self.tray.open_log),
            ("WebRTC 泄漏检测", "在浏览器检查网页可见的网络地址", "打开", self.tray.open_webrtc_check),
        ):
            self.row(page, title, detail, action, callback)

    def build_backups(self, page):
        for title, detail, action, callback in (
            ("创建备份", "保存当前 VPN 配置", "备份", self.tray.backup_config),
            ("已有备份", "查看本机备份列表", "查看", self.tray.list_backups),
            ("恢复配置", "先演练，再确认是否写回", "预览", self.tray.restore_config),
        ):
            self.row(page, title, detail, action, callback)

    def build_advanced(self, page):
        socks, http = self.tray.get_active_ports()
        self.row(page, "SOCKS5", f"127.0.0.1:{socks}", "复制", self.tray.copy_socks)
        self.row(page, "HTTP", f"127.0.0.1:{http}", "复制", self.tray.copy_http)
        self.row(page, "代理地址", "将 SOCKS5 和 HTTP 地址一起复制", "复制", self.tray.copy_both)
        self.row(page, "Xray 配置文件", "在终端打开系统配置", "打开", self.tray.open_config)
        self.row(page, "运维文档", "打开本机运维文档", "打开", self.tray.open_ops_doc)
        self.row(page, "VPN 服务", "重启会中断当前连接", "重启…", self.confirm_restart, destructive=True)
        self.row(page, "停止 VPN", "停用代理并退出托盘", "停止…", self.tray.quit_and_stop, destructive=True)

    def confirm_restart(self, button):
        dialog = Gtk.MessageDialog(
            transient_for=self, modal=True, message_type=Gtk.MessageType.WARNING,
            buttons=Gtk.ButtonsType.CANCEL, text="重启 VPN 服务？",
        )
        dialog.format_secondary_text("将重启 Xray。当前启用 TUN 时也会重启 TUN，现有连接会中断。")
        dialog.add_button("重启", Gtk.ResponseType.OK).get_style_context().add_class("destructive-action")
        dialog.set_default_response(Gtk.ResponseType.CANCEL)
        response = dialog.run()
        dialog.destroy()
        if response == Gtk.ResponseType.OK:
            self.tray.restart_service(button)

    def refresh(self, nodes):
        tray = self.tray
        available = not tray.active_operation
        styles = self.connection.get_style_context()
        for level in ("ok", "warn", "bad"):
            styles.remove_class(level)
        styles.add_class(tray.connection_level)
        self.connection.set_text(tray.connection_text)

        exit_text = f"{tray.observed_node} · {tray.current_ip}" if tray.observed_node else tray.current_ip
        if tray.status_time:
            exit_text += f" · {tray.status_time:%H:%M:%S}"
        self.exit.set_text(exit_text)
        source = {
            "pinned": "均衡器已固定", "auto": "均衡器自动选择",
            "config-pin": "自动入口配置已固定", "config": "本机配置推断",
        }.get(tray.node_source)
        self.route.set_text(f"{tray.active_node} · {source}" if available and source else "待确认")

        mode = tray.mode_status.get("mode")
        self.mode.set_text(tray.mode_status.get("label") or "待确认")
        self.tun.set_text(("已启用" if tray.tun_active else "未启用") if tray.mode_status else "待确认")
        for code, button in self.modes.items():
            current = code == mode and tray.tun_active
            button.set_label("使用中" if current else "使用")
            button.set_sensitive(available and not current)

        proxy_mode = tray.mode_status.get("system_proxy")
        self.proxy.set_text({
            "manual": "手动代理已开启", "auto": "自动配置（PAC）",
            "none": "已关闭",
        }.get(proxy_mode, "待确认"))
        self.proxy_button.set_label({
            "manual": "关闭", "none": "开启", "auto": "由系统管理",
        }.get(proxy_mode, "待确认"))
        self.proxy_button.set_sensitive(available and proxy_mode in {"manual", "none"})
        self.refresh_nodes(nodes, available)
        self.refresh_identity(available)

    def refresh_nodes(self, nodes, available):
        key = tuple((code, node["label"]) for code, node in nodes.items())
        if key != self.node_keys:
            for child in self.nodes_box.get_children():
                self.nodes_box.remove(child)
            self.node_keys = key
            self.node_rows = {
                code: self.row(self.nodes_box, f"{code} · {label}", "", "使用", self.tray.select_node, code)
                for code, label in key
            }
            if not key:
                self.nodes_box.add(self.text("暂未读取到节点清单", "panel-muted"))
            self.nodes_box.show_all()

        automatic = self.tray.node_source == "auto"
        self.auto.set_label("使用中" if automatic else "使用")
        self.auto.set_sensitive(available and not automatic)
        for code, (info, button) in self.node_rows.items():
            node = nodes[code]
            status = {True: "出口已验证", False: "出口探测失败", None: "出口待确认"}
            enabled = node.get("enabled", True)
            health = status[self.tray.node_reachable.get(code)] if enabled else "已暂停"
            tags = [node["ip"], health]
            if code == self.tray.observed_node:
                tags.append("实测出口")
            fixed = code == self.tray.active_node and self.tray.node_source in {"pinned", "config-pin"}
            info.set_text(" · ".join(filter(None, tags)))
            verified = fixed and code == self.tray.observed_node and self.tray.connection_level == "ok"
            button.set_label("已固定" if verified else ("重试" if fixed else "使用"))
            button.set_sensitive(available and enabled and not verified)

    def refresh_identity(self, available):
        label = self.tray.identity or "待确认"
        self.identity.set_text(f"{label} · 检测到身份变更" if self.tray.identity_alert else label)
        key = tuple(sorted(self.tray.identity_list.items()))
        if key != self.roster_key:
            for child in self.roster.get_children():
                self.roster.remove(child)
            self.roster_key = key
            self.identity_buttons = {
                name: self.row(self.roster, name, "切换会短暂中断连接", "切换…",
                               self.tray.switch_identity, name, identity)[1]
                for name, identity in key
            }
            if not key:
                self.roster.add(self.text("暂未读取到可切换身份", "panel-muted"))
            self.roster.show_all()
        for name, button in self.identity_buttons.items():
            current = name == self.tray.identity_name
            button.set_label("使用中" if current else "切换…")
            button.set_sensitive(available and not current)
