import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

try:
    import gi
    gi.require_version("Gtk", "3.0")
    gi.require_version("AyatanaAppIndicator3", "0.1")
    from gi.repository import Gtk
    GTK_AVAILABLE = Gtk.init_check()[0]
except (ImportError, ValueError):
    GTK_AVAILABLE = False


@unittest.skipUnless(GTK_AVAILABLE, "requires a graphical GTK3 session")
class TraySettingsTests(unittest.TestCase):
    def test_menu_opens_one_settings_window_and_binds_existing_actions(self):
        with patch.object(sys, "path", [str(Path(__file__).parents[1] / "src"), *sys.path]):
            import tray

        with (
            patch.object(tray, "AppIndicator", Mock()),
            patch.object(tray.ArchITokenVPNTray, "ensure_webrtc_server"),
            patch.object(tray.threading, "Thread"),
        ):
            app = tray.ArchITokenVPNTray()

        app.select_node = Mock()
        app.select_mode = Mock()
        app.switch_identity = Mock()
        app.request_status_refresh = Mock()
        app.backup_config = Mock()
        app.diagnose_repair = Mock()
        app.copy_address = Mock()
        app.mode_status = {"mode": "tun", "label": "国内直连", "system_proxy": "auto"}
        app.tun_active = True
        app.identity_name = "当前测试身份"
        app.identity_list = {"当前测试身份": "fixture-one", "备用测试身份": "fixture-two"}
        app.active_node = app.observed_node = "NZL-AKL-A1"
        app.node_source = "pinned"
        app.current_ip = "192.0.2.10"
        app.connection_level, app.connection_text = "ok", "出口已验证"
        nodes = {
            "NZL-AKL-A1": {"label": "奥克兰", "ip": "192.0.2.10"},
            "USA-IAD-A1": {"label": "阿什本", "ip": "192.0.2.11"},
            "USA-LAX-A1": {"label": "洛杉矶", "ip": "192.0.2.12", "enabled": False},
        }

        with patch.object(tray, "NODES", nodes):
            menu_items = app.menu.get_children()
            self.assertEqual(len(menu_items), 6)
            self.assertEqual(menu_items[0].get_label(), "打开设置…")
            menu_items[0].activate()
            settings = app.settings
            self.addCleanup(settings.destroy)
            self.assertTrue(settings.get_mapped())
            self.assertEqual(settings.stack.get_visible_child_name(), "connection")
            for page in ("connection", "nodes", "identity", "diagnostics", "backups", "advanced"):
                settings.stack.set_visible_child_name(page)
                self.assertEqual(settings.stack.get_visible_child_name(), page)

            self.assertEqual(settings.connection.get_text(), "出口已验证")
            self.assertIn("NZL-AKL-A1", settings.exit.get_text())
            self.assertFalse(settings.proxy_button.get_sensitive())
            self.assertFalse(settings.modes["tun"].get_sensitive())
            settings.modes["privacy"].clicked()
            app.select_mode.assert_called_once_with(settings.modes["privacy"], "privacy")

            self.assertFalse(settings.node_rows["USA-LAX-A1"][1].get_sensitive())
            iad_button = settings.node_rows["USA-IAD-A1"][1]
            iad_button.clicked()
            app.select_node.assert_called_once_with(iad_button, "USA-IAD-A1")
            identity_button = settings.identity_buttons["备用测试身份"]
            identity_button.clicked()
            app.switch_identity.assert_called_once_with(identity_button, "备用测试身份", "fixture-two")

            def buttons(container):
                for child in container.get_children():
                    if isinstance(child, Gtk.Button):
                        yield child
                    elif isinstance(child, Gtk.Container):
                        yield from buttons(child)

            def action(page, label):
                return next(b for b in buttons(settings.stack.get_child_by_name(page))
                            if b.get_label() == label)

            action("diagnostics", "运行").clicked()
            app.diagnose_repair.assert_called_once()
            action("backups", "备份").clicked()
            app.backup_config.assert_called_once()
            copy_buttons = [b for b in buttons(settings.stack.get_child_by_name("advanced"))
                            if b.get_label() == "复制"]
            self.assertEqual(len(copy_buttons), 3)
            copy_buttons[-1].clicked()
            app.copy_address.assert_called_once_with(
                "SOCKS5  127.0.0.1:10808\nHTTP    127.0.0.1:10809",
                "已复制 SOCKS5 与 HTTP 代理地址",
            )

            self.assertTrue(app.begin_operation("正在切换选路"))
            self.assertFalse(iad_button.get_sensitive())
            app.finish_operation()
            self.assertTrue(iad_button.get_sensitive())
            app.request_status_refresh.assert_called_once()

            settings.hide()
            menu_items[0].activate()
            self.assertIs(app.settings, settings)
            self.assertTrue(settings.get_visible())
            self.assertEqual(settings.stack.get_visible_child_name(), "advanced")
