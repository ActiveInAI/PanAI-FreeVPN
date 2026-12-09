import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

try:
    import gi
    gi.require_version("Gtk", "3.0")
    gi.require_version("AyatanaAppIndicator3", "0.1")
except (ImportError, ValueError):
    gi = None


class MenuItem:
    def __init__(self, label=""):
        self.label = label
        self.children = []
        self.sensitive = True
        self.activate = Mock()

    def append(self, child):
        self.children.append(child)

    def get_children(self):
        return list(self.children)

    def add(self, child):
        self.label = child.label

    def set_text(self, value):
        self.label = value

    set_markup = set_text

    def set_sensitive(self, value):
        self.sensitive = value

    def set_submenu(self, menu):
        self.children = menu.children

    def connect(self, signal, callback, *args):
        self.activate = lambda: callback(self, *args)

    def __getattr__(self, name):
        if name in {"set_xalign", "show_all", "set_image", "set_always_show_image"}:
            return lambda *args: None
        if name == "remove":
            return self.children.remove
        raise AttributeError(name)


@unittest.skipUnless(gi, "requires installed GTK3 bindings")
class TrayMenuTests(unittest.TestCase):
    def test_tray_exposes_actions_without_opening_a_settings_window(self):
        with patch.object(sys, "path", [str(Path(__file__).parents[1] / "src"), *sys.path]):
            import tray

        gtk = Mock(Menu=MenuItem, MenuItem=MenuItem, Label=MenuItem, SeparatorMenuItem=MenuItem)
        gtk.ImageMenuItem.new_with_label.side_effect = MenuItem
        nodes = {
            "NZL-AKL-A1": {"label": "奥克兰", "ip": "192.0.2.10"},
            "USA-LAX-A1": {"label": "洛杉矶", "ip": "192.0.2.11", "enabled": False},
        }
        with (
            patch.object(tray, "Gtk", gtk),
            patch.object(tray, "NODES", nodes),
            patch.object(tray, "AppIndicator"),
            patch.object(tray.ArchITokenVPNTray, "install_theme"),
            patch.object(tray.ArchITokenVPNTray, "ensure_webrtc_server"),
            patch.object(tray.ArchITokenVPNTray, "status_pixbuf"),
            patch.object(tray.threading, "Thread"),
        ):
            app = tray.ArchITokenVPNTray()
            app.select_node = Mock()
            app.select_mode = Mock()
            app.test_connection = Mock()
            app.restore_config = Mock()
            app.rebuild_menu()

            def item(prefix, parent=app.menu):
                return next(i for i in parent.children if i.label.startswith(prefix))

            self.assertFalse(any(i.label.startswith("打开设置") for i in app.menu.children))
            akl = item("NZL-AKL-A1")
            akl.activate()
            app.select_node.assert_called_once_with(akl, "NZL-AKL-A1")
            self.assertFalse(item("USA-LAX-A1").sensitive)
            mode = item("全局代理")
            mode.activate()
            app.select_mode.assert_called_once_with(mode, "privacy")
            item("详细连接测试", item("🔧 诊断")).activate()
            app.test_connection.assert_called_once()
            item("从备份恢复", item("💾 配置备份")).activate()
            app.restore_config.assert_called_once()
            app.begin_operation("正在切换")
            self.assertFalse(item("NZL-AKL-A1").sensitive)
            app.finish_operation()
            self.assertTrue(item("NZL-AKL-A1").sensitive)
