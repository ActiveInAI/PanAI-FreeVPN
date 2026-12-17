"""Exercise the real desktop installer in a disposable home, without starting services."""
import importlib.util
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("render", ROOT / "scripts/render_private_release.py")
render = importlib.util.module_from_spec(spec)
spec.loader.exec_module(render)


class UserInstall(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)
        self.home = self.work / "test home"
        self.home.mkdir()

    def install(self, tree):
        return subprocess.run(
            ["bash", "install.sh"], cwd=tree,
            env={"HOME": str(self.home), "PATH": "/usr/bin:/bin"},
            capture_output=True, timeout=10,
        )

    def test_unrendered_source_does_not_install(self):
        self.assertNotEqual(self.install(ROOT).returncode, 0)
        self.assertEqual(list(self.home.iterdir()), [])

    def test_install_and_upgrade_keep_local_settings(self):
        tree = self.work / "rendered"
        for name in ("bin", "src", "desktop", "examples", "web"):
            shutil.copytree(ROOT / name, tree / name)
        (tree / "scripts").mkdir()
        shutil.copy(ROOT / "scripts/deploy-reality-node.sh", tree / "scripts")
        shutil.copy(ROOT / "install.sh", tree)
        tray = tree / "src/tray.py"
        tray.write_bytes(render.render(tray.read_bytes(), dict(render.EXAMPLES, lax="127.0.0.1")))
        first = self.install(tree)
        self.assertEqual(first.returncode, 0, first.stderr.decode()[:160])
        dest = self.home / ".local/share/panai-freevpn"
        entry = self.home / ".local/share/applications/panai-freevpn-tray.desktop"
        autostart = self.home / ".config/autostart" / entry.name
        self.assertIn(f'Exec=/usr/bin/python3 "{dest}/tray.py"', entry.read_text())
        self.assertEqual(autostart.read_bytes(), entry.read_bytes())
        for cmd in ("vpn-mode", "vpn-status"):
            self.assertTrue(os.access(self.home / ".local/bin" / cmd, os.X_OK))
        for name in ("tray.py", "webrtc-check.html", "deploy-reality-node.sh", "mode.json", "nodes.json"):
            self.assertTrue((dest / name).is_file(), name)
        settings = {dest / "mode.json": '{"mode":"privacy"}', dest / "nodes.json": '{"custom":true}',
                    autostart: entry.read_text().replace("Hidden=false", "Hidden=true")}
        for path, value in settings.items():
            path.write_text(value)
        self.assertEqual(self.install(tree).returncode, 0)
        for path, value in settings.items():
            self.assertEqual(path.read_text(), value)
