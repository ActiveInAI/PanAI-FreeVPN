# SPDX-License-Identifier: AGPL-3.0-or-later
"""prepare-private-log-fifos: the boot step that lets systemd 255 re-listen on the log FIFOs.

2026-11-25 whole-machine reboot drill: AKL came up without Xray and nginx because
panai-private-logs.socket could not listen. systemd refuses an existing FIFO whose
owner differs from its own; this script resets the metadata first, and it in turn
refuses a parent directory that anyone but root can write. On stock Ubuntu rsyslog's
tmpfiles rule makes /var/log group-writable again on every boot, so the socket unit
restores 0755 before the script runs (05-var-log-mode.conf).
"""
import importlib.util
import os
import stat
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('prepare_fifos', ROOT / 'scripts' / 'prepare-private-log-fifos.py')
prep = importlib.util.module_from_spec(spec)
spec.loader.exec_module(prep)
UNITS = ROOT / 'scripts' / 'node-units' / 'panai-private-logs.socket.d'


def trusted(path):
    return all(p.lstat().st_uid in (0, os.getuid()) and not p.lstat().st_mode & 0o022
               for p in (path, *path.parents))


def trusted_base():
    """A directory whose whole ancestry only root or we can write; the script walks up to /."""
    for base in (Path('/run/user/%d' % os.getuid()), Path.home(), ROOT / 'tests'):
        if base.is_dir() and os.access(base, os.W_OK) and trusted(base):
            return base
    return None


BASE = trusted_base()


@unittest.skipUnless(BASE, 'no directory with an ancestry only root or this user can write')
class Normalize(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir=BASE, prefix='fifo-test-')
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name) / 'log'
        self.dir.mkdir(mode=0o755)
        os.chmod(self.dir, 0o755)
        self.paths = tuple(self.dir / n for n in ('access.log', 'error.log'))
        for p in self.paths:
            os.mkfifo(p)
            os.chmod(p, 0o620)

    def run_it(self, **kw):
        args = dict(paths=self.paths, owner=os.getuid(), group=os.getgid(),
                    stopped=lambda: None, unheld=lambda identities: None)
        args.update(kw)
        prep.normalize(**args)

    def test_trusted_layout_converges(self):
        self.run_it()
        for p in self.paths:
            info = p.lstat()
            self.assertTrue(stat.S_ISFIFO(info.st_mode))
            self.assertEqual((info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)), (os.getuid(), os.getgid(), 0o620))

    def test_group_writable_parent_is_refused_until_restored(self):
        os.chmod(self.dir, 0o775)          # what rsyslog's tmpfiles rule does to /var/log at boot
        with self.assertRaisesRegex(RuntimeError, 'untrusted FIFO parent'):
            self.run_it()
        os.chmod(self.dir, 0o755)          # what 05-var-log-mode.conf does before the script
        self.run_it()

    def test_regular_file_is_refused(self):
        self.paths[0].unlink()
        self.paths[0].write_text('')
        os.chmod(self.paths[0], 0o620)
        with self.assertRaisesRegex(RuntimeError, 'single-link FIFO'):
            self.run_it()

    def test_running_consumer_is_refused(self):
        def running():
            raise RuntimeError('log consumer is not stopped')
        with self.assertRaisesRegex(RuntimeError, 'not stopped'):
            self.run_it(stopped=running)

    def test_held_fifo_is_refused(self):
        def held(identities):
            self.assertEqual(len(identities), len(self.paths))
            raise RuntimeError('log FIFO is still held by another process')
        with self.assertRaisesRegex(RuntimeError, 'still held'):
            self.run_it(unheld=held)


class Units(unittest.TestCase):
    def test_var_log_mode_is_restored_before_the_fifo_check(self):
        names = sorted(p.name for p in UNITS.glob('*.conf'))
        self.assertEqual(names, ['05-var-log-mode.conf', '10-prepare-fifos.conf'])
        first = (UNITS / names[0]).read_text()
        second = (UNITS / names[1]).read_text()
        self.assertIn('ExecStartPre=/usr/bin/chmod 0755 /var/log\n', first)
        self.assertIn('ExecStartPre=/usr/bin/python3 /usr/local/lib/panai-panel/prepare-private-log-fifos.py\n', second)
        for text in (first, second):
            self.assertIn('[Socket]\n', text)


if __name__ == '__main__':
    unittest.main()
