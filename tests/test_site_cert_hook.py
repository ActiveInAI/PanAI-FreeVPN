"""The renewal deploy hook installs a renewed certificate where nginx reads it.

Runs the generated hook against a temporary tree with stub `nginx` and
`systemctl` on PATH; nothing outside the temporary directory is touched.
"""
import importlib.util
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('migrate_site_certs', ROOT / 'scripts/migrate-site-certs.py')
M = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(M)


class HookTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.base = pathlib.Path(self.temp.name)
        self.flat = self.base / 'flat-cert'
        self.flat.mkdir()
        for name in ('fullchain.pem', 'privkey.pem'):
            (self.flat / name).write_text('old ' + name)
        self.rel = self.base / 'release-cert'
        old = self.rel / 'releases' / 'OLD'
        old.mkdir(parents=True)
        for name in ('fullchain.pem', 'privkey.pem'):
            (old / name).write_text('old ' + name)
        os.symlink('releases/OLD', self.rel / 'current')
        self.live = self.base / 'live'
        for lineage in ('flat.example', 'rel.example', 'other.example'):
            (self.live / lineage).mkdir(parents=True)
            for name in ('fullchain.pem', 'privkey.pem'):
                (self.live / lineage / name).write_text('new %s %s' % (lineage, name))
        self.bin = self.base / 'bin'
        self.bin.mkdir()
        self.calls = self.base / 'calls'
        self.hook = self.base / 'hook.py'
        self.peer_root = self.base / 'peer-cert'
        self.remote = M.PEER_REMOTE.replace(M.PEER_ROOT, str(self.peer_root))
        self.write_hook([])

    def write_hook(self, peers):
        self.hook.write_text(M.HOOK_TEXT % (json.dumps({'flat.example': str(self.flat)}),
                                            json.dumps({'rel.example': str(self.rel)}),
                                            json.dumps(peers), repr(self.remote)))

    def tearDown(self):
        self.temp.cleanup()

    def run_hook(self, lineage, nginx_ok=True, peer='run'):
        for tool, code in (('nginx', 0 if nginx_ok else 1), ('systemctl', 0)):
            path = self.bin / tool
            path.write_text('#!/bin/sh\necho "%s $*" >> "%s"\nexit %d\n' % (tool, self.calls, code))
            path.chmod(0o755)
        # Test certificates are not real: both openssl questions get the same answer.
        (self.bin / 'openssl').write_text('#!/bin/sh\ncat >/dev/null\necho PUBLIC\n')
        (self.bin / 'openssl').chmod(0o755)
        # ssh stands in for the other web entry: it logs the target and runs the remote installer here.
        body = 'exec bash -c "$last"' if peer == 'run' else 'cat >/dev/null; exit 255'
        (self.bin / 'ssh').write_text('#!/bin/bash\nlast="${@: -1}"; target="${@: -2:1}"\necho "ssh $target" >> "%s"\n%s\n' % (self.calls, body))
        (self.bin / 'ssh').chmod(0o755)
        env = dict(os.environ, PATH='%s:%s' % (self.bin, os.environ['PATH']), RENEWED_LINEAGE=str(self.live / lineage))
        return subprocess.run([sys.executable, '-I', '-B', str(self.hook)], env=env, capture_output=True, timeout=30)

    def calls_made(self):
        return self.calls.read_text().splitlines() if self.calls.exists() else []

    def test_release_layout_switches_current_to_a_new_release(self):
        done = self.run_hook('rel.example')
        self.assertEqual(done.returncode, 0, done.stderr)
        target = os.readlink(self.rel / 'current')
        self.assertIn('/releases/acme-', target)
        self.assertEqual((self.rel / 'current' / 'fullchain.pem').read_text(), 'new rel.example fullchain.pem')
        self.assertEqual((self.rel / 'current' / 'privkey.pem').read_text(), 'new rel.example privkey.pem')
        self.assertEqual(os.stat(self.rel / 'current' / 'privkey.pem').st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(target).st_mode & 0o777, 0o700)
        self.assertEqual((self.rel / 'releases' / 'OLD' / 'fullchain.pem').read_text(), 'old fullchain.pem')   # kept for rollback
        self.assertEqual(self.calls_made(), ['nginx -t', 'systemctl reload nginx'])

    def test_release_layout_restores_previous_release_when_nginx_rejects(self):
        done = self.run_hook('rel.example', nginx_ok=False)
        self.assertNotEqual(done.returncode, 0)
        self.assertEqual(os.readlink(self.rel / 'current'), 'releases/OLD')
        self.assertEqual((self.rel / 'current' / 'fullchain.pem').read_text(), 'old fullchain.pem')
        self.assertEqual(self.calls_made(), ['nginx -t'])                 # never reloaded

    def test_flat_layout_replaces_files_in_place(self):
        done = self.run_hook('flat.example')
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual((self.flat / 'fullchain.pem').read_text(), 'new flat.example fullchain.pem')
        self.assertEqual(os.stat(self.flat / 'privkey.pem').st_mode & 0o777, 0o600)
        self.assertEqual(self.calls_made(), ['nginx -t', 'systemctl reload nginx'])

    def test_pair_is_handed_to_the_other_web_entry_after_the_local_install(self):
        self.write_hook([['PEER', '192.0.2.9', '/nonexistent/key']])
        done = self.run_hook('flat.example')
        self.assertEqual(done.returncode, 0, done.stderr)
        there = self.peer_root / 'flat.example'
        self.assertEqual((there / 'fullchain.pem').read_text(), 'new flat.example fullchain.pem')
        self.assertEqual((there / 'privkey.pem').read_text(), 'new flat.example privkey.pem')
        self.assertEqual(os.stat(there / 'privkey.pem').st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(there).st_mode & 0o777, 0o700)
        self.assertEqual(sorted(p.name for p in there.iterdir()), ['fullchain.pem', 'privkey.pem'])   # no bundle left behind
        self.assertEqual(self.calls_made(), ['nginx -t', 'systemctl reload nginx', 'ssh root@192.0.2.9', 'nginx -t', 'systemctl reload nginx'])
        self.assertIn(b'flat.example on PEER installed', done.stdout)

    def test_unreachable_web_entry_is_reported_and_the_local_install_stays(self):
        self.write_hook([['PEER', '192.0.2.9', '/nonexistent/key']])
        done = self.run_hook('flat.example', peer='down')
        self.assertNotEqual(done.returncode, 0)
        self.assertIn(b'not installed on PEER', done.stderr)
        self.assertEqual((self.flat / 'fullchain.pem').read_text(), 'new flat.example fullchain.pem')
        self.assertFalse(self.peer_root.exists())

    def test_other_web_entry_keeps_its_previous_pair_when_its_nginx_rejects(self):
        there = self.peer_root / 'flat.example'
        there.mkdir(parents=True)
        for name in ('fullchain.pem', 'privkey.pem'):
            (there / name).write_text('previous ' + name)
        for tool, code in (('nginx', 1), ('systemctl', 0)):
            (self.bin / tool).write_text('#!/bin/sh\necho "%s $*" >> "%s"\nexit %d\n' % (tool, self.calls, code))
            (self.bin / tool).chmod(0o755)
        env = dict(os.environ, PATH='%s:%s' % (self.bin, os.environ['PATH']))
        done = subprocess.run(['bash', '-c', self.remote.replace('@NAME@', 'flat.example')], env=env,
                              input=b'new key\n==SPLIT==\nnew chain', capture_output=True, timeout=30)
        self.assertNotEqual(done.returncode, 0)
        self.assertEqual((there / 'fullchain.pem').read_text(), 'previous fullchain.pem')
        self.assertEqual((there / 'privkey.pem').read_text(), 'previous privkey.pem')
        self.assertEqual(self.calls_made(), ['nginx -t'])                 # never reloaded

    def test_unrelated_lineage_is_left_alone(self):
        done = self.run_hook('other.example')
        self.assertEqual(done.returncode, 0)
        self.assertEqual(self.calls_made(), [])
        self.assertEqual(os.readlink(self.rel / 'current'), 'releases/OLD')
        self.assertEqual((self.flat / 'fullchain.pem').read_text(), 'old fullchain.pem')


if __name__ == '__main__':
    unittest.main()
