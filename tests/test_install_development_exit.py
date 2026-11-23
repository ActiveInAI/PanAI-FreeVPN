# SPDX-License-Identifier: AGPL-3.0-or-later
"""The installer keeps the boot-time firewall snapshot in step with the guard baseline.

Runs prepare/rate/rollback against a temporary tree. Every command the installer
would execute goes through one recording stand-in; nothing is run on the host.
"""
import argparse
import hashlib
import importlib.util
import json
import os
import pathlib
import shutil
import sys
import tempfile
import unittest
import uuid
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('install_development_exit', ROOT / 'scripts/install-development-exit.py')
M = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(M)

PORT = 28443
ANCHOR = 1_700_000_000
OTHER = [{'table': {'family': 'inet', 'name': 'panai_gate'}},
         {'chain': {'family': 'inet', 'table': 'panai_gate', 'name': 'input'}}]
OURS = [{'table': {'family': 'inet', 'name': M.TABLE}},
        {'chain': {'family': 'inet', 'table': M.TABLE, 'name': 'relay_in'}}]


class Done:
    def __init__(self, returncode=0, stdout=b'', stderr=b''):
        self.returncode, self.stdout, self.stderr = returncode, stdout, stderr


class Guard:
    @staticmethod
    def firewall_digest(rules):
        return hashlib.sha256(json.dumps(rules['nftables'], sort_keys=True).encode()).hexdigest()


class NoListener:
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def connect_ex(self, address):
        return 1


class InstallerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.base = pathlib.Path(self.temp.name)
        self.path_before = list(sys.path)
        sys.modules.pop('development_rotation', None)            # every test imports the library of its own tree
        for part in ('var/lib/panai-iad-local', 'root', 'usr/sbin', 'lib', 'etc', 'units', 'stage', 'pin'):
            (self.base / part).mkdir(parents=True)
        (self.base / 'usr/sbin/nft').write_text('')
        for name in ('development_exit_controller.py', 'development_rotation.py'):
            shutil.copy(ROOT / 'panel-api' / name, self.base / 'stage' / name)
        self.state = [dict(item) for item in OTHER]
        self.baseline = self.base / 'var/lib/panai-iad-local/baseline.json'
        self.baseline.write_text(json.dumps({'firewall_sha256': self.digest(), 'authorized_transition': 'initial'}))
        self.baseline_before = self.baseline.read_bytes()
        config = self.base / 'xray.json'
        config.write_text(json.dumps({'inbounds': [{'settings': {'clients': [
            {'email': '开发专用-%03d' % n, 'id': str(uuid.UUID(int=1000 + n))} for n in range(1, 17)]}}]}))
        self.settings_in = self.base / 'stage' / 'settings-in.json'
        self.settings_in.write_text(json.dumps({
            'schema': 1, 'node': 'USA-IAD-A1', 'anchor_unix': ANCHOR, 'enabled': [], 'api': '127.0.0.1:10085',
            'xray': '/usr/local/bin/xray', 'xray_config': str(config), 'marks': True, 'local_exit': {},
            'addresses': {name: value[0] for name, value in M.NODES.items()},
            'relay': {'port': PORT, 'tls': True, 'server_name': 'relay.example', 'certificate': '/c', 'key': '/k',
                      'ids': {str(n): str(uuid.UUID(int=n)) for n in range(1, 17)}}}))
        self.pin = self.base / 'pin' / 'pin-firewall.py'
        self.pin.write_text('')
        self.commands, self.snapshots, self.snapshot_code = [], [], 0

        real = pathlib.Path

        def remapped(*parts):
            text = str(real(*parts))
            if text.startswith(('/var/lib/', '/root/', '/usr/sbin/')):
                return real(str(self.base) + text)
            return real(text)

        for name, value in (('Path', remapped), ('LIB', self.base / 'lib'), ('ETC', self.base / 'etc'),
                            ('SETTINGS', self.base / 'etc/settings.json'), ('NFT_FILE', self.base / 'etc/rate.nft'),
                            ('UNITS', self.base / 'units'), ('HERE', self.base / 'stage'), ('PIN_TOOL', self.pin),
                            ('run', self.run_stub), ('ruleset', lambda: {'nftables': [dict(i) for i in self.state]}),
                            ('node_identity', lambda: ('USA-IAD-A1', 'panai-iad')), ('guard', lambda name: Guard),
                            ('guard_offline_check', lambda name: 0), ('xray_state', lambda: 'stub')):
            self.patch(M, name, value)
        self.patch(M.socket, 'socket', NoListener)
        self.patch(M.os, 'chown', lambda *args: None)
        self.patch(sys, 'stdout', open(os.devnull, 'w'))

    def patch(self, target, name, value):
        patcher = patch.object(target, name, value)
        patcher.start()
        self.addCleanup(patcher.stop)

    def tearDown(self):
        sys.stdout.close()
        sys.path[:] = self.path_before
        sys.modules.pop('development_rotation', None)
        self.temp.cleanup()

    def digest(self):
        return Guard.firewall_digest({'nftables': self.state})

    @staticmethod
    def ours(item):
        return any(isinstance(body, dict) and M.TABLE in (body.get('name'), body.get('table')) for body in item.values())

    def has_table(self):
        return any(item in self.state for item in OURS)

    def run_stub(self, command, check=True, timeout=30, stdin=None):
        self.commands.append(list(command))
        code, out = 0, b''
        if command[:2] == ['nft', '-f']:                       # the file replaces the table; its content is part of the firewall
            self.state[:] = [item for item in self.state if not self.ours(item)]
            self.state.extend(dict(item) for item in OURS)
            self.state.append({'rule': {'family': 'inet', 'table': M.TABLE, 'expr': hashlib.sha256(M.NFT_FILE.read_bytes()).hexdigest()}})
        elif command[:3] == ['nft', 'delete', 'table']:
            self.state[:] = [item for item in self.state if not self.ours(item)]
        elif command == ['nft', 'list', 'tables']:
            out = ''.join('table inet %s\n' % i['table']['name'] for i in self.state if 'table' in i).encode()
        elif command[:3] == ['nft', 'list', 'table']:
            out = M.NFT_FILE.read_bytes()
        elif command[-1] == 'snapshot':
            self.snapshots.append({'command': list(command), 'table': self.has_table(), 'rate_file': M.NFT_FILE.exists(),
                                   'baseline_is_live': json.loads(self.baseline.read_bytes())['firewall_sha256'] == self.digest()})
            code = self.snapshot_code
        if check and code:
            M.die('stub failure')
        return Done(code, out, b'REFUSED: stub pin tool' if code else b'')

    def prepare(self):
        M.prepare(argparse.Namespace(node='USA-IAD-A1', anchor=ANCHOR, port=PORT, settings_in=str(self.settings_in)))

    def prepared_by_hand(self):
        self.state.extend(dict(item) for item in OURS)
        self.baseline.write_text(json.dumps({'firewall_sha256': self.digest(), 'authorized_transition': 'add'}))
        for path in (M.SETTINGS, M.NFT_FILE, M.UNITS / M.RATE_UNIT, M.UNITS / M.EXIT_UNIT):
            path.write_text('{}')

    def test_prepare_retakes_the_snapshot_once_the_new_baseline_is_pinned(self):
        self.prepare()
        self.assertEqual(self.snapshots, [{'command': ['python3', '-I', '-B', str(self.pin), 'snapshot'],
                                           'table': True, 'rate_file': True, 'baseline_is_live': True}])
        self.assertTrue(self.has_table())
        self.assertNotEqual(self.baseline.read_bytes(), self.baseline_before)
        self.assertTrue((M.UNITS / M.RATE_UNIT).exists())

    def test_prepare_undoes_table_and_baseline_when_the_snapshot_is_refused(self):
        self.snapshot_code = 1
        with self.assertRaises(SystemExit) as caught:
            self.prepare()
        self.assertIn('boot snapshot was not refreshed', str(caught.exception))
        self.assertIn('stub pin tool', str(caught.exception))
        self.assertEqual(len(self.snapshots), 1)
        self.assertFalse(self.has_table())
        self.assertEqual(self.baseline.read_bytes(), self.baseline_before)
        self.assertFalse(M.SETTINGS.exists() or M.NFT_FILE.exists())
        self.assertFalse((M.UNITS / M.RATE_UNIT).exists() or (M.UNITS / M.EXIT_UNIT).exists())

    def test_prepare_without_the_pin_tool_runs_no_snapshot(self):
        self.pin.unlink()
        self.prepare()
        self.assertEqual(self.snapshots, [])
        self.assertTrue(self.has_table())
        self.assertIn(['nft', '-f', str(M.NFT_FILE)], self.commands)      # the stand-in did see the run

    def change_installed_limit(self, bits_per_second):
        """As after an update of the library on the node: the installed policy names another bandwidth."""
        path = M.LIB / 'development_rotation.py'
        text = path.read_text()
        self.assertEqual(text.count('LIMIT_BPS = 2_000_000'), 1)
        path.write_text(text.replace('LIMIT_BPS = 2_000_000', 'LIMIT_BPS = %d' % bits_per_second))
        sys.modules.pop('development_rotation', None)            # a new installer process imports the library afresh

    def test_rate_reloads_the_table_and_repins_baseline_and_snapshot(self):
        self.prepare()
        self.assertIn('limit rate over 250000 bytes/second burst 128 kbytes drop', M.NFT_FILE.read_text())
        pinned, old_file = self.baseline.read_bytes(), M.NFT_FILE.read_bytes()
        self.change_installed_limit(4_000_000)
        del self.commands[:]
        M.rate(argparse.Namespace())
        text = M.NFT_FILE.read_text()
        self.assertEqual(text.count('limit rate over 500000 bytes/second burst 128 kbytes drop'), 32)
        self.assertNotIn('250000 bytes/second', text)
        self.assertEqual(self.commands[:2], [['nft', '-c', '-f', str(M.NFT_FILE)], ['nft', '-f', str(M.NFT_FILE)]])
        self.assertNotEqual(self.baseline.read_bytes(), pinned)
        after = json.loads(self.baseline.read_bytes())
        self.assertEqual(after['firewall_sha256'], self.digest())
        self.assertIn('development buckets now 500000 bytes/second', after['authorized_transition'])
        self.assertEqual(len(self.snapshots), 2)
        self.assertEqual(self.snapshots[-1], {'command': ['python3', '-I', '-B', str(self.pin), 'snapshot'],
                                              'table': True, 'rate_file': True, 'baseline_is_live': True})
        backups = sorted((self.base / 'root').glob('panai-development-backup-*'))
        self.assertEqual((backups[-1] / 'baseline.json').read_bytes(), pinned)    # what a rollback needs is kept
        self.assertEqual((backups[-1] / 'rate.nft').read_bytes(), old_file)
        self.assertFalse(any(command[:2] == ['systemctl', 'restart'] or 'xray' in ' '.join(command) for command in self.commands))

    def test_rate_does_nothing_when_the_limit_did_not_change(self):
        self.prepare()
        pinned = self.baseline.read_bytes()
        del self.commands[:]
        sys.modules.pop('development_rotation', None)
        M.rate(argparse.Namespace())
        self.assertEqual(self.baseline.read_bytes(), pinned)
        self.assertEqual(len(self.snapshots), 1)
        self.assertFalse(any(command[:2] == ['nft', '-f'] for command in self.commands))

    def test_rate_puts_the_previous_table_and_baseline_back_when_the_snapshot_is_refused(self):
        self.prepare()
        pinned, old_file = self.baseline.read_bytes(), M.NFT_FILE.read_bytes()
        self.change_installed_limit(4_000_000)
        self.snapshot_code = 1
        with self.assertRaises(SystemExit) as caught:
            M.rate(argparse.Namespace())
        self.assertIn('boot snapshot was not refreshed', str(caught.exception))
        self.assertEqual(M.NFT_FILE.read_bytes(), old_file)
        self.assertEqual(self.baseline.read_bytes(), pinned)
        self.assertEqual(json.loads(pinned)['firewall_sha256'], self.digest())    # the previous table is loaded again

    def test_rate_refuses_a_firewall_that_already_differs_from_the_baseline(self):
        self.prepare()
        pinned, old_file = self.baseline.read_bytes(), M.NFT_FILE.read_bytes()
        self.change_installed_limit(4_000_000)
        self.state.append({'table': {'family': 'ip', 'name': 'somebody_else'}})
        del self.commands[:]
        with self.assertRaises(SystemExit) as caught:
            M.rate(argparse.Namespace())
        self.assertIn('already differs', str(caught.exception))
        self.assertEqual((M.NFT_FILE.read_bytes(), self.baseline.read_bytes()), (old_file, pinned))
        self.assertFalse(any(command[:2] == ['nft', '-f'] for command in self.commands))

    def test_rollback_retakes_the_snapshot_after_the_table_and_its_boot_file_are_gone(self):
        self.prepared_by_hand()
        M.rollback(argparse.Namespace())
        self.assertEqual(self.snapshots, [{'command': ['python3', '-I', '-B', str(self.pin), 'snapshot'],
                                           'table': False, 'rate_file': False, 'baseline_is_live': True}])

    def test_rollback_reports_a_refused_snapshot_after_finishing_the_removal(self):
        self.prepared_by_hand()
        self.snapshot_code = 1
        with self.assertRaises(SystemExit) as caught:
            M.rollback(argparse.Namespace())
        self.assertIn('boot snapshot was not refreshed', str(caught.exception))
        self.assertFalse(self.has_table())
        self.assertFalse(M.SETTINGS.exists() or M.NFT_FILE.exists() or (M.UNITS / M.RATE_UNIT).exists())
        self.assertEqual(json.loads(self.baseline.read_bytes())['firewall_sha256'], self.digest())


if __name__ == '__main__':
    unittest.main()
