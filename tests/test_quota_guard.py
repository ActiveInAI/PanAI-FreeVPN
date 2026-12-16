# SPDX-License-Identifier: AGPL-3.0-or-later
"""quota-guard: meter a node's own traffic; limited accounts pause at one threshold, unlimited accounts at a later one."""
import datetime
import http.client
import importlib.util
import json
import os
import re
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import unittest
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('quota_guard', ROOT / 'scripts' / 'quota-guard.py')
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)

GIB = 2**30
XRAY = os.environ.get('XRAY_BIN', '/usr/local/bin/xray')
UNLIMITED = ['全栈专用', '管理专用']
NAMES = ['全栈专用-001', '管理专用-001', '管理专用-002', '财务专用-001', '财务专用-002', '开发专用-003']
LIMITED = {'财务专用-001', '财务专用-002', '开发专用-003'}


def utc(*parts):
    return int(datetime.datetime(*parts, tzinfo=datetime.timezone.utc).timestamp())


def settings(**over):
    value = {'schema': 3, 'interface': 'eth0', 'plan_bytes': 2000 * GIB, 'pause_fraction': 0.75, 'unlimited_pause_fraction': 0.85, 'count': 'rx+tx',
             'unit': 'xray.service', 'xray': '/usr/local/bin/xray', 'api': '127.0.0.1:10085',
             'xray_config': '/usr/local/etc/xray/config.json', 'inbounds': ['vless-in', 'vless-h3'], 'unlimited_groups': list(UNLIMITED)}
    value.update(over)
    return value


def state(**over):
    value = {'schema': 1, 'period_end': utc(2026, 12, 20, 8, 35), 'reset_day': 20, 'used_bytes': 0, 'boot_id': 'boot-a',
             'rx': 1000, 'tx': 2000, 'updated_at': utc(2026, 11, 21, 3, 0)}
    value.update(over)
    return value


def xray_config(names=NAMES, tags=('vless-in', 'vless-h3'), decryption='none'):
    return {'inbounds': [{'tag': tag, 'listen': '127.0.0.1', 'port': 4443 + index, 'protocol': 'vless', 'streamSettings': {'network': 'tcp'},
                          'settings': {'decryption': decryption, 'clients': [{'id': str(uuid.uuid5(uuid.NAMESPACE_DNS, name)), 'email': name} for name in names]}}
                         for index, tag in enumerate(tags)] + [{'tag': 'api', 'protocol': 'dokodemo-door'}]}


class Unit:
    """systemctl stand-in: only is-active is ever asked."""

    def __init__(self, active=True):
        self.active, self.calls = active, []

    def __call__(self, *args):
        self.calls.append(args)
        if args[0] != 'is-active':
            raise AssertionError('the guard must not %s a unit' % args[0])
        return type('Done', (), {'returncode': 0 if self.active else 3})()


class Runtime:
    """Xray API stand-in holding the live accounts per inbound. Like the real one it never reports a failed change."""

    def __init__(self, tags=('vless-in', 'vless-h3'), names=NAMES, deaf=()):
        self.live, self.deaf, self.calls = {tag: set(names) for tag in tags}, set(deaf), []

    def names(self, tag):
        return set(self.live[tag])

    def remove(self, tag, names):
        self.calls.append(('remove', tag, sorted(names)))
        if 'remove' not in self.deaf:
            self.live[tag] -= set(names)

    def add(self, inbound):
        self.calls.append(('add', inbound['tag'], sorted(client['email'] for client in inbound['settings']['clients'])))
        assert set(inbound) == {'tag', 'listen', 'port', 'protocol', 'settings'} and inbound['settings']['decryption'] == 'none'
        if 'add' not in self.deaf:
            self.live[inbound['tag']] |= {client['email'] for client in inbound['settings']['clients']}


class Metering(unittest.TestCase):
    def test_counts_both_directions_or_one_as_configured(self):
        now = utc(2026, 11, 21, 3, 1)
        for mode, expected in (('rx+tx', 700), ('tx', 500), ('rx', 200)):
            new = guard.account(settings(count=mode), state(), (1200, 2500), 'boot-a', now)
            self.assertEqual(new['used_bytes'], expected)
            self.assertEqual((new['rx'], new['tx'], new['boot_id'], new['updated_at']), (1200, 2500, 'boot-a', now))

    def test_after_a_reboot_the_counters_count_from_zero_and_nothing_is_subtracted(self):
        new = guard.account(settings(), state(used_bytes=10_000), (300, 400), 'boot-b', utc(2026, 11, 21, 3, 1))
        self.assertEqual(new['used_bytes'], 10_700)
        wrapped = guard.account(settings(), state(used_bytes=10_000), (10, 20), 'boot-a', utc(2026, 11, 21, 3, 1))   # same boot, counters went back
        self.assertEqual(wrapped['used_bytes'], 10_030)

    def test_plan_reset_zeroes_the_meter_and_moves_the_period_one_month(self):
        new = guard.account(settings(), state(used_bytes=1900 * GIB), (5000, 9000), 'boot-a', utc(2026, 12, 20, 8, 35))
        self.assertEqual(new['used_bytes'], 0)
        self.assertEqual(new['period_end'], utc(2027, 1, 20, 8, 35))
        just_before = guard.account(settings(), state(used_bytes=1900 * GIB), (1000, 2000), 'boot-a', utc(2026, 12, 20, 8, 34, 59))
        self.assertEqual((just_before['used_bytes'], just_before['period_end']), (1900 * GIB, utc(2026, 12, 20, 8, 35)))
        long_gap = guard.account(settings(), state(), (1000, 2000), 'boot-a', utc(2027, 3, 1))
        self.assertEqual(long_gap['period_end'], utc(2027, 3, 20, 8, 35))                     # never left in the past

    def test_reset_day_survives_short_months(self):
        end = utc(2027, 1, 31, 10, 0)
        feb = guard.next_period_end(end, 31)
        self.assertEqual(feb, utc(2027, 2, 28, 10, 0))
        self.assertEqual(guard.next_period_end(feb, 31), utc(2027, 3, 31, 10, 0))             # back on the 31st
        self.assertEqual(guard.next_period_end(utc(2026, 12, 20, 8, 35), 20), utc(2027, 1, 20, 8, 35))

    def test_pause_threshold_is_the_fraction_of_the_plan(self):
        limit = int(2000 * GIB * 0.75)
        self.assertFalse(guard.must_pause(settings(), state(used_bytes=limit - 1)))
        self.assertTrue(guard.must_pause(settings(), state(used_bytes=limit)))
        later = int(2000 * GIB * 0.85)
        self.assertEqual([guard.level(settings(), state(used_bytes=used)) for used in (limit - 1, limit, later - 1, later, 2000 * GIB)], [0, 1, 1, 2, 2])
        self.assertEqual(guard.level(settings(unlimited_pause_fraction=0.75), state(used_bytes=limit)), 2)     # one line for everyone

    def test_settings_and_state_are_strict(self):
        guard.validate_settings(settings())
        guard.validate_state(state())
        for bad in (settings(pause_fraction=1.0), settings(pause_fraction=0.2), settings(pause_fraction=1), settings(count='both'),
                    settings(plan_bytes=0), settings(interface='eth0;x'), dict(settings(), extra=1), settings(schema=2),
                    settings(unlimited_pause_fraction=0.7), settings(unlimited_pause_fraction=1.0), settings(unlimited_pause_fraction=1),
                    settings(unlimited_groups=[]), settings(unlimited_groups=['管理专用', '管理专用']), settings(inbounds=[]),
                    settings(inbounds=['-tag=x']), settings(api='0.0.0.0:10085'), settings(api='192.0.2.231:10085'),
                    settings(xray='xray'), settings(unit='xray')):
            self.assertRaises(ValueError, guard.validate_settings, bad)
        for bad in (state(used_bytes=-1), state(reset_day=0), state(used_bytes=1.5), dict(state(), extra=1)):
            self.assertRaises(ValueError, guard.validate_state, bad)


class Roster(unittest.TestCase):
    def test_accounts_are_split_by_group_and_the_inbound_is_carried_without_them(self):
        found = guard.roster(settings(), xray_config())
        self.assertEqual(sorted(found), ['vless-h3', 'vless-in'])
        skeleton, clients = found['vless-in']
        self.assertEqual(skeleton, {'tag': 'vless-in', 'listen': '127.0.0.1', 'port': 4443, 'protocol': 'vless', 'settings': {'decryption': 'none'}})
        self.assertEqual(sorted(clients), sorted(NAMES))
        self.assertEqual({name for name in clients if guard.group(name) not in UNLIMITED}, LIMITED)
        self.assertEqual(guard.group('会议室专用-016'), '会议室专用')
        self.assertEqual(guard.group('管理专用'), '管理专用')

    def test_a_configuration_that_does_not_fit_is_refused(self):
        for bad in (xray_config(tags=('vless-in',)),                               # an expected inbound is missing
                    xray_config(names=['全栈专用-001', '管理专用-001']),             # nobody would be paused
                    xray_config(names=['财务专用-001', '财务专用-002']),             # nobody would stay
                    xray_config(names=NAMES + ['财务专用-001']),                    # a name twice
                    xray_config(names=NAMES + [''])):
            self.assertRaises(ValueError, guard.roster, settings(), bad)


class Converging(unittest.TestCase):
    BELOW, AT, LATER = 1499 * GIB, 1500 * GIB, 1700 * GIB

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.marker = Path(self.temp.name) / 'LIMITED_PAUSED'
        self.said = []

    def tearDown(self):
        self.temp.cleanup()

    def converge(self, used, runtime, unit=None, config=None):
        return guard.converge(settings(), state(used_bytes=used), marker=self.marker, api=runtime, control=unit or Unit(),
                              read_config=lambda: config or xray_config(), say=self.said.append)

    def test_below_the_threshold_nothing_is_asked_or_touched(self):
        runtime, unit = Runtime(), Unit()
        self.assertIsNone(self.converge(self.BELOW, runtime, unit))
        self.assertFalse(self.marker.exists())
        self.assertEqual((runtime.calls, unit.calls), ([], []))

    def test_reaching_the_threshold_takes_out_limited_accounts_only_and_only_once(self):
        runtime = Runtime()
        self.assertEqual(self.converge(self.AT, runtime), 'paused')
        self.assertTrue(self.marker.exists())
        for tag in ('vless-in', 'vless-h3'):
            self.assertEqual(runtime.live[tag], set(NAMES) - LIMITED)               # every unlimited account stays
        self.assertEqual(runtime.calls, [('remove', 'vless-h3', sorted(LIMITED)), ('remove', 'vless-in', sorted(LIMITED))])
        self.assertIsNone(self.converge(self.AT + GIB, runtime))                    # next tick: nothing left to do
        self.assertEqual(len(runtime.calls), 2)
        self.assertEqual(len(self.said), 1)
        self.assertFalse(any(name in line for line in self.said for name in NAMES))  # no account in the journal

    def test_at_the_later_threshold_unlimited_accounts_are_taken_out_as_well(self):
        runtime = Runtime()
        runtime.live['vless-in'].add('panai-dev-relay-001')                         # not from the on-disk inbound: never touched
        self.assertEqual(self.converge(self.AT, runtime), 'paused')
        self.assertIsNone(self.converge(self.LATER - 1, runtime))                   # still below the later threshold
        self.assertEqual(runtime.live['vless-h3'], set(NAMES) - LIMITED)
        self.assertEqual(self.converge(self.LATER, runtime), 'paused')
        self.assertEqual(runtime.live, {'vless-in': {'panai-dev-relay-001'}, 'vless-h3': set()})
        self.assertEqual(guard.recorded_level(self.marker), 2)
        self.assertIsNone(self.converge(self.LATER + GIB, runtime))
        self.assertEqual([line.split(' paused')[0] for line in self.said], ['quota guard: limited accounts', 'quota guard: all accounts'])
        self.assertEqual(self.converge(0, runtime), 'resumed')                      # plan reset: everyone is back at once
        self.assertEqual(runtime.live, {'vless-in': set(NAMES) | {'panai-dev-relay-001'}, 'vless-h3': set(NAMES)})
        self.assertFalse(self.marker.exists())

    def test_straight_to_the_later_threshold_and_back_down_one_level(self):
        runtime = Runtime()
        self.assertEqual(self.converge(self.LATER, runtime), 'paused')              # e.g. the meter was calibrated upwards
        self.assertEqual(runtime.live['vless-in'], set())
        self.assertEqual(self.converge(self.AT, runtime), 'paused')                 # calibrated down: unlimited accounts return, limited stay out
        self.assertEqual(runtime.live, {'vless-in': set(NAMES) - LIMITED, 'vless-h3': set(NAMES) - LIMITED})
        self.assertEqual(guard.recorded_level(self.marker), 1)

    def test_a_marker_that_cannot_be_read_is_rewritten_and_acted_on(self):
        self.marker.write_text('garbage\n')
        runtime = Runtime()
        self.assertEqual(self.converge(self.AT, runtime), 'paused')
        self.assertEqual(guard.recorded_level(self.marker), 1)
        self.marker.write_text('garbage\n')
        self.assertEqual(self.converge(0, runtime), 'resumed')                      # below every threshold: everyone back, marker gone
        self.assertEqual(runtime.live['vless-in'], set(NAMES))

    def test_accounts_that_xray_reloaded_from_disk_are_taken_out_again(self):
        runtime = Runtime()
        self.converge(self.AT, runtime)
        runtime.live['vless-h3'] = set(NAMES)                                       # Xray restarted behind the guard's back
        self.assertIsNone(self.converge(self.AT, runtime))
        self.assertEqual(runtime.live['vless-h3'], set(NAMES) - LIMITED)
        self.assertEqual(len(self.said), 1)

    def test_after_the_plan_reset_every_account_is_back_and_only_the_missing_ones_are_added(self):
        runtime = Runtime()
        self.converge(self.AT, runtime)
        runtime.live['vless-in'] |= {'财务专用-001'}                                 # partly back already
        del runtime.calls[:]
        self.assertEqual(self.converge(0, runtime), 'resumed')
        self.assertFalse(self.marker.exists())
        self.assertEqual(runtime.live, {'vless-in': set(NAMES), 'vless-h3': set(NAMES)})
        self.assertEqual(runtime.calls, [('add', 'vless-h3', sorted(LIMITED)), ('add', 'vless-in', sorted(LIMITED - {'财务专用-001'}))])
        self.assertIsNone(self.converge(0, runtime))                                # and only once
        self.assertEqual(len(runtime.calls), 2)

    def test_a_change_that_did_not_happen_is_an_error_whatever_the_api_said(self):
        deaf = Runtime(deaf=['remove'])
        self.assertRaises(RuntimeError, self.converge, self.AT, deaf)
        self.assertTrue(self.marker.exists())                                       # the next tick tries again
        self.assertEqual(self.said, [])
        runtime = Runtime(deaf=['add'])
        self.converge(self.AT, runtime)
        self.assertRaises(RuntimeError, self.converge, 0, runtime)
        self.assertTrue(self.marker.exists())                                       # still marked: the accounts are not back yet
        runtime.deaf.clear()
        self.assertEqual(self.converge(0, runtime), 'resumed')
        self.assertEqual(runtime.live['vless-in'], set(NAMES))

    def test_xray_is_left_alone_until_its_unit_is_fully_active(self):
        runtime, unit = Runtime(), Unit(active=False)                               # e.g. start-up check still running
        self.assertEqual(self.converge(self.AT, runtime, unit), 'paused')
        self.assertEqual(runtime.calls, [])
        self.assertTrue(self.marker.exists())
        unit.active = True
        self.assertIsNone(self.converge(self.AT, runtime, unit))
        self.assertEqual(runtime.live['vless-in'], set(NAMES) - LIMITED)
        unit.active = False                                                         # reset while Xray is down: a start loads all from disk
        self.assertEqual(self.converge(0, runtime, unit), 'resumed')
        self.assertFalse(self.marker.exists())
        self.assertEqual(len(runtime.calls), 2)
        self.assertTrue(all(call == ('is-active', '--quiet', 'xray.service') for call in unit.calls))

    def test_a_configuration_that_does_not_fit_changes_nothing(self):
        runtime = Runtime()
        self.assertRaises(ValueError, self.converge, self.AT, runtime, None, xray_config(tags=('vless-in',)))
        self.assertEqual(runtime.calls, [])

    def test_service_gets_a_private_runtime_directory_and_never_names_a_unit_action(self):
        self.assertIn('RuntimeDirectory=panai-quota-guard\nRuntimeDirectoryMode=0700\n', guard.SERVICE_TEXT)
        code = re.sub(r'#.*', '', (ROOT / 'scripts' / 'quota-guard.py').read_text().split('"""', 2)[2])
        self.assertIsNone(re.search(r"""['"](stop|start|restart|reload|kill)['"]""", code))


class Echo(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b'echo-ok'
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def wait_port(port):
    for _ in range(100):
        with socket.socket() as probe:
            probe.settimeout(0.2)
            if probe.connect_ex(('127.0.0.1', port)) == 0:
                return
        time.sleep(0.05)
    raise RuntimeError('port %d never opened' % port)


@unittest.skipUnless(os.path.exists(XRAY), 'xray binary not installed')
class RealXray(unittest.TestCase):
    """A loopback node with the production inbound shape (post-quantum VLESS, two inbounds) and one client per account."""
    PORTS = {'vless-in': 21301, 'vless-h3': 21302, 'api': 21303}
    WHO = {'全栈专用-001': 21311, '财务专用-001': 21312, '开发专用-003': 21313}

    @classmethod
    def setUpClass(cls):
        cls.dir = Path(tempfile.mkdtemp(prefix='quota-guard-'))
        pair = re.findall(r'"(decryption|encryption)":\s*"([^"]+)"', subprocess.run([XRAY, 'vlessenc'], capture_output=True, text=True, timeout=20).stdout)
        keys = dict(pair[:2])
        if set(keys) != {'decryption', 'encryption'}:
            raise RuntimeError('xray vlessenc gave no key pair')
        loopback = {'finalRules': [{'action': 'allow', 'ip': ['127.0.0.0/8']}]}   # Xray 26.7 blackholes loopback targets otherwise
        config = xray_config(decryption=keys['decryption'])
        for inbound in config['inbounds'][:2]:
            inbound['port'] = cls.PORTS[inbound['tag']]
        config['inbounds'][2] = {'tag': 'api', 'listen': '127.0.0.1', 'port': cls.PORTS['api'], 'protocol': 'dokodemo-door', 'settings': {'address': '127.0.0.1'}}
        config.update({'log': {'loglevel': 'warning'}, 'api': {'tag': 'api', 'services': ['HandlerService']},
                       'outbounds': [{'tag': 'direct', 'protocol': 'freedom', 'settings': loopback}],
                       'routing': {'rules': [{'type': 'field', 'inboundTag': ['api'], 'outboundTag': 'api'}]}})
        cls.config = config
        ids = {client['email']: client['id'] for client in config['inbounds'][0]['settings']['clients']}
        client = {'log': {'loglevel': 'warning'},
                  'inbounds': [{'tag': name, 'listen': '127.0.0.1', 'port': port, 'protocol': 'http'} for name, port in cls.WHO.items()],
                  'outbounds': [{'tag': name, 'protocol': 'vless', 'settings': {'vnext': [{
                      'address': '127.0.0.1', 'port': cls.PORTS['vless-h3' if name == '开发专用-003' else 'vless-in'],
                      'users': [{'id': ids[name], 'encryption': keys['encryption']}]}]}} for name in cls.WHO],
                  'routing': {'rules': [{'type': 'field', 'inboundTag': [name], 'outboundTag': name} for name in cls.WHO]}}
        cls.echo = ThreadingHTTPServer(('127.0.0.1', 0), Echo)
        cls.PORTS = dict(cls.PORTS, echo=cls.echo.server_port)
        threading.Thread(target=cls.echo.serve_forever, daemon=True).start()
        cls.procs, cls.handles = [], []
        for name, value in (('node', config), ('client', client)):
            (cls.dir / (name + '.json')).write_text(json.dumps(value))
            cls.handles.append(open(cls.dir / (name + '.log'), 'w'))
            cls.procs.append(subprocess.Popen([XRAY, 'run', '-c', str(cls.dir / (name + '.json'))], stdout=cls.handles[-1], stderr=subprocess.STDOUT))
        for port in list(cls.PORTS.values()) + list(cls.WHO.values()):
            wait_port(port)
        time.sleep(0.3)
        if any(proc.poll() is not None for proc in cls.procs):
            raise RuntimeError('a simulated process exited during start-up')
        cls.settings = guard.validate_settings(settings(xray=XRAY, api='127.0.0.1:%d' % cls.PORTS['api'], xray_config=str(cls.dir / 'node.json')))
        cls.api = guard.Api(cls.settings, cls.dir / 'run')

    @classmethod
    def tearDownClass(cls):
        for proc in cls.procs:
            proc.terminate()
        for proc in cls.procs:
            proc.wait(timeout=10)
        for handle in cls.handles:
            handle.close()
        cls.echo.shutdown()
        cls.echo.server_close()
        shutil.rmtree(cls.dir)

    def fetch(self, who):
        # Speak to the proxy socket directly: urllib would bypass it for loopback targets.
        connection = http.client.HTTPConnection('127.0.0.1', self.WHO[who], timeout=8)
        try:
            connection.request('GET', 'http://127.0.0.1:%d/' % self.PORTS['echo'])
            reply = connection.getresponse()
            body = reply.read().decode()
            return body if reply.status == 200 else 'FAILED:%d' % reply.status
        except Exception as error:
            return 'FAILED:' + type(error).__name__
        finally:
            connection.close()

    def converge(self, used):
        return guard.converge(self.settings, state(used_bytes=used), marker=self.dir / 'LIMITED_PAUSED', api=self.api, control=Unit(),
                              say=lambda text: None)

    def test_pause_and_resume_against_a_running_xray(self):
        everyone = set(NAMES)
        self.assertEqual({who: self.fetch(who) for who in self.WHO}, dict.fromkeys(self.WHO, 'echo-ok'))
        self.assertEqual(self.converge(1499 * GIB), None)
        self.assertEqual((self.api.names('vless-in'), self.api.names('vless-h3')), (everyone, everyone))

        self.assertEqual(self.converge(1500 * GIB), 'paused')
        self.assertEqual((self.api.names('vless-in'), self.api.names('vless-h3')), (everyone - LIMITED, everyone - LIMITED))
        self.assertEqual(self.fetch('全栈专用-001'), 'echo-ok')                       # unlimited: unaffected
        self.assertTrue(self.fetch('财务专用-001').startswith('FAILED'))              # limited: refused on both inbounds
        self.assertTrue(self.fetch('开发专用-003').startswith('FAILED'))
        self.assertIsNone(self.converge(1500 * GIB))                                 # idempotent against the real API

        self.assertEqual(self.converge(1700 * GIB), 'paused')                        # later threshold: nobody is admitted, Xray keeps running
        self.assertEqual((self.api.names('vless-in'), self.api.names('vless-h3')), (set(), set()))
        self.assertTrue(all(self.fetch(who).startswith('FAILED') for who in self.WHO))
        self.assertTrue(all(proc.poll() is None for proc in self.procs))
        self.assertEqual(self.converge(1500 * GIB), 'paused')                        # back down one level: unlimited accounts return
        self.assertEqual(self.fetch('全栈专用-001'), 'echo-ok')
        self.assertTrue(self.fetch('财务专用-001').startswith('FAILED'))

        self.assertEqual(self.converge(0), 'resumed')
        self.assertEqual((self.api.names('vless-in'), self.api.names('vless-h3')), (everyone, everyone))
        self.assertEqual({who: self.fetch(who) for who in self.WHO}, dict.fromkeys(self.WHO, 'echo-ok'))
        self.assertEqual(list((self.dir / 'run').iterdir()), [])                     # no identity file left behind
        self.assertFalse((self.dir / 'LIMITED_PAUSED').exists())

    def test_the_real_api_reports_success_for_changes_that_did_not_happen(self):
        # This is why converge reads back: both calls exit 0 although nothing changed.
        self.api.remove('vless-in', ['不存在专用-001'])
        skeleton, clients = guard.roster(self.settings, self.config)['vless-in']
        self.api.add(dict(skeleton, settings=dict(skeleton['settings'], clients=[clients['全栈专用-001']])))
        self.assertEqual(self.api.names('vless-in') >= {'全栈专用-001'}, True)


if __name__ == '__main__':
    unittest.main()
