# SPDX-License-Identifier: AGPL-3.0-or-later
"""Server-side exit rotation: pure builders plus a real-Xray two-node integration run."""
import copy
import datetime
import importlib.util
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import http.client
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'panel-api'))
spec = importlib.util.spec_from_file_location('development_exit_controller', ROOT / 'panel-api' / 'development_exit_controller.py')
ctl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ctl)
rotation = ctl.rotation

XRAY = os.environ.get('XRAY_BIN', '/usr/local/bin/xray')
# Xray 26.7 blackholes loopback targets from freedom unless a final rule allows them.
LOOPBACK_OK = {'finalRules': [{'action': 'allow', 'ip': ['127.0.0.0/8']}]}
ADDR = {'USA-LAX-A1': '127.0.0.3', 'NZL-AKL-A1': '127.0.0.2', 'USA-IAD-A1': '127.0.0.1'}


def settings(node='USA-IAD-A1', enabled=(3,), **over):
    value = {'schema': 1, 'node': node, 'anchor_unix': 1_700_000_000, 'enabled': list(enabled),
             'api': '127.0.0.1:10085', 'xray': XRAY, 'xray_config': '/nonexistent', 'marks': True, 'local_exit': {},
             'addresses': {'USA-LAX-A1': '93.179.112.188', 'NZL-AKL-A1': '194.5.147.41', 'USA-IAD-A1': '45.11.230.84'},
             'relay': {'port': 28443, 'tls': True, 'server_name': 'relay.example', 'certificate': '/c', 'key': '/k',
                       'ids': {str(n): str(uuid.UUID(int=n)) for n in range(1, 17)}}}
    value.update(over)
    return value


class Builders(unittest.TestCase):
    def test_settings_reject_unknown_key_account_and_duplicate_relay_identity(self):
        ctl.validate_settings(settings())
        bad = settings(); bad['extra'] = 1
        self.assertRaises(ValueError, ctl.validate_settings, bad)
        self.assertRaises(ValueError, ctl.validate_settings, settings(enabled=(17,)))
        self.assertRaises(ValueError, ctl.validate_settings, settings(enabled=(3, 3)))
        dup = settings(); dup['relay']['ids']['2'] = dup['relay']['ids']['1']
        self.assertRaises(ValueError, ctl.validate_settings, dup)
        missing = settings(); del missing['addresses']['USA-LAX-A1']
        self.assertRaises(ValueError, ctl.validate_settings, missing)

    def test_rotation_switch_is_optional_boolean_off_by_default_and_off_means_home_exit(self):
        ctl.validate_settings(settings(rotation=False))
        ctl.validate_settings(settings(rotation=True))
        for bad in (0, 1, 'off', None):
            self.assertRaises(ValueError, ctl.validate_settings, settings(rotation=bad))
        pol = ctl.policy(str(uuid.UUID(int=3)), 1_700_000_000)
        seen = set()
        for step in range(0, 86_400, 60):                    # a whole day
            now = 1_700_000_000 + step
            seen.add(ctl.target(pol, now, 'NZL-AKL-A1', True))
            self.assertEqual(ctl.target(pol, now, 'NZL-AKL-A1', False), 'NZL-AKL-A1')
        self.assertEqual(seen, set(rotation.ORDER))          # the same instants do rotate when it is on

    def test_nft_has_one_exact_two_megabit_bucket_per_account_and_direction(self):
        text = ctl.nft_text(settings())
        body = text.split('chain account_out')[1]
        out, inbound = body.split('chain account_in')
        self.assertEqual((rotation.LIMIT_BPS, ctl.BYTES_PER_SECOND), (2_000_000, 250_000))
        rate = 'limit rate over 250000 bytes/second burst 128 kbytes drop'
        for number in range(1, 17):
            mark = 0x504E1000 + number
            self.assertEqual(out.count('meta mark %d ct mark set meta mark\n' % mark), 1)
            self.assertEqual(out.count('ct mark %d %s\n' % (mark, rate)), 1)
            self.assertEqual(inbound.count('ct mark %d %s\n' % (mark, rate)), 1)
        self.assertEqual(text.count(rate), 32)
        self.assertNotIn('counter', text)
        self.assertNotIn('log', text)
        self.assertNotIn(str(0x504E0003), text)          # legacy 003 bucket is not reused

    def test_relay_port_is_fenced_to_sibling_addresses_only(self):
        iad = ctl.nft_text(settings('USA-IAD-A1'))
        self.assertIn('elements = { 194.5.147.41, 93.179.112.188 }', iad)
        self.assertNotIn('45.11.230.84', iad)
        self.assertIn('tcp dport 28443 ip saddr != @relay_peers drop', iad)
        self.assertIn('meta nfproto ipv6 tcp dport 28443 drop', iad)
        akl = ctl.nft_text(settings('NZL-AKL-A1'))
        self.assertIn('elements = { 45.11.230.84, 93.179.112.188 }', akl)
        self.assertNotIn('194.5.147.41', akl)

    def test_local_exit_is_marked_freedom_and_remote_exit_is_marked_relay(self):
        conf = settings('USA-IAD-A1')
        local = ctl.exit_outbound(conf, 7, 'USA-IAD-A1')
        self.assertEqual(local, {'tag': 'panai-dev-007-USA-IAD-A1', 'protocol': 'freedom',
                                 'streamSettings': {'sockopt': {'mark': 0x504E1007}}})
        remote = ctl.exit_outbound(conf, 7, 'NZL-AKL-A1')
        hop = remote['settings']['vnext'][0]
        self.assertEqual((hop['address'], hop['port']), ('194.5.147.41', 28443))
        self.assertEqual(hop['users'], [{'id': conf['relay']['ids']['7'], 'encryption': 'none'}])
        self.assertEqual(remote['streamSettings']['sockopt'], {'mark': 0x504E1007})
        self.assertEqual(remote['streamSettings']['security'], 'tls')
        self.assertEqual(remote['streamSettings']['tlsSettings']['serverName'], 'relay.example')

    def test_relayed_traffic_can_only_leave_locally(self):
        for node in ctl.NODES:
            rule = ctl.relay_rule(settings(node), 5)
            self.assertEqual(rule['outboundTag'], 'panai-dev-005-' + node)
            self.assertEqual(rule['inboundTag'], ['panai-dev-relay'])
            self.assertEqual(rule['user'], ['panai-dev-relay-005'])
            self.assertNotIn('balancerTag', rule)

    def test_account_rule_defaults_to_first_node_without_health_selection(self):
        routing = ctl.account_routing(12)
        self.assertEqual(routing['balancers'], [{'tag': 'panai-dev-012', 'selector': ['panai-dev-012-USA-LAX-A1'],
                                                 'fallbackTag': 'panai-dev-012-USA-LAX-A1'}])
        self.assertEqual(routing['rules'][0]['user'], ['开发专用-012'])
        self.assertNotIn('strategy', routing['balancers'][0])

    def test_account_inventory_must_be_exactly_sixteen_and_consistent(self):
        clients = [{'email': '开发专用-%03d' % n, 'id': str(uuid.UUID(int=1000 + n))} for n in range(1, 17)]
        config = {'inbounds': [{'settings': {'clients': clients + [{'email': '开发专用-017', 'id': str(uuid.uuid4())}]}},
                               {'settings': {'clients': copy.deepcopy(clients)}}]}
        self.assertEqual(sorted(ctl.accounts(config)), list(range(1, 17)))
        short = {'inbounds': [{'settings': {'clients': clients[:15]}}]}
        self.assertRaises(ValueError, ctl.accounts, short)
        config['inbounds'][1]['settings']['clients'][4]['id'] = str(uuid.uuid4())
        self.assertRaises(ValueError, ctl.accounts, config)

    def test_rotation_never_stops_keeps_the_order_and_has_no_fixed_time(self):
        self.assertEqual((rotation.MIN_INTERVAL_MS, rotation.MAX_INTERVAL_MS), (3_000, 7_537_000))
        self.assertFalse(hasattr(rotation, 'PERIOD_MS') or hasattr(rotation, 'ACTIVE_MS'))     # no rotating days any more
        anchor = 1_700_000_000
        pol = ctl.policy(str(uuid.UUID(int=77)), anchor)
        for home in ('USA-IAD-A1', 'NZL-AKL-A1'):
            self.assertEqual(ctl.target(pol, anchor - 1, home, True), home)                    # before the anchor
            self.assertEqual(rotation.next_boundary(pol, anchor - 1), anchor)
        now, index, boundaries = anchor, 0, []
        while now < anchor + 10 * 86_400:                                   # ten days: never skipped, fixed order, never home
            node = ctl.NODES[index % 3]
            self.assertEqual(ctl.target(pol, now, 'home', True), node)
            end = rotation.next_boundary(pol, now)
            self.assertEqual(round((end - now) * 1000), rotation.interval_ms(pol, index))
            self.assertTrue(3 <= end - now <= 7537 + 0.0005)
            self.assertEqual(ctl.target(pol, end - 0.001, 'home', True), node)
            boundaries.append(end)
            now, index = end, index + 1
        self.assertTrue(150 < index < 310, index)                           # 864000 s / 3770 s mean is about 229 stops
        # Nothing happens at the former window edges: no switch at any whole day after the anchor.
        for day in range(1, 11):
            edge = anchor + day * 86_400
            self.assertNotIn(edge, boundaries)
            self.assertEqual(rotation.target_at(pol, edge - 0.001), rotation.target_at(pol, edge))
            self.assertIsNotNone(rotation.target_at(pol, edge + 43_200))
        # Years later the answer is still the plain sum of the stops, with or without the in-process speed-up.
        far = anchor + 3 * 365 * 86_400 + 12_345.678
        total, count = 0, 0
        while total <= round((far - anchor) * 1000):
            total += rotation.interval_ms(pol, count)
            count += 1
        self.assertEqual(rotation.target_at(pol, far), ctl.NODES[(count - 1) % 3])
        self.assertEqual(rotation.next_boundary(pol, far), anchor + total / 1000)
        rotation._ENDS.clear()                                              # as after a restart
        self.assertEqual((rotation.target_at(pol, far), rotation.next_boundary(pol, far)), (ctl.NODES[(count - 1) % 3], anchor + total / 1000))
        self.assertEqual(rotation.target_at(pol, anchor + 5), ctl.NODES[0])                    # earlier instants still resolve afterwards
        other = ctl.policy(str(uuid.UUID(int=78)), anchor)
        moved = ctl.policy(str(uuid.UUID(int=77)), anchor + 60)
        self.assertNotEqual([rotation.interval_ms(pol, s) for s in range(8)], [rotation.interval_ms(other, s) for s in range(8)])
        self.assertNotEqual([rotation.interval_ms(pol, s) for s in range(8)], [rotation.interval_ms(moved, s) for s in range(8)])
        self.assertTrue(any(rotation.interval_ms(pol, s) % 1000 for s in range(8)))             # millisecond, not whole seconds
        spread = [rotation.interval_ms(pol, s) for s in range(3000)]
        self.assertTrue(3_000 <= min(spread) < 33_000 and 7_507_000 < max(spread) <= 7_537_000)

    def test_production_anchor_rotates_without_end_from_2026_11_21_1708(self):
        # The owner started the rotation at 17:08 Beijing time on 2026-11-21 and then ruled out any fixed time of day.
        zone = datetime.timezone(datetime.timedelta(hours=8))
        pol = ctl.policy(str(uuid.UUID(int=79)), 1_795_252_080)

        def at(*when):
            return datetime.datetime(*when, tzinfo=zone).timestamp()

        self.assertEqual(at(2026, 11, 21, 17, 8, 0), 1_795_252_080)
        self.assertIsNone(rotation.target_at(pol, at(2026, 11, 21, 17, 7, 59)))
        for moment in ((2026, 11, 21, 17, 8, 0), (2026, 11, 22, 17, 8, 0), (2026, 11, 22, 18, 0, 0), (2026, 11, 23, 12, 0, 0),
                       (2026, 11, 24, 3, 0, 0), (2026, 12, 31, 23, 59, 59), (2027, 6, 1, 9, 0, 0)):
            self.assertIn(rotation.target_at(pol, at(*moment)), rotation.ORDER, moment)
        for day in range(1, 40):                                            # 17:08 is not a boundary on any later day
            edge = 1_795_252_080 + day * 86_400
            self.assertNotEqual(rotation.next_boundary(pol, edge - 0.001), edge)

    def test_policy_rejects_any_other_interval_period_or_skipping(self):
        pol = ctl.policy(str(uuid.UUID(int=80)), 1_700_000_000)
        for key, value in [('interval_min_ms', 780_000), ('interval_max_ms', 2_220_000), ('interval_max_ms', 537_000),
                           ('period_ms', 259_200_000), ('active_ms', 86_400_000),            # the former window fields are refused
                           ('skip_unavailable', True), ('schema', 4), ('schema', 5), ('bandwidth_bps', 100_000_000), ('bandwidth_bps', 10_000_000)]:
            self.assertRaises(ValueError, rotation.validate, dict(pol, **{key: value}))
        self.assertRaises(ValueError, rotation.validate, {k: v for k, v in pol.items() if k != 'anchor_unix'})


class Echo(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b'echo-ok'
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def wait_port(port, host='127.0.0.1'):
    for _ in range(100):
        with socket.socket() as probe:
            probe.settimeout(0.2)
            if probe.connect_ex((host, port)) == 0:
                return
        time.sleep(0.05)
    raise RuntimeError('port %d never opened' % port)


@unittest.skipUnless(os.path.exists(XRAY), 'xray binary not installed')
class TwoNodeIntegration(unittest.TestCase):
    """IAD-sim (entry) and AKL-sim (sibling exit) on loopback; LAX relay port is closed."""
    PORTS = {'iad_in': 39201, 'iad_api': 39202, 'akl_in': 39211, 'akl_api': 39212, 'echo': 39240,
             'dev3': 39231, 'other': 39232, 'dev5': 39233}
    RELAY = {'USA-IAD-A1': 39203, 'NZL-AKL-A1': 39213, 'USA-LAX-A1': 39223}

    @classmethod
    def setUpClass(cls):
        cls.dir = Path(tempfile.mkdtemp(prefix='exit-rotation-'))
        cls.procs, cls.logs, cls.handles = [], {}, {}
        cls.ids = {n: str(uuid.uuid4()) for n in range(1, 17)}
        cls.other_id = str(uuid.uuid4())
        relay_ids = {str(n): str(uuid.uuid4()) for n in range(1, 17)}
        cls.echo = ThreadingHTTPServer(('127.0.0.1', cls.PORTS['echo']), Echo)
        threading.Thread(target=cls.echo.serve_forever, daemon=True).start()
        clients = [{'id': cls.ids[n], 'email': '开发专用-%03d' % n} for n in range(1, 17)] + [{'id': cls.other_id, 'email': '其他专用-001'}]
        cls.settings = {}
        for name, node in (('iad', 'USA-IAD-A1'), ('akl', 'NZL-AKL-A1')):
            config = {'log': {'loglevel': 'warning'}, 'api': {'tag': 'api', 'services': ['HandlerService', 'RoutingService']},
                      'inbounds': [{'tag': 'vless-in', 'listen': '127.0.0.1', 'port': cls.PORTS[name + '_in'], 'protocol': 'vless',
                                    'settings': {'decryption': 'none', 'clients': clients}},
                                   {'tag': 'api', 'listen': '127.0.0.1', 'port': cls.PORTS[name + '_api'], 'protocol': 'dokodemo-door',
                                    'settings': {'address': '127.0.0.1'}}],
                      'outbounds': [{'tag': 'direct', 'protocol': 'freedom', 'settings': LOOPBACK_OK}, {'tag': 'block', 'protocol': 'blackhole'},
                                    {'tag': ctl.LEGACY_TAG, 'protocol': 'freedom', 'settings': LOOPBACK_OK}],
                      'routing': {'rules': [{'type': 'field', 'inboundTag': ['api'], 'outboundTag': 'api'},
                                            {'type': 'field', 'protocol': ['bittorrent'], 'outboundTag': 'block'},
                                            ctl.legacy_rule()]}}
            path = cls.dir / (name + '.json')
            path.write_text(json.dumps(config))
            cls.start(name, path)
            cls.settings[name] = ctl.validate_settings({
                'schema': 1, 'node': node, 'anchor_unix': 1_700_000_000, 'enabled': [], 'api': '127.0.0.1:%d' % cls.PORTS[name + '_api'],
                'xray': XRAY, 'xray_config': str(path), 'marks': False, 'local_exit': LOOPBACK_OK, 'addresses': dict(ADDR),
                'relay': {'port': dict(cls.RELAY), 'tls': False, 'server_name': '', 'certificate': '', 'key': '', 'ids': relay_ids}})

        def hop(tag, uid):
            return {'tag': tag, 'protocol': 'vless', 'settings': {'vnext': [{'address': '127.0.0.1', 'port': cls.PORTS['iad_in'],
                                                                           'users': [{'id': uid, 'encryption': 'none'}]}]}}
        client = {'log': {'loglevel': 'warning'},
                  'inbounds': [{'tag': t, 'listen': '127.0.0.1', 'port': cls.PORTS[t], 'protocol': 'http'} for t in ('dev3', 'other', 'dev5')],
                  'outbounds': [hop('dev3', cls.ids[3]), hop('other', cls.other_id), hop('dev5', cls.ids[5])],
                  'routing': {'rules': [{'type': 'field', 'inboundTag': [t], 'outboundTag': t} for t in ('dev3', 'other', 'dev5')]}}
        path = cls.dir / 'client.json'
        path.write_text(json.dumps(client))
        cls.start('client', path)
        for key in ('iad_in', 'iad_api', 'akl_in', 'akl_api', 'dev3', 'other', 'dev5', 'echo'):
            wait_port(cls.PORTS[key])
        time.sleep(0.3)
        if any(proc.poll() is not None for proc in cls.procs):      # e.g. a port still held by an earlier run
            raise RuntimeError('a simulated node exited during start-up')
        cls.api = {name: ctl.Api(cls.settings[name], str(cls.dir)) for name in ('iad', 'akl')}

    @classmethod
    def start(cls, name, path):
        cls.logs[name] = cls.dir / (name + '.log')
        cls.procs.append(subprocess.Popen([XRAY, 'run', '-c', str(path)], stdout=cls.handles.setdefault(name, open(cls.logs[name], 'w')), stderr=subprocess.STDOUT))

    @classmethod
    def tearDownClass(cls):
        for proc in cls.procs:
            proc.terminate()
        for proc in cls.procs:
            proc.wait(timeout=10)
        for handle in cls.handles.values():
            handle.close()
        cls.echo.shutdown()
        cls.echo.server_close()
        shutil.rmtree(cls.dir)

    def fetch(self, who):
        # Speak to the proxy socket directly: urllib honours NO_PROXY for loopback and
        # would silently bypass the nodes under test.
        connection = http.client.HTTPConnection('127.0.0.1', self.PORTS[who], timeout=8)
        try:
            connection.request('GET', 'http://127.0.0.1:%d/' % self.PORTS['echo'])
            reply = connection.getresponse()
            body = reply.read().decode()
            return body if reply.status == 200 else 'FAILED:%d' % reply.status
        except Exception as error:
            return 'FAILED:' + type(error).__name__
        finally:
            connection.close()

    def route(self, node, user):
        """Outbound chosen by `node` for the most recent connection of `user` (from Xray's own access line)."""
        time.sleep(0.25)
        found = None
        for line in self.logs[node].read_text(errors='replace').splitlines():
            if line.rstrip().endswith('email: ' + user) and ' accepted ' in line:
                found = re.search(r'\[(.+?)\]', line).group(1)
        if found is None and os.environ.get('EXIT_ROTATION_DEBUG'):
            print('LOG TAIL', node, self.logs[node].read_text(errors='replace')[-600:], file=sys.stderr)
        return found

    def count(self, node, user):
        time.sleep(0.25)
        return sum(1 for line in self.logs[node].read_text(errors='replace').splitlines() if line.endswith('email: ' + user))

    def at(self, wanted):
        """A wall-clock instant at which account 003 is scheduled on `wanted`."""
        pol = ctl.policy(self.ids[3], 1_700_000_000)
        if wanted is None:                                   # before the anchor: no rotation yet
            self.assertIsNone(rotation.target_at(pol, 1_700_000_000 - 10))
            return 1_700_000_000 - 10
        now = 1_700_000_000.5
        for _ in range(9):
            if rotation.target_at(pol, now) == wanted:
                return now
            now = rotation.next_boundary(pol, now) + 0.5
        raise AssertionError('schedule never reached ' + str(wanted))

    def drive(self, enabled, instant, node='iad', rotation=True):
        conf = dict(self.settings[node], enabled=list(enabled))
        self.assertNotIn('rotation', conf)
        if rotation is not None:                             # None: the key is absent, as in a fresh install
            conf['rotation'] = rotation
        ctl.run(conf, str(self.dir), pid_source=lambda: 'sim', clock=lambda: instant, sleep=lambda _: None, rounds=1)

    def test_rotation_end_to_end(self):
        iad, akl = self.api['iad'], self.api['akl']
        base_rules = len(json.loads(iad.call('lsrules'))['rules'])

        # Before anything is applied the legacy 003 rule is in force and others go direct.
        self.assertEqual(self.fetch('dev3'), 'echo-ok')
        self.assertEqual(self.route('iad', '开发专用-003'), 'vless-in -> ' + ctl.LEGACY_TAG)
        self.assertEqual(self.fetch('other'), 'echo-ok')
        self.assertEqual(self.route('iad', '其他专用-001'), 'vless-in >> direct')

        # Sibling exit gets its relay objects with no account enabled.
        self.assertEqual(ctl.ensure(akl, self.settings['akl']), set())
        self.assertIn(ctl.RELAY_TAG, akl.inbounds())
        self.assertEqual(len([t for t in akl.rules() if t.startswith('panai-dev-relay-')]), 16)
        self.assertIn(ctl.LEGACY_TAG, akl.rules())                      # untouched while 003 is not enabled there

        # AKL slot: entry relays to the sibling, which exits locally.
        self.drive([3], self.at('NZL-AKL-A1'))
        rules = iad.rules()
        self.assertIn('panai-dev-rot-003', rules)
        self.assertNotIn(ctl.LEGACY_TAG, rules)
        listed = json.loads(iad.call('lsrules'))['rules']
        self.assertEqual(len(listed), base_rules - 1 + 16 + 1)          # legacy removed; 16 relay rules + 1 account rule appended
        self.assertEqual([r.get('tag') for r in listed[:2]], ['api', 'block'])   # pre-existing rules keep precedence
        self.assertEqual(iad.override('panai-dev-003'), 'panai-dev-003-NZL-AKL-A1')
        before = self.count('akl', 'panai-dev-relay-003')
        self.assertEqual(self.fetch('dev3'), 'echo-ok')
        self.assertEqual(self.route('iad', '开发专用-003'), 'vless-in -> panai-dev-003-NZL-AKL-A1')
        self.assertEqual(self.route('akl', 'panai-dev-relay-003'), 'panai-dev-relay -> panai-dev-003-NZL-AKL-A1')
        self.assertEqual(self.count('akl', 'panai-dev-relay-003'), before + 1)

        # Before the anchor: each node sends the account out locally, whatever the last stop was.
        self.drive([3], self.at(None))
        self.assertEqual(iad.override('panai-dev-003'), 'panai-dev-003-USA-IAD-A1')
        before = self.count('akl', 'panai-dev-relay-003')
        self.assertEqual(self.fetch('dev3'), 'echo-ok')
        self.assertEqual(self.route('iad', '开发专用-003'), 'vless-in -> panai-dev-003-USA-IAD-A1')
        self.assertEqual(self.count('akl', 'panai-dev-relay-003'), before)
        self.drive([3], self.at(None), node='akl')
        self.assertEqual(akl.override('panai-dev-003'), 'panai-dev-003-NZL-AKL-A1')
        self.drive([3], self.at('USA-IAD-A1'), node='akl')                 # the same stop is seen from the sibling
        self.assertEqual(akl.override('panai-dev-003'), 'panai-dev-003-USA-IAD-A1')
        self.drive([3], self.at('NZL-AKL-A1'))                             # back on the AKL stop before the next step

        # IAD slot: local exit, the sibling sees nothing new.
        self.drive([3], self.at('USA-IAD-A1'))
        before = self.count('akl', 'panai-dev-relay-003')
        self.assertEqual(self.fetch('dev3'), 'echo-ok')
        self.assertEqual(self.route('iad', '开发专用-003'), 'vless-in -> panai-dev-003-USA-IAD-A1')
        self.assertEqual(self.count('akl', 'panai-dev-relay-003'), before)

        # LAX slot with LAX unreachable: the node is NOT skipped, the request fails.
        self.drive([3], self.at('USA-LAX-A1'))
        self.assertTrue(self.fetch('dev3').startswith('FAILED:'))
        self.assertEqual(self.route('iad', '开发专用-003'), 'vless-in -> panai-dev-003-USA-LAX-A1')

        # Accounts that are not enabled, and non-development accounts, are untouched throughout.
        self.assertEqual(self.fetch('dev5'), 'echo-ok')
        self.assertEqual(self.route('iad', '开发专用-005'), 'vless-in >> direct')
        self.assertEqual(self.fetch('other'), 'echo-ok')
        self.assertEqual(self.route('iad', '其他专用-001'), 'vless-in >> direct')

        # Converging again changes nothing.
        conf = dict(self.settings['iad'], enabled=[3])
        self.assertEqual(ctl.ensure(iad, conf), set())
        self.assertEqual(len(json.loads(iad.call('lsrules'))['rules']), len(listed))

        # A second account joins without disturbing the first.
        # Driven before the anchor: 005 has its own stops, and an instant taken from
        # 003's schedule could find 005 on the unreachable LAX stop.
        self.drive([3, 5], self.at(None))
        self.assertEqual(self.fetch('dev5'), 'echo-ok')
        self.assertEqual(self.route('iad', '开发专用-005'), 'vless-in -> panai-dev-005-USA-IAD-A1')
        self.assertEqual(self.route('iad', '开发专用-003'), 'vless-in -> panai-dev-003-USA-LAX-A1')   # last 003 request, unchanged

        # Rotation is off unless the settings switch it on: without the key, and with it set to false,
        # the very instant of 003's unreachable LAX stop leaves locally and works.
        self.drive([3, 5], self.at('USA-LAX-A1'), rotation=None)
        self.assertEqual(iad.override('panai-dev-003'), 'panai-dev-003-USA-IAD-A1')
        self.drive([3, 5], self.at('USA-LAX-A1'))                           # switched on: back on the LAX stop
        self.assertEqual(iad.override('panai-dev-003'), 'panai-dev-003-USA-LAX-A1')
        self.drive([3, 5], self.at('USA-LAX-A1'), rotation=False)
        self.assertEqual(iad.override('panai-dev-003'), 'panai-dev-003-USA-IAD-A1')
        self.assertEqual(self.fetch('dev3'), 'echo-ok')
        self.assertEqual(self.route('iad', '开发专用-003'), 'vless-in -> panai-dev-003-USA-IAD-A1')

        # Negative: an override naming a balancer that does not exist must not pass silently.
        with self.assertRaises(RuntimeError):
            iad.select(9, 'USA-IAD-A1')

        # Disabling restores the legacy 003 policy; full removal leaves no runtime object behind.
        self.assertEqual(ctl.ensure(iad, dict(self.settings['iad'], enabled=[])), set())
        self.assertNotIn('panai-dev-rot-003', iad.rules())
        self.assertIn(ctl.LEGACY_TAG, iad.rules())
        self.assertEqual(self.fetch('dev3'), 'echo-ok')
        self.assertEqual(self.route('iad', '开发专用-003'), 'vless-in -> ' + ctl.LEGACY_TAG)
        ctl.remove(iad, self.settings['iad'])
        self.assertEqual([t for t in iad.rules() | iad.outbounds() | iad.inbounds() if t.startswith('panai-dev-')], [])
        self.assertEqual(len(json.loads(iad.call('lsrules'))['rules']), base_rules)
        self.assertEqual(self.fetch('other'), 'echo-ok')


if __name__ == '__main__':
    unittest.main()
