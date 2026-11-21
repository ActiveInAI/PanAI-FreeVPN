#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Server-side exit rotation and 10 Mbps buckets for development accounts 001-016.

Runs on each forwarding node next to Xray. Everything is applied through the
loopback Xray API at runtime: the on-disk Xray configuration is never changed
and Xray is never restarted. Client devices and subscriptions are untouched.

For an enabled account the node keeps one routing rule that sends the account
to a private balancer; the balancer is overridden to the exit that the shared
deterministic schedule names. Every third day is a rotating day: for 24 hours
each account keeps moving LAX -> AKL -> IAD (3 to 7537 seconds per node,
millisecond resolution, no skipping); on the two days in between the schedule
names no node and the account exits from the node it connected to. The rotation
is off by default (owner decision 2026-11-20): it only runs while the settings
say "rotation": true. Off means every day is a day without rotation; the
10 Mbps buckets stay either way. The local exit is a marked freedom
outbound; a remote exit is a marked relay to the sibling node, which always
exits locally and never forwards again. Marks feed per-account nft buckets.

No per-account activity is written anywhere; only start-up and error lines
without account identifiers go to stderr.
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import development_rotation as rotation  # noqa: E402

TABLE = 'panai_development_rate'
MARK_BASE = 0x504E1000
BYTES_PER_SECOND = 1_250_000          # 10 Mbps
BURST = '128 kbytes'
NODES = list(rotation.ORDER)
NUMBERS = range(1, 17)
RELAY_TAG = 'panai-dev-relay'
LEGACY_TAG = 'panai-private-rate-003'
OPTIONAL_KEYS = {'rotation'}           # absent means rotation is off; only true switches it on
SETTINGS_KEYS = {'schema', 'node', 'anchor_unix', 'enabled', 'api', 'xray', 'xray_config', 'addresses', 'relay', 'marks', 'local_exit'}
RELAY_KEYS = {'port', 'tls', 'server_name', 'certificate', 'key', 'ids'}
UUID = re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}')
IPV4 = re.compile(r'(?:\d{1,3}\.){3}\d{1,3}')


def email(number):
    return '开发专用-%03d' % number


def mark(number):
    return MARK_BASE + number


def exit_tag(number, node):
    return 'panai-dev-%03d-%s' % (number, node)


def balancer_tag(number):
    return 'panai-dev-%03d' % number


def account_rule_tag(number):
    return 'panai-dev-rot-%03d' % number


def relay_rule_tag(number):
    return 'panai-dev-relay-%03d' % number


def relay_user(number):
    return 'panai-dev-relay-%03d' % number


def validate_settings(settings):
    if not isinstance(settings, dict) or set(settings) - OPTIONAL_KEYS != SETTINGS_KEYS or settings['schema'] != 1:
        raise ValueError('Unrecognized development exit settings')
    if type(settings.get('rotation', False)) is not bool:
        raise ValueError('Invalid rotation switch')
    if settings['node'] not in NODES or set(settings['addresses']) != set(NODES):
        raise ValueError('Node inventory differs from the approved rotation order')
    if any(not isinstance(a, str) or not IPV4.fullmatch(a) for a in settings['addresses'].values()):
        raise ValueError('Invalid node address')
    if len(set(settings['addresses'].values())) != len(NODES):
        raise ValueError('Duplicate node address')
    if type(settings['anchor_unix']) is not int or settings['anchor_unix'] < 0:
        raise ValueError('Invalid rotation anchor')
    enabled = settings['enabled']
    if not isinstance(enabled, list) or any(type(n) is not int or n not in NUMBERS for n in enabled) or len(set(enabled)) != len(enabled):
        raise ValueError('Enabled accounts must be distinct numbers 1 to 16')
    if type(settings['marks']) is not bool:
        raise ValueError('Invalid mark switch')
    if not isinstance(settings['local_exit'], dict):
        raise ValueError('Invalid local exit settings')
    relay = settings['relay']
    if not isinstance(relay, dict) or set(relay) != RELAY_KEYS:
        raise ValueError('Unrecognized relay settings')
    ports = relay['port']
    if isinstance(ports, dict):
        if set(ports) != set(NODES):
            raise ValueError('Relay port map differs from node inventory')
        ports = list(ports.values())
    else:
        ports = [ports]
    if any(type(p) is not int or not 1024 < p < 65536 for p in ports):
        raise ValueError('Invalid relay port')
    if type(relay['tls']) is not bool:
        raise ValueError('Invalid relay TLS switch')
    ids = relay['ids']
    if not isinstance(ids, dict) or set(ids) != {str(n) for n in NUMBERS}:
        raise ValueError('Relay identities must cover accounts 1 to 16')
    if any(not isinstance(v, str) or not UUID.fullmatch(v) for v in ids.values()) or len(set(ids.values())) != 16:
        raise ValueError('Invalid or duplicate relay identity')
    return settings


def relay_port(settings, node):
    port = settings['relay']['port']
    return port[node] if isinstance(port, dict) else port


def accounts(xray_config):
    """Account number -> identity, read from the forwarding inbounds on disk."""
    found = {}
    for inbound in xray_config.get('inbounds', []):
        for client in (inbound.get('settings') or {}).get('clients') or []:
            match = re.fullmatch(r'开发专用-(00[1-9]|01[0-6])', str(client.get('email', '')))
            if not match:
                continue
            number, uid = int(match.group(1)), client.get('id')
            if not isinstance(uid, str) or not UUID.fullmatch(uid.lower()):
                raise ValueError('Invalid development account identity')
            if found.setdefault(number, uid.lower()) != uid.lower():
                raise ValueError('Development account identity differs between inbounds')
    if set(found) != set(NUMBERS) or len(set(found.values())) != 16:
        raise ValueError('Exactly development accounts 001 through 016 required')
    return found


def policy(uid, anchor):
    return rotation.validate({'schema': 5, 'subject_sha256': hashlib.sha256(uid.lower().encode()).hexdigest(),
                              'anchor_unix': anchor, 'period_ms': rotation.PERIOD_MS, 'active_ms': rotation.ACTIVE_MS,
                              'interval_min_ms': rotation.MIN_INTERVAL_MS, 'interval_max_ms': rotation.MAX_INTERVAL_MS,
                              'order': list(rotation.ORDER), 'skip_unavailable': False,
                              'bandwidth_bps': rotation.LIMIT_BPS})


def target(pol, now, home, rotating):
    # Outside a rotating day (and before the anchor), or with rotation switched off,
    # the account exits from this node itself.
    return (rotation.target_at(pol, now) if rotating else None) or home


def nft_text(settings):
    """Whole-table definition: relay port fence plus one bucket per account and direction."""
    validate_settings(settings)
    node = settings['node']
    peers = ', '.join(sorted(a for n, a in settings['addresses'].items() if n != node))
    port = relay_port(settings, node)
    lines = ['table inet %s' % TABLE, 'delete table inet %s' % TABLE, 'table inet %s {' % TABLE,
             ' set relay_peers { type ipv4_addr; elements = { %s } }' % peers,
             ' chain relay_in { type filter hook input priority filter - 7; policy accept;',
             '  tcp dport %d ip saddr != @relay_peers drop' % port,
             '  meta nfproto ipv6 tcp dport %d drop' % port,
             ' }',
             ' chain account_out { type filter hook output priority mangle; policy accept;']
    for number in NUMBERS:
        lines.append('  meta mark %d ct mark set meta mark' % mark(number))
        lines.append('  ct mark %d limit rate over %d bytes/second burst %s drop' % (mark(number), BYTES_PER_SECOND, BURST))
    lines += [' }', ' chain account_in { type filter hook prerouting priority mangle; policy accept;']
    for number in NUMBERS:
        lines.append('  ct mark %d limit rate over %d bytes/second burst %s drop' % (mark(number), BYTES_PER_SECOND, BURST))
    lines += [' }', '}']
    return '\n'.join(lines) + '\n'


def _sockopt(settings, number):
    return {'sockopt': {'mark': mark(number)}} if settings['marks'] else {}


def exit_outbound(settings, number, node):
    stream = _sockopt(settings, number)
    if node == settings['node']:
        outbound = {'tag': exit_tag(number, node), 'protocol': 'freedom'}
        if settings['local_exit']:      # empty in production; loopback tests need an explicit allow rule
            outbound['settings'] = settings['local_exit']
    else:
        relay = settings['relay']
        outbound = {'tag': exit_tag(number, node), 'protocol': 'vless',
                    'settings': {'vnext': [{'address': settings['addresses'][node], 'port': relay_port(settings, node),
                                            'users': [{'id': relay['ids'][str(number)], 'encryption': 'none'}]}]}}
        stream['network'] = 'tcp'
        if relay['tls']:
            stream['security'] = 'tls'
            stream['tlsSettings'] = {'serverName': relay['server_name'], 'alpn': ['http/1.1'], 'minVersion': '1.3'}
    if stream:
        outbound['streamSettings'] = stream
    return outbound


def relay_inbound(settings):
    relay = settings['relay']
    stream = {'network': 'tcp'}
    if relay['tls']:
        stream['security'] = 'tls'
        stream['tlsSettings'] = {'alpn': ['http/1.1'], 'minVersion': '1.3',
                                 'certificates': [{'certificateFile': relay['certificate'], 'keyFile': relay['key']}]}
    return {'tag': RELAY_TAG, 'listen': '0.0.0.0', 'port': relay_port(settings, settings['node']), 'protocol': 'vless',
            'settings': {'decryption': 'none',
                         'clients': [{'id': relay['ids'][str(n)], 'email': relay_user(n)} for n in NUMBERS]},
            'streamSettings': stream}


def relay_rule(settings, number):
    # Relayed traffic always leaves here; it can never be forwarded a second time.
    return {'type': 'field', 'inboundTag': [RELAY_TAG], 'user': [relay_user(number)],
            'outboundTag': exit_tag(number, settings['node']), 'ruleTag': relay_rule_tag(number)}


def account_routing(number):
    first = exit_tag(number, NODES[0])
    return {'balancers': [{'tag': balancer_tag(number), 'selector': [first], 'fallbackTag': first}],
            'rules': [{'type': 'field', 'user': [email(number)], 'balancerTag': balancer_tag(number),
                       'ruleTag': account_rule_tag(number)}]}


def legacy_rule():
    return {'type': 'field', 'user': [email(3)], 'outboundTag': LEGACY_TAG, 'ruleTag': LEGACY_TAG}


def _tags(value, keys):
    found = set()
    if isinstance(value, dict):
        for key, item in value.items():
            if key in keys and isinstance(item, str):
                found.add(item)
            else:
                found |= _tags(item, keys)
    elif isinstance(value, list):
        for item in value:
            found |= _tags(item, keys)
    return found


class Api:
    def __init__(self, settings, workdir):
        self.xray, self.server, self.workdir = settings['xray'], '--server=' + settings['api'], workdir

    def call(self, command, *args, payload=None):
        path = None
        try:
            if payload is not None:
                handle, path = tempfile.mkstemp(dir=self.workdir, suffix='.json')
                with os.fdopen(handle, 'w') as stream:
                    json.dump(payload, stream)
                args = args + (path,)
            done = subprocess.run([self.xray, 'api', command, self.server, *args], capture_output=True, timeout=15)
        finally:
            if path:
                os.unlink(path)
        if done.returncode:
            raise RuntimeError('Xray API %s failed' % command)
        return done.stdout.decode(errors='replace')

    def listed(self, command, keys):
        text = self.call(command).strip()
        return _tags(json.loads(text), keys) if text else set()

    def inbounds(self):
        return self.listed('lsi', {'tag'})

    def outbounds(self):
        return self.listed('lso', {'tag'})

    def rules(self):
        return self.listed('lsrules', {'ruleTag'})

    def override(self, balancer):
        match = re.search(r'Override:\s*(?:\d+\s+)?(\S+)', self.call('bi', balancer))
        return match.group(1) if match else None

    def select(self, number, node):
        # `bo` exits 0 even when nothing changed, so the override is read back.
        wanted = exit_tag(number, node)
        self.call('bo', '-b', balancer_tag(number), wanted)
        if self.override(balancer_tag(number)) != wanted:
            raise RuntimeError('Balancer override was not applied')


def ensure(api, settings):
    """Idempotently converge runtime objects. Returns accounts whose rule was (re)created."""
    enabled = set(settings['enabled'])
    if RELAY_TAG not in api.inbounds():
        api.call('adi', payload={'inbounds': [relay_inbound(settings)]})
    present = api.outbounds()
    missing = [exit_outbound(settings, n, node) for n in NUMBERS for node in NODES if exit_tag(n, node) not in present]
    if missing:
        api.call('ado', payload={'outbounds': missing})
    rules = api.rules()
    relay_missing = [relay_rule(settings, n) for n in NUMBERS if relay_rule_tag(n) not in rules]
    if relay_missing:
        api.call('adrules', '-append', payload={'routing': {'rules': relay_missing}})
    created = set()
    for number in sorted(enabled):
        if account_rule_tag(number) not in rules:
            api.call('adrules', '-append', payload={'routing': account_routing(number)})
            created.add(number)
    if 3 in enabled and LEGACY_TAG in rules:
        api.call('rmrules', LEGACY_TAG)          # the new rule takes over account 003
    for number in NUMBERS:
        if number not in enabled and account_rule_tag(number) in rules:
            api.call('rmrules', account_rule_tag(number))
    if 3 not in enabled and LEGACY_TAG not in rules and LEGACY_TAG in present:
        api.call('adrules', '-append', payload={'routing': {'rules': [legacy_rule()]}})
    return created


def remove(api, settings):
    """Roll the runtime back to the on-disk policy without restarting Xray."""
    rules, present = api.rules(), api.outbounds()
    if LEGACY_TAG not in rules and LEGACY_TAG in present:
        api.call('adrules', '-append', payload={'routing': {'rules': [legacy_rule()]}})
    mine = [t for t in rules if t.startswith('panai-dev-rot-') or t.startswith('panai-dev-relay-')]
    if mine:
        api.call('rmrules', *sorted(mine))
    if RELAY_TAG in api.inbounds():
        api.call('rmi', RELAY_TAG)
    gone = sorted(t for t in present if re.fullmatch(r'panai-dev-\d{3}-[A-Z]{3}-[A-Z]{3}-A\d', t))
    if gone:
        api.call('rmo', *gone)


def xray_pid():
    done = subprocess.run(['systemctl', 'show', 'xray', '-p', 'MainPID', '--value'], capture_output=True, timeout=10)
    return done.stdout.decode().strip()


def load(path):
    info = os.stat(path)
    if info.st_uid != 0 or info.st_mode & 0o077:
        raise RuntimeError('Settings must be root-owned and private')
    return validate_settings(json.loads(Path(path).read_text()))


def run(settings, workdir, pid_source=xray_pid, clock=time.time, sleep=time.sleep, rounds=None):
    api = Api(settings, workdir)
    known = accounts(json.loads(Path(settings['xray_config']).read_text()))
    policies = {n: policy(known[n], settings['anchor_unix']) for n in settings['enabled']}
    applied, pid, checked = {}, None, 0.0
    rotating = settings.get('rotation', False)
    print('development exit controller: node %s, %d account(s) enabled, rotation %s' % (
        settings['node'], len(policies), 'on' if rotating else 'off'), file=sys.stderr, flush=True)
    while rounds is None or rounds > 0:
        if rounds is not None:
            rounds -= 1
        try:
            current = pid_source()
            if current != pid or time.monotonic() - checked > 300:
                created = ensure(api, settings)
                if current != pid:
                    applied.clear()
                for number in created:
                    applied.pop(number, None)
                pid, checked = current, time.monotonic()
            now = clock()
            wake = now + 5
            for number, pol in policies.items():
                goal = target(pol, now, settings['node'], rotating)
                if applied.get(number) != goal:
                    api.select(number, goal)
                    applied[number] = goal
                if rotating and now >= pol['anchor_unix']:
                    wake = min(wake, rotation.next_boundary(pol, now))
            sleep(max(0.001, wake - clock()))
        except Exception as error:  # keep serving; never exit on a transient API failure
            print('development exit controller: %s' % type(error).__name__, file=sys.stderr, flush=True)
            pid = None
            sleep(1)


def status(settings, workdir):
    api = Api(settings, workdir)
    rules, outs = api.rules(), api.outbounds()
    report = {'node': settings['node'], 'relay_inbound': RELAY_TAG in api.inbounds(),
              'exit_outbounds': sum(1 for n in NUMBERS for node in NODES if exit_tag(n, node) in outs),
              'relay_rules': sum(1 for n in NUMBERS if relay_rule_tag(n) in rules),
              'account_rules': sorted(n for n in NUMBERS if account_rule_tag(n) in rules),
              'legacy_003_rule': LEGACY_TAG in rules, 'enabled': sorted(settings['enabled'])}
    print(json.dumps(report, sort_keys=True))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('action', choices=('run', 'ensure', 'status', 'remove', 'nft'))
    parser.add_argument('--settings', default='/etc/panai-development/settings.json')
    parser.add_argument('--workdir', default=os.environ.get('RUNTIME_DIRECTORY', '/run/panai-development'))
    args = parser.parse_args()
    settings = load(args.settings)
    if args.action == 'nft':
        sys.stdout.write(nft_text(settings))
        return
    os.makedirs(args.workdir, mode=0o700, exist_ok=True)
    if args.action == 'run':
        run(settings, args.workdir)
    elif args.action == 'ensure':
        ensure(Api(settings, args.workdir), settings)
    elif args.action == 'remove':
        remove(Api(settings, args.workdir), settings)
    else:
        status(settings, args.workdir)


if __name__ == '__main__':
    main()
