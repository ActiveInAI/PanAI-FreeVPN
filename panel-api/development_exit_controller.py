#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Server-side exit rotation and 2 Mbps buckets for development accounts 001-016.

Runs on each forwarding node next to Xray. Everything is applied through the
loopback Xray API at runtime: the on-disk Xray configuration is never changed
and Xray is never restarted. Client devices and subscriptions are untouched.

For an enabled account the node keeps one routing rule that sends the account
to a private balancer; the balancer is overridden to the exit that the shared
deterministic schedule names. While the rotation is on, each account keeps
moving LAX -> AKL -> IAD without end (3 to 7537 seconds per node, random,
millisecond resolution, no skipping, no fixed time of day; owner decision
2026-11-21). The rotation only runs while the settings say "rotation": true;
off, absent, or before the anchor the account exits from the node it
connected to. The 2 Mbps buckets stay either way. The local exit is a marked
freedom outbound; a remote exit is a marked relay to the sibling node, which
always exits locally and never forwards again. Marks feed per-account nft
buckets.

No per-account activity is written anywhere; only start-up and error lines
without account identifiers go to stderr.
"""
import argparse
import fcntl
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
BYTES_PER_SECOND = rotation.LIMIT_BPS // 8     # one number for the policy and the buckets
BURST = '128 kbytes'
NODES = list(rotation.ORDER)
NUMBERS = range(1, 17)
RELAY_TAG = 'panai-dev-relay'
LEGACY_TAG = 'panai-private-rate-003'
PAUSE_TAG = 'panai-dev-pause'
PAUSE_ACCOUNTS = {1, 2, 3}
OPTIONAL_KEYS = {'rotation', 'pause_cycle', 'shared_pause_anchor', 'metered_accounts', 'operator_hold_open', 'shared_node_anchor', 'shared_wait_from_ms', 'shared_short_wait_from_ms', 'shared_brief_wait_from_ms', 'shared_four_stage_anchor', 'development_only'}
GROUP_RULE = 'panai-dev-rot-metered-group'
DEVELOPMENT_GROUP_RULE = 'panai-dev-rot-development-group-v2'
LEGACY_DEVELOPMENT_GROUP_RULE = 'panai-dev-rot-development-group'
GROUP_BALANCER = 'panai-dev-metered-group'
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
    if type(settings.get('pause_cycle', False)) is not bool:
        raise ValueError('Invalid pause cycle switch')
    if type(settings.get('operator_hold_open', False)) is not bool or (
            settings.get('operator_hold_open') and (
                not settings.get('shared_pause_anchor') or not settings.get('pause_cycle') or settings.get('rotation'))):
        raise ValueError('Invalid operator hold-open switch')
    if 'shared_pause_anchor' in settings and (not settings.get('pause_cycle')
            or type(settings['shared_pause_anchor']) is not int or settings['shared_pause_anchor'] <= 0):
        raise ValueError('Invalid shared pause anchor')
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
    if settings.get('pause_cycle') and (settings.get('rotation') or set(enabled) != PAUSE_ACCOUNTS):
        raise ValueError('Pause cycling requires exactly accounts 001–003 with rotation off')
    metered = settings.get('metered_accounts', {})
    if 'shared_node_anchor' in settings and (
            type(settings['shared_node_anchor']) is not int or settings['shared_node_anchor'] <= 0
            or not settings.get('shared_pause_anchor') or len(metered) != 157):
        raise ValueError('Invalid shared node schedule scope')
    if 'shared_wait_from_ms' in settings and (
            'shared_node_anchor' not in settings or type(settings['shared_wait_from_ms']) is not int
            or settings['shared_wait_from_ms'] < settings['shared_node_anchor'] * 1000):
        raise ValueError('Invalid shared wait effective boundary')
    if 'shared_short_wait_from_ms' in settings and (
            'shared_wait_from_ms' not in settings or type(settings['shared_short_wait_from_ms']) is not int
            or settings['shared_short_wait_from_ms'] < settings['shared_wait_from_ms']):
        raise ValueError('Invalid short wait effective boundary')
    if 'shared_brief_wait_from_ms' in settings and (
            'shared_short_wait_from_ms' not in settings or type(settings['shared_brief_wait_from_ms']) is not int
            or settings['shared_brief_wait_from_ms'] < settings['shared_short_wait_from_ms']):
        raise ValueError('Invalid brief wait effective boundary')
    if 'shared_four_stage_anchor' in settings and (
            'shared_node_anchor' not in settings or type(settings['shared_four_stage_anchor']) is not int
            or settings['shared_four_stage_anchor'] < settings['shared_node_anchor']):
        raise ValueError('Invalid four-stage effective boundary')
    if not isinstance(metered, dict):
        raise ValueError('Invalid metered accounts')
    if metered:
        if not settings.get('shared_pause_anchor') or len(metered) != 157:
            raise ValueError('Invalid shared metered scope')
        if set(metered) != {str(n) for n in range(101, 258)}:
            raise ValueError('Metered account numbers differ from approved scope')
        if any(not isinstance(alias, str) or not alias or len(alias) > 128 for alias in metered.values()) or (
                len(set(metered.values())) != len(metered)):
            raise ValueError('Invalid metered aliases')
    if type(settings.get('development_only', False)) is not bool:
        raise ValueError('Invalid development-only switch')
    if settings.get('development_only') and (
            'shared_node_anchor' not in settings or
            not {email(n) for n in range(4, 17)}.issubset(set(metered.values())) or
            set(group_accounts(settings).values()) != {email(n) for n in NUMBERS}):
        raise ValueError('Development-only schedule requires accounts 001–016 in one group')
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


def scheduled_accounts(settings, xray_config):
    known = accounts(xray_config)
    extra = settings.get('metered_accounts', {})
    if not extra:
        return known
    aliases = {}
    owners = {}
    for inbound in xray_config.get('inbounds', []):
        if inbound.get('protocol') != 'vless':
            continue
        for client in (inbound.get('settings') or {}).get('clients', []):
            alias, uid = client.get('email'), client.get('id')
            if isinstance(uid, str):
                aliases.setdefault(alias, set()).add(uid.lower())
                owners.setdefault(uid.lower(), set()).add(alias)
    for number, alias in extra.items():
        matches = aliases.get(alias, set())
        if len(matches) != 1:
            raise ValueError('Metered alias is missing or ambiguous')
        uid = next(iter(matches))
        if not UUID.fullmatch(uid) or owners[uid] != {alias} or uid in (known[n] for n in settings['enabled']):
            raise ValueError('Metered identity overlaps or is ambiguous')
        known[int(number)] = uid
    if len({known[n] for n in scheduled_numbers(settings)}) != len(scheduled_numbers(settings)):
        raise ValueError('Duplicate scheduled identity')
    return known


def group_accounts(settings):
    metered = settings.get('metered_accounts', {})
    if settings.get('development_only'):
        return {n: email(n) for n in NUMBERS}
    return metered


def individual_accounts(settings):
    """Enabled accounts that still need their own routing rule and balancer."""
    return sorted(set(settings['enabled']) - set(group_accounts(settings)))


def group_rule_tag(settings):
    return DEVELOPMENT_GROUP_RULE if settings.get('development_only') else GROUP_RULE


def scheduled_numbers(settings):
    return sorted(set(settings['enabled']) | {int(n) for n in group_accounts(settings)})


def policy(uid, anchor):
    return rotation.validate({'schema': 6, 'subject_sha256': hashlib.sha256(uid.lower().encode()).hexdigest(),
                              'anchor_unix': anchor,
                              'interval_min_ms': rotation.MIN_INTERVAL_MS, 'interval_max_ms': rotation.MAX_INTERVAL_MS,
                              'order': list(rotation.ORDER), 'skip_unavailable': False,
                              'bandwidth_bps': rotation.LIMIT_BPS})


def target(pol, now, home, rotating):
    # Before the anchor, or with rotation switched off, the account exits from this node itself.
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
            # A cold bulk install can outlive the CLI's three-second RPC deadline.
            # Leave the short switch/read calls unchanged and never replay a partial batch here.
            batch = command in ('ado', 'adrules') and payload is not None
            options = ['-timeout=30'] if batch else []
            done = subprocess.run([self.xray, 'api', command, self.server, *options, *args],
                                  capture_output=True, timeout=45 if batch else 15)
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
        wanted = PAUSE_TAG if node is None else exit_tag(number, node)
        self.call('bo', '-b', balancer_tag(number), wanted)
        if self.override(balancer_tag(number)) != wanted:
            raise RuntimeError('Balancer override was not applied')


def ensure(api, settings):
    """Idempotently converge runtime objects. Returns accounts whose rule was (re)created."""
    enabled = set(settings['enabled'])
    individual = set(individual_accounts(settings))
    if RELAY_TAG not in api.inbounds():
        api.call('adi', payload={'inbounds': [relay_inbound(settings)]})
    present = api.outbounds()
    missing = [exit_outbound(settings, n, node) for n in NUMBERS for node in NODES if exit_tag(n, node) not in present]
    if settings.get('pause_cycle') and PAUSE_TAG not in present:
        missing.append({'tag': PAUSE_TAG, 'protocol': 'blackhole'})
    for key in settings.get('metered_accounts', {}):
        number = int(key)
        tag = exit_tag(number, settings['node'])
        if tag not in present:
            missing.append({'tag': tag, 'protocol': 'freedom',
                            'settings': settings['local_exit']})
    if missing:
        api.call('ado', payload={'outbounds': missing})
    rules = api.rules()
    relay_missing = [relay_rule(settings, n) for n in NUMBERS if relay_rule_tag(n) not in rules]
    if relay_missing:
        api.call('adrules', '-append', payload={'routing': {'rules': relay_missing}})
    created = set()
    removed = set()
    missing_metered = []
    missing_balancers = []
    grouped = 'shared_node_anchor' in settings
    for key, alias in settings.get('metered_accounts', {}).items():
        number = int(key)
        if not grouped and account_rule_tag(number) not in rules:
            tag = exit_tag(number, settings['node'])
            try:
                previous_override = api.override(balancer_tag(number))
            except RuntimeError:
                previous_override = None
            if previous_override is None:
                missing_balancers.append({'tag': balancer_tag(number), 'selector': [tag], 'fallbackTag': tag})
            missing_metered.append({'type': 'field', 'user': [alias], 'balancerTag': balancer_tag(number),
                                    'ruleTag': account_rule_tag(number)})
            created.add(number)
    if missing_metered:
        api.call('adrules', '-append', payload={'routing': {'balancers': missing_balancers, 'rules': missing_metered}})
    if grouped:
        tag = exit_tag(101, settings['node'])
        rule_tag = group_rule_tag(settings)
        if rule_tag not in rules:
            routing = {'rules': [{'type': 'field', 'user': list(group_accounts(settings).values()),
                                  'balancerTag': GROUP_BALANCER, 'ruleTag': rule_tag}]}
            try:
                old_override = api.override(GROUP_BALANCER)
            except RuntimeError:
                old_override = None
            if old_override is None:
                routing['balancers'] = [{'tag': GROUP_BALANCER, 'selector': [tag], 'fallbackTag': PAUSE_TAG}]
            api.call('adrules', '-append', payload={'routing': routing})
        goal, _ = shared_phase(settings, time.time())
        wanted = tag if settings.get('operator_hold_open') or phase_allows(goal, settings['node']) else PAUSE_TAG
        api.call('bo', '-b', GROUP_BALANCER, wanted)
        if api.override(GROUP_BALANCER) != wanted:
            raise RuntimeError('Shared account balancer was not applied')
        old_metered = [account_rule_tag(int(key)) for key in settings['metered_accounts']
                       if account_rule_tag(int(key)) in rules]
        if old_metered:
            api.call('rmrules', *old_metered)
            removed.update(old_metered)
        grouped_rules = [account_rule_tag(int(n)) for n in group_accounts(settings)
                         if account_rule_tag(int(n)) in rules]
        if grouped_rules:
            api.call('rmrules', *grouped_rules)
            removed.update(grouped_rules)
        obsolete = ({GROUP_RULE, DEVELOPMENT_GROUP_RULE, LEGACY_DEVELOPMENT_GROUP_RULE} - {rule_tag}) & rules
        if obsolete:
            api.call('rmrules', *sorted(obsolete))
            removed.update(obsolete)
    elif {GROUP_RULE, DEVELOPMENT_GROUP_RULE, LEGACY_DEVELOPMENT_GROUP_RULE} & rules:
        api.call('rmrules', *sorted({GROUP_RULE, DEVELOPMENT_GROUP_RULE, LEGACY_DEVELOPMENT_GROUP_RULE} & rules))
    for number in sorted(individual):
        if account_rule_tag(number) not in rules:
            api.call('adrules', '-append', payload={'routing': account_routing(number)})
            created.add(number)
    if 3 in enabled and LEGACY_TAG in rules:
        api.call('rmrules', LEGACY_TAG)          # the new rule takes over account 003
        removed.add(LEGACY_TAG)
    for number in NUMBERS:
        if number not in individual and account_rule_tag(number) in rules and account_rule_tag(number) not in removed:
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
    gone = sorted(t for t in present if t == PAUSE_TAG or re.fullmatch(r'panai-dev-\d{3}-[A-Z]{3}-[A-Z]{3}-A\d', t))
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


def shared_release_record(settings, number, state_dir):
    initial = settings['shared_pause_anchor']
    try:
        previous, effective = json.loads((state_dir / f'fleet-release-{number:03d}').read_bytes())
    except FileNotFoundError:
        return initial, initial
    if type(previous) is not int or type(effective) is not int or not initial <= previous < effective:
        raise ValueError('Invalid fleet release record')
    return previous, effective


def shared_phase(settings, now):
    anchor = settings.get('shared_four_stage_anchor')
    if anchor is not None and now >= anchor:
        return rotation.shared_four_stage_phase(anchor, now)
    goal, boundary = rotation.shared_node_phase(settings['shared_node_anchor'], now,
                                                settings.get('shared_wait_from_ms'), settings.get('shared_short_wait_from_ms'),
                                                settings.get('shared_brief_wait_from_ms'))
    return goal, min(boundary, anchor) if anchor is not None else boundary


def phase_allows(goal, node):
    return goal == node or (isinstance(goal, tuple) and node in goal)


def pause_policy(settings, number, uid, state_dir, now=None):
    if 'shared_pause_anchor' in settings:
        previous, effective = shared_release_record(settings, number, state_dir)
        instant = time.time() if now is None else now
        anchor = previous if instant < effective else effective
        # Preserve the LAX timetable across the migration, including existing waits.
        return policy(f'pause:USA-LAX-A1:{uid}', anchor)
    anchor = settings['anchor_unix']
    try:
        released = int((state_dir / f'release-{number:03d}').read_text())
    except FileNotFoundError:
        pass
    else:
        anchor = max(anchor, released)
    return policy(f'pause:{settings["node"]}:{uid}', anchor)


def release(settings, number, state_dir, now):
    if 'shared_pause_anchor' in settings:
        raise ValueError('Use scripts/release-development-wait.py for a fleet release')
    if not settings.get('pause_cycle') or number not in settings['enabled']:
        raise ValueError('Account is outside the pause cycle')
    known = accounts(json.loads(Path(settings['xray_config']).read_text()))
    paused, _ = rotation.pause_phase(pause_policy(settings, number, known[number], state_dir), now)
    if not paused:
        return False
    with tempfile.NamedTemporaryFile(mode='w', dir=state_dir, delete=False) as stream:
        temp = Path(stream.name)
        stream.write(f'{int(now)}\n')
    try:
        temp.replace(state_dir / f'release-{number:03d}')
    finally:
        temp.unlink(missing_ok=True)
    return True


def fleet_release(settings, number, state_dir, previous, effective, now):
    if 'shared_pause_anchor' not in settings or number not in scheduled_numbers(settings):
        raise ValueError('Account outside shared schedule')
    if 'shared_node_anchor' in settings:
        if previous is not None or effective is not None:
            raise ValueError('Shared node schedule does not support individual early release')
        goal, boundary = shared_phase(settings, now)
        held = settings.get('operator_hold_open')
        paused = not held and not phase_allows(goal, settings['node'])
        uses_group = number in group_accounts(settings)
        balancer = GROUP_BALANCER if uses_group else balancer_tag(number)
        target_number = 101 if uses_group else number
        wanted = PAUSE_TAG if paused else exit_tag(target_number, settings['node'])
        tag = Api(settings, '/run/panai-development').override(balancer)
        return dict(node=settings['node'], anchor=settings['shared_node_anchor'],
                    record=(settings['shared_node_anchor'], settings['shared_node_anchor']),
                    paused=paused, boundary=None if held else boundary, runtime_match=tag == wanted,
                    shared_node=goal, shared_schedule=True)
    fd = os.open(state_dir, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        record = shared_release_record(settings, number, state_dir)
        uid = scheduled_accounts(settings, json.loads(Path(settings['xray_config']).read_bytes()))[number]
        current = pause_policy(settings, number, uid, state_dir, now)
        held = settings.get('operator_hold_open', False)
        paused, boundary = (False, None) if held else rotation.pause_phase(current, now)
        if previous is None and effective is None:
            tag = Api(settings, '/run/panai-development').override(balancer_tag(number))
            return dict(node=settings['node'], anchor=current['anchor_unix'], record=record,
                        paused=paused, boundary=boundary, runtime_match=tag==(
                            PAUSE_TAG if paused else exit_tag(number, settings['node'])))
        if held:
            raise ValueError('Random scheduling is suspended by the operator')
        if record != (previous, effective):
            if previous != record[1] or previous > now or not previous < effective:
                raise ValueError('Release conflicts with the stored schedule')
            if not rotation.pause_phase(current, effective - 0.001)[0]:
                raise ValueError('The requested release is outside the waiting interval')
            with tempfile.NamedTemporaryFile(mode='w', dir=state_dir, delete=False) as stream:
                temp = Path(stream.name)
                stream.write(json.dumps([previous, effective]))
                stream.flush()
                os.fsync(stream.fileno())
            try:
                temp.replace(state_dir / f'fleet-release-{number:03d}')
                os.fsync(fd)
            finally:
                temp.unlink(missing_ok=True)
        return dict(node=settings['node'], record=shared_release_record(settings, number, state_dir))
    finally:
        os.close(fd)


def run(settings, workdir, pid_source=xray_pid, clock=time.time, sleep=time.sleep, rounds=None, state_dir=None):
    api = Api(settings, workdir)
    # Only the identity validator sees the registered disabled clients.
    # They never reach an Xray inbound or the live forwarding API.
    config = json.loads(Path(settings['xray_config']).read_text())
    if settings.get('development_only') and settings['xray_config'] == '/usr/local/etc/xray/config.json':
        code = settings['node'].split('-')[1].lower()
        record = Path('/var/lib') / ('panai-' + code + '-local') / 'baseline.json'
        info = record.lstat()
        if record.resolve()!=record or info.st_uid or info.st_mode & 0o077:
            raise RuntimeError('Unsafe account baseline')
        baseline = json.loads(record.read_bytes())
        if baseline.get('disabled_clients'):
            if baseline.get('node') != settings['node'] or baseline['config_sha256'] != hashlib.sha256(Path(settings['xray_config']).read_bytes()).hexdigest():
                raise RuntimeError('Disabled account baseline mismatch')
            config['inbounds'].append({'protocol':'vless','settings':{'clients':[
                {'id':uid,'email':alias} for alias,uid in baseline['disabled_clients'].items()]}})
    known = scheduled_accounts(settings,config)
    policies = {n: policy(known[n], settings['anchor_unix']) for n in scheduled_numbers(settings)}
    applied, pid, checked = {}, None, 0.0
    rotating = settings.get('rotation', False)
    cycling = settings.get('pause_cycle', False)
    state_dir = Path(state_dir or workdir)
    print('development exit controller: node %s, %d account(s) enabled, rotation=%s pause_cycle=%s' % (
        settings['node'], len(scheduled_numbers(settings)), rotating, cycling), file=sys.stderr, flush=True)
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
            if 'shared_node_anchor' in settings:
                goal, boundary = shared_phase(settings, now)
                opened = settings.get('operator_hold_open') or phase_allows(goal, settings['node'])
                wanted = exit_tag(101, settings['node']) if opened else PAUSE_TAG
                if applied.get(GROUP_BALANCER) != wanted:
                    api.call('bo', '-b', GROUP_BALANCER, wanted)
                    if api.override(GROUP_BALANCER) != wanted:
                        raise RuntimeError('Shared account balancer was not applied')
                    applied[GROUP_BALANCER] = wanted
                for number in individual_accounts(settings):
                    node = settings['node'] if opened else None
                    if number not in applied or applied[number] != node:
                        api.select(number, node)
                        applied[number] = node
                sleep(max(0.001, min(wake, boundary) - clock()))
                continue
            for number, pol in policies.items():
                if settings.get('operator_hold_open'):
                    goal = settings['node']
                elif cycling:
                    paused, boundary = rotation.pause_phase(pause_policy(settings, number, known[number], state_dir, now), now)
                    goal = None if paused else settings['node']
                    wake = min(wake, boundary)
                    if 'shared_pause_anchor' in settings:
                        _, effective = shared_release_record(settings, number, state_dir)
                        if effective > now:
                            wake = min(wake, effective)
                else:
                    goal = target(pol, now, settings['node'], rotating)
                if number not in applied or applied[number] != goal:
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
    try:
        group_override = api.override(GROUP_BALANCER)
    except RuntimeError:
        group_override = None
    report = {'node': settings['node'], 'relay_inbound': RELAY_TAG in api.inbounds(),
              'exit_outbounds': sum(1 for n in NUMBERS for node in NODES if exit_tag(n, node) in outs),
              'relay_rules': sum(1 for n in NUMBERS if relay_rule_tag(n) in rules),
              'account_rules': sorted(n for n in NUMBERS if account_rule_tag(n) in rules),
              'legacy_003_rule': LEGACY_TAG in rules, 'enabled': sorted(settings['enabled']),
              'individual': individual_accounts(settings),
              'group_rule': group_rule_tag(settings) in rules,
              'legacy_group_rule': LEGACY_DEVELOPMENT_GROUP_RULE in rules,
              'group_accounts': len(group_accounts(settings)), 'group_override': group_override}
    print(json.dumps(report, sort_keys=True))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('action', choices=('run', 'ensure', 'status', 'remove', 'nft', 'release', 'fleet-release'))
    parser.add_argument('--account', type=int)
    parser.add_argument('--previous', type=int)
    parser.add_argument('--effective', type=int)
    parser.add_argument('--settings', default='/etc/panai-development/settings.json')
    parser.add_argument('--workdir', default=os.environ.get('RUNTIME_DIRECTORY', '/run/panai-development'))
    args = parser.parse_args()
    settings = load(args.settings)
    if args.action == 'nft':
        sys.stdout.write(nft_text(settings))
        return
    state_dir = Path(args.settings).parent
    if args.action == 'fleet-release':
        if os.geteuid() != 0 or (args.previous is None) != (args.effective is None):
            parser.error('fleet-release requires root and a complete epoch pair')
        print(json.dumps(fleet_release(settings, args.account, state_dir, args.previous, args.effective, time.time())))
        return
    if args.action == 'release':
        if os.geteuid() != 0:
            parser.error('release requires root')
        if args.account not in PAUSE_ACCOUNTS or not settings.get('pause_cycle'):
            parser.error('release requires pause cycling and --account 001, 002 or 003')
        print('released; the controller applies it within 5 seconds' if release(settings, args.account, state_dir, time.time())
              else 'already open')
        return
    os.makedirs(args.workdir, mode=0o700, exist_ok=True)
    if args.action == 'run':
        run(settings, args.workdir, state_dir=state_dir)
    elif args.action == 'ensure':
        ensure(Api(settings, args.workdir), settings)
    elif args.action == 'remove':
        remove(Api(settings, args.workdir), settings)
    else:
        status(settings, args.workdir)


if __name__ == '__main__':
    main()
