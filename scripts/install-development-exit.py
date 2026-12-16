#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Node-side installer for development exit rotation and its rate buckets.

Run as root on a forwarding node from a private staging directory that holds
this file, development_exit_controller.py and development_rotation.py.

  prepare <NODE> --anchor N --port P [--settings-in FILE]
      Install library + settings (no account enabled), load the nft table,
      prove the firewall changed by exactly that table, re-pin the local
      start-up guard and install (not start) the systemd units.
      Without --settings-in new relay identities are generated; a copy for
      each sibling is written beside this script (mode 600) for transfer.
  enable <numbers...>     Set the enabled accounts in settings (controller restart applies it).
  rate                    Reload the nft table after the limit changed in the installed controller,
                          prove the firewall changed by exactly that table, re-pin the guard
                          baseline and the boot snapshot. Xray is not touched.
  rollback                Remove runtime objects, units, nft table and restore the guard baseline.

Never restarts or reloads Xray. Prints counts and short digests only.
"""
import argparse
import datetime
import hashlib
import importlib.util
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
LIB = Path('/usr/local/lib/panai-development')
ETC = Path('/etc/panai-development')
SETTINGS = ETC / 'settings.json'
NFT_FILE = ETC / 'rate.nft'
UNITS = Path('/etc/systemd/system')
RATE_UNIT = 'panai-development-rate.service'
EXIT_UNIT = 'panai-development-exit.service'
NODES = {'USA-LAX-A1': ('192.0.2.231', 'ideal-machine-1.localdomain', 'panai-lax'),   # LAX kept its provider hostname
         'NZL-AKL-A1': ('192.0.2.233', 'nzl-akl-a1.vpn-origin.example', 'panai-akl'),
         'USA-IAD-A1': ('192.0.2.232', 'usa-iad-a1.vpn-origin.example', 'panai-iad')}
TABLE = 'panai_development_rate'
PIN_TOOL = Path('/usr/local/lib/panai-firewall-pin/pin-firewall.py')

RATE_UNIT_TEXT = '''[Unit]
Description=PanAI development accounts: rate buckets and relay fence (nft)
DefaultDependencies=no
After=panai-firewall-restore.service nftables.service
Before=xray.service network.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f /etc/panai-development/rate.nft

[Install]
WantedBy=multi-user.target
'''
EXIT_UNIT_TEXT = '''[Unit]
Description=PanAI development accounts: server-side exit rotation (runtime Xray API)
After=xray.service panai-development-rate.service
Wants=panai-development-rate.service
PartOf=xray.service

[Service]
Type=simple
ExecStart=/usr/bin/python3 -I -B /usr/local/lib/panai-development/development_exit_controller.py run
RuntimeDirectory=panai-development
RuntimeDirectoryMode=0700
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
'''


def die(message):
    raise SystemExit('REFUSED: ' + message)


def run(command, check=True, timeout=30, stdin=None):
    done = subprocess.run(command, capture_output=True, timeout=timeout, input=stdin)
    if check and done.returncode:
        die('command failed: ' + ' '.join(command[:3]) + ' :: ' + done.stderr.decode(errors='replace').strip()[-200:])
    return done


def load_module(path, name):
    spec = importlib.util.spec_from_file_location(name, str(path))
    module = importlib.util.module_from_spec(spec)
    sys.path.insert(0, str(Path(path).parent))
    spec.loader.exec_module(module)
    return module


def atomic(path, data, mode):
    handle, temp = tempfile.mkstemp(dir=str(path.parent), prefix='.' + path.name + '.')
    try:
        with os.fdopen(handle, 'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.chown(temp, 0, 0)
        os.chmod(temp, mode)
        os.replace(temp, path)
    except BaseException:
        if os.path.exists(temp):
            os.unlink(temp)
        raise


def node_identity():
    host = run(['hostname']).stdout.decode().strip()
    for node, (_, hostname, guard_name) in NODES.items():
        if hostname == host:
            return node, guard_name
    die('unknown host')


def guard(guard_name):
    return load_module('/usr/local/lib/%s/startup_guard.py' % guard_name, 'node_guard')


def guard_offline_check(guard_name):
    return run(['python3', '-I', '-B', '/usr/local/lib/%s/startup_guard.py' % guard_name, 'offline-check'], check=False, timeout=60).returncode


def refresh_boot_snapshot():
    """Re-take the boot-time firewall snapshot after the guard baseline moved.

    The boot unit restores that snapshot and then requires the result to equal
    the baseline; a snapshot taken before the baseline moved fails that check,
    and Xray stays refused after a whole-machine reboot. Returns False on a
    node where the pin tool is not installed (nothing restores a snapshot there).
    """
    if not PIN_TOOL.is_file():
        return False
    done = run(['python3', '-I', '-B', str(PIN_TOOL), 'snapshot'], check=False, timeout=240)
    if done.returncode:
        die('boot snapshot was not refreshed: ' + (done.stderr or done.stdout).decode(errors='replace').strip()[-200:])
    return True


def ruleset():
    return json.loads(run(['nft', '-j', '-s', 'list', 'ruleset']).stdout)


def without_table(rules):
    def ours(item):
        for kind, body in item.items():
            if not isinstance(body, dict):
                continue
            if kind == 'table' and body.get('family') == 'inet' and body.get('name') == TABLE:
                return True
            if kind != 'table' and body.get('family') == 'inet' and body.get('table') == TABLE:
                return True
        return False
    return {'nftables': [item for item in rules['nftables'] if not ours(item)]}


def bucket_rule(controller):
    """One bucket as `nft list` prints it; every account has one per direction."""
    return 'limit rate over %d bytes/second burst %s drop' % (controller.BYTES_PER_SECOND, controller.BURST)


def xray_state():
    return ' '.join(run(['systemctl', 'show', 'xray', '-p', 'MainPID', '-p', 'NRestarts', '-p', 'ActiveState']).stdout.decode().split())


def prepare(args):
    node, guard_name = node_identity()
    if node != args.node:
        die('this host is %s, not %s' % (node, args.node))
    print('xray before   :', xray_state())
    if guard_offline_check(guard_name):
        die('start-up guard does not pass before any change')
    if SETTINGS.exists() or NFT_FILE.exists() or (UNITS / RATE_UNIT).exists() or (UNITS / EXIT_UNIT).exists():
        die('already prepared; use rollback first')
    if TABLE in run(['nft', 'list', 'tables']).stdout.decode():
        die('nft table already present')
    with socket.socket() as probe:
        if probe.connect_ex(('127.0.0.1', args.port)) == 0:
            die('relay port already in use')
    for name in ('development_exit_controller.py', 'development_rotation.py'):
        if not (HERE / name).is_file():
            die('staging directory incomplete')
    base_path = Path('/var/lib/%s-local/baseline.json' % guard_name)
    module = guard(guard_name)
    baseline = json.loads(base_path.read_bytes())
    if module.firewall_digest(ruleset()) != baseline['firewall_sha256']:
        die('firewall already differs from the guard baseline')
    if not Path('/usr/sbin/nft').exists():
        die('nft binary not at /usr/sbin/nft')

    stamp = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    backup = Path('/root/panai-development-backup-' + stamp)
    backup.mkdir(mode=0o700)
    shutil.copy2(base_path, backup / 'baseline.json')
    print('backup dir    :', backup)

    LIB.mkdir(mode=0o755, exist_ok=True)
    for name in ('development_exit_controller.py', 'development_rotation.py'):
        atomic(LIB / name, (HERE / name).read_bytes(), 0o644)
    controller = load_module(LIB / 'development_exit_controller.py', 'development_exit_controller')

    ETC.mkdir(mode=0o700, exist_ok=True)
    os.chmod(ETC, 0o700)
    addresses = {name: value[0] for name, value in NODES.items()}
    if args.settings_in:
        settings = json.loads(Path(args.settings_in).read_text())
        settings['node'] = node
    else:
        settings = {'schema': 1, 'node': node, 'anchor_unix': args.anchor, 'enabled': [], 'api': '127.0.0.1:10085',
                    'xray': '/usr/local/bin/xray', 'xray_config': '/usr/local/etc/xray/config.json', 'marks': True,
                    'local_exit': {}, 'addresses': addresses,
                    'relay': {'port': args.port, 'tls': True, 'server_name': 'sub.vpn-origin.example',
                              'certificate': '/run/credentials/xray.service/panai-h3-cert',
                              'key': '/run/credentials/xray.service/panai-h3-key',
                              'ids': {str(n): str(uuid.uuid4()) for n in range(1, 17)}}}
    if settings['anchor_unix'] != args.anchor or settings['relay']['port'] != args.port or settings['enabled'] != []:
        die('provided settings differ from the requested anchor/port or already enable accounts')
    controller.validate_settings(settings)
    known = controller.accounts(json.loads(Path(settings['xray_config']).read_text()))
    fleet = hashlib.sha256(json.dumps([[n, hashlib.sha256(known[n].encode()).hexdigest()] for n in sorted(known)]).encode()).hexdigest()[:16]
    atomic(SETTINGS, json.dumps(settings, sort_keys=True, indent=1).encode() + b'\n', 0o600)
    if not args.settings_in:
        for sibling in NODES:
            if sibling != node:
                target = HERE / ('settings-for-%s.json' % sibling)
                atomic(target, json.dumps(dict(settings, node=sibling), sort_keys=True).encode(), 0o600)
    relay_fp = hashlib.sha256(json.dumps(settings['relay']['ids'], sort_keys=True).encode()).hexdigest()[:12]
    print('settings      : node %s anchor %d port %d | accounts fingerprint %s | relay identities fingerprint %s' % (
        node, settings['anchor_unix'], args.port, fleet, relay_fp))

    nft_text = controller.nft_text(settings)
    atomic(NFT_FILE, nft_text.encode(), 0o600)
    try:
        run(['nft', '-c', '-f', str(NFT_FILE)])
        run(['nft', '-f', str(NFT_FILE)])
        after = ruleset()
        listed = run(['nft', 'list', 'table', 'inet', TABLE]).stdout.decode()
        limits = listed.count(bucket_rule(controller))
        fences = listed.count('tcp dport %d ip saddr != @relay_peers drop' % args.port)
        if limits != 32 or fences != 1:
            die('loaded table differs from the definition (limits %d, fence %d)' % (limits, fences))
        # The only acceptable difference from the pinned policy is this one table.
        if module.firewall_digest(without_table(after)) != baseline['firewall_sha256']:
            die('firewall changed beyond the new table')
        if module.firewall_digest(after) == baseline['firewall_sha256']:
            die('new table is invisible to the guard digest')
        baseline_new = dict(baseline)
        baseline_new['firewall_sha256'] = module.firewall_digest(after)
        baseline_new['created_at'] = datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%S+0000')
        baseline_new['authorized_transition'] = ('add inet %s (development rate buckets, relay fence) 2026-11-17; previous: %s' % (
            TABLE, baseline.get('authorized_transition')))[:900]
        atomic(base_path, json.dumps(baseline_new, sort_keys=True, indent=1).encode() + b'\n', 0o600)
        if guard_offline_check(guard_name):
            die('start-up guard rejects the new baseline')
        pinned = refresh_boot_snapshot()
    except BaseException:
        run(['nft', 'delete', 'table', 'inet', TABLE], check=False)
        shutil.copy2(backup / 'baseline.json', base_path)
        os.chmod(base_path, 0o600)
        for path in (NFT_FILE, SETTINGS):
            if path.exists():
                path.unlink()
        print('ROLLED BACK   : table removed, baseline restored; guard rc', guard_offline_check(guard_name))
        raise
    atomic(UNITS / RATE_UNIT, RATE_UNIT_TEXT.encode(), 0o644)
    atomic(UNITS / EXIT_UNIT, EXIT_UNIT_TEXT.encode(), 0o644)
    run(['systemctl', 'daemon-reload'])
    run(['systemctl', 'enable', RATE_UNIT])
    print('nft table     : loaded, 32 buckets, relay fence on %d | guard offline-check rc 0' % args.port)
    print('boot snapshot :', 'retaken from the new baseline' if pinned else 'pin tool not installed on this node; none taken')
    print('units        : installed (%s enabled, %s not started)' % (RATE_UNIT, EXIT_UNIT))
    print('xray after    :', xray_state())


def enable(args):
    settings = json.loads(SETTINGS.read_text())
    numbers = sorted(set(args.numbers))
    if any(n < 1 or n > 16 for n in numbers):
        die('account numbers must be 1 to 16')
    settings['enabled'] = numbers
    controller = load_module(LIB / 'development_exit_controller.py', 'development_exit_controller')
    controller.validate_settings(settings)
    atomic(SETTINGS, json.dumps(settings, sort_keys=True, indent=1).encode() + b'\n', 0o600)
    print('enabled accounts now:', numbers)


def rate(args):
    node, guard_name = node_identity()
    print('xray before   :', xray_state())
    settings = json.loads(SETTINGS.read_text())
    controller = load_module(LIB / 'development_exit_controller.py', 'development_exit_controller')
    controller.validate_settings(settings)
    module = guard(guard_name)
    base_path = Path('/var/lib/%s-local/baseline.json' % guard_name)
    baseline = json.loads(base_path.read_bytes())
    before = ruleset()
    if module.firewall_digest(before) != baseline['firewall_sha256']:
        die('firewall already differs from the guard baseline')
    rest = module.firewall_digest(without_table(before))
    old_text, new_text = NFT_FILE.read_bytes(), controller.nft_text(settings).encode()
    if new_text == old_text:
        print('nft table     : the installed controller defines the table that is already loaded; nothing to do')
        return
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    backup = Path('/root/panai-development-backup-' + stamp + '-rate')
    backup.mkdir(mode=0o700)
    shutil.copy2(base_path, backup / 'baseline.json')
    shutil.copy2(NFT_FILE, backup / 'rate.nft')
    port = controller.relay_port(settings, node)
    atomic(NFT_FILE, new_text, 0o600)
    try:
        run(['nft', '-c', '-f', str(NFT_FILE)])
        run(['nft', '-f', str(NFT_FILE)])
        after = ruleset()
        listed = run(['nft', 'list', 'table', 'inet', TABLE]).stdout.decode()
        limits = listed.count(bucket_rule(controller))
        fences = listed.count('tcp dport %d ip saddr != @relay_peers drop' % port)
        if limits != 32 or fences != 1:
            die('loaded table differs from the definition (limits %d, fence %d)' % (limits, fences))
        if module.firewall_digest(without_table(after)) != rest:
            die('firewall changed beyond the table')
        if module.firewall_digest(after) == baseline['firewall_sha256']:
            die('the new limit is invisible to the guard digest')
        baseline_new = dict(baseline)
        baseline_new['firewall_sha256'] = module.firewall_digest(after)
        baseline_new['created_at'] = datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%S+0000')
        baseline_new['authorized_transition'] = ('reload inet %s (development buckets now %d bytes/second) %s; previous: %s' % (
            TABLE, controller.BYTES_PER_SECOND, stamp[:8], baseline.get('authorized_transition')))[:900]
        atomic(base_path, json.dumps(baseline_new, sort_keys=True, indent=1).encode() + b'\n', 0o600)
        if guard_offline_check(guard_name):
            die('start-up guard rejects the new baseline')
        pinned = refresh_boot_snapshot()
    except BaseException:
        atomic(NFT_FILE, old_text, 0o600)
        run(['nft', '-f', str(NFT_FILE)], check=False)
        shutil.copy2(backup / 'baseline.json', base_path)
        os.chmod(base_path, 0o600)
        print('ROLLED BACK   : previous table loaded, baseline restored; guard rc', guard_offline_check(guard_name))
        raise
    atomic(UNITS / RATE_UNIT, RATE_UNIT_TEXT.encode(), 0o644)
    run(['systemctl', 'daemon-reload'])
    print('nft table     : reloaded, 32 buckets of %d bytes/second, relay fence on %d | guard offline-check rc 0' % (controller.BYTES_PER_SECOND, port))
    print('boot snapshot :', 'retaken from the new baseline' if pinned else 'pin tool not installed on this node; none taken')
    print('backup        :', backup)
    print('xray after    :', xray_state())


def rollback(args):
    node, guard_name = node_identity()
    print('xray before   :', xray_state())
    run(['systemctl', 'disable', '--now', EXIT_UNIT], check=False)
    if SETTINGS.exists() and (LIB / 'development_exit_controller.py').exists():
        os.makedirs('/run/panai-development', mode=0o700, exist_ok=True)
        run(['python3', '-I', '-B', str(LIB / 'development_exit_controller.py'), 'remove'], check=False, timeout=120)
    run(['systemctl', 'disable', RATE_UNIT], check=False)
    for unit in (RATE_UNIT, EXIT_UNIT):
        if (UNITS / unit).exists():
            (UNITS / unit).unlink()
    run(['systemctl', 'daemon-reload'])
    base_path = Path('/var/lib/%s-local/baseline.json' % guard_name)
    module = guard(guard_name)
    baseline = json.loads(base_path.read_bytes())
    run(['nft', 'delete', 'table', 'inet', TABLE], check=False)
    baseline['firewall_sha256'] = module.firewall_digest(ruleset())
    baseline['authorized_transition'] = ('remove inet %s 2026-11-17; previous: %s' % (TABLE, baseline.get('authorized_transition')))[:900]
    atomic(base_path, json.dumps(baseline, sort_keys=True, indent=1).encode() + b'\n', 0o600)
    for path in (NFT_FILE, SETTINGS):
        if path.exists():
            path.unlink()
    print('rolled back   : guard offline-check rc', guard_offline_check(guard_name))
    print('xray after    :', xray_state())
    # Last, once the table and its boot file are gone: the old snapshot still holds the removed table.
    print('boot snapshot :', 'retaken from the restored baseline' if refresh_boot_snapshot() else 'pin tool not installed on this node; none taken')


def main():
    if os.geteuid() != 0:
        die('root required')
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest='action', required=True)
    prep = sub.add_parser('prepare')
    prep.add_argument('node', choices=sorted(NODES))
    prep.add_argument('--anchor', type=int, required=True)
    prep.add_argument('--port', type=int, required=True)
    prep.add_argument('--settings-in')
    en = sub.add_parser('enable')
    en.add_argument('numbers', type=int, nargs='*')
    sub.add_parser('rate')
    sub.add_parser('rollback')
    args = parser.parse_args()
    {'prepare': prepare, 'enable': enable, 'rate': rate, 'rollback': rollback}[args.action](args)


if __name__ == '__main__':
    main()
