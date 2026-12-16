#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Make a node's boot-time firewall reproduce the policy its start-up guard pins.

The guard refuses to start Xray unless the nftables policy equals its baseline.
Nothing at boot rebuilds all of that policy (H3 chains, the iptables-compat
accept rule and blocklist members are created only by deploy-time tools), so a
whole-machine reboot leaves Xray refused. This tool stores the pinned policy as
a loadable snapshot and restores it before Xray starts.

  check          Compare live policy, snapshot and guard baseline. Read-only.
  simulate-boot  In a private network namespace replay the boot sequence
                 (optionally followed by the snapshot restore) and report
                 whether the guard would accept the result. Read-only.
  snapshot       Write the snapshot from the live policy, only if the live
                 policy equals the guard baseline and a namespace replay of
                 the snapshot reproduces it exactly.
  restore        Boot entry point: if the live policy differs from the
                 baseline, load the snapshot and verify. Fails closed.
  install-unit   Install and enable the boot unit (does not start it).

Membership of dynamic accounting sets is never stored or compared.
Tables this tool cannot own are left alone: a table the guard does not pin
(fail2ban's ban list) and any iptables-compat table holding xt expressions
(ufw's), which nft cannot load back and which ufw itself rebuilds at boot.
The boot check still requires the whole live policy to equal the baseline.
Prints booleans and short digests only.
"""
import argparse
import copy
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True
NODES = {'usa-iad-a1.vpn-origin.example': 'panai-iad', 'nzl-akl-a1.vpn-origin.example': 'panai-akl', 'ideal-machine-1.localdomain': 'panai-lax'}   # LAX kept its provider hostname
STORE = Path('/etc/panai-firewall-pin')
SNAPSHOT = STORE / 'pinned.json'
LIB = Path('/usr/local/lib/panai-firewall-pin/pin-firewall.py')
UNIT = Path('/etc/systemd/system/panai-firewall-pin.service')
BOOT_STEPS = [['/usr/local/sbin/panai-firewall-restore'],
              ['/usr/sbin/nft', '-f', '/etc/panai-development/rate.nft']]
UNIT_TEXT = '''[Unit]
Description=PanAI restore the firewall policy pinned by the start-up guard
DefaultDependencies=no
After=panai-firewall-restore.service panai-development-rate.service nftables.service ufw.service
Before=xray.service network.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/bin/python3 -I -B /usr/local/lib/panai-firewall-pin/pin-firewall.py restore

[Install]
WantedBy=multi-user.target
'''


def die(message):
    raise SystemExit('REFUSED: ' + message)


def run(command, check=True, timeout=30, data=None):
    done = subprocess.run(command, capture_output=True, timeout=timeout, input=data)
    if check and done.returncode:
        die('command failed: %s :: %s' % (' '.join(command[:4]), done.stderr.decode(errors='replace').strip()[-200:]))
    return done


def guard():
    host = run(['hostname']).stdout.decode().strip()
    if host not in NODES:
        die('unknown host')
    name = NODES[host]
    spec = importlib.util.spec_from_file_location('node_guard', '/usr/local/lib/%s/startup_guard.py' % name)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    baseline = json.loads(Path('/var/lib/%s-local/baseline.json' % name).read_bytes())
    return module, baseline


def ruleset():
    return json.loads(run(['nft', '-j', '-s', 'list', 'ruleset']).stdout)


def _dynamic(body):
    flags = body.get('flags') or ()
    return 'dynamic' in ((flags,) if isinstance(flags, str) else flags)


def _table_of(item):
    if not isinstance(item, dict) or len(item) != 1:
        return None
    kind, body = next(iter(item.items()))
    if not isinstance(body, dict):
        return None
    return (body.get('family'), body.get('name') if kind == 'table' else body.get('table'))


def _has_xt(value):
    if isinstance(value, dict):
        return 'xt' in value or any(_has_xt(item) for item in value.values())
    if isinstance(value, list):
        return any(_has_xt(item) for item in value)
    return False


def external(rules, module):
    """Tables that are neither stored nor restored here (see the module text)."""
    foreign = getattr(module, 'foreign', lambda item: False)
    found = set()
    for item in rules['nftables']:
        if foreign(item) or ('rule' in item and _has_xt(item['rule'].get('expr'))):
            found.add(_table_of(item))
    return found


def strip(rules, tables_out):
    return {'nftables': [item for item in rules['nftables'] if _table_of(item) not in tables_out]}


def loadable(rules):
    """Turn a listing into one transaction that replaces every listed table."""
    order = {'table': 0, 'set': 1, 'map': 1, 'chain': 2, 'rule': 3}
    tables, items = [], []
    for item in rules['nftables']:
        if 'metainfo' in item:
            continue
        if len(item) != 1:
            die('unexpected ruleset object')
        kind, body = next(iter(item.items()))
        if kind not in order:
            die('unsupported ruleset object: ' + kind)
        body = copy.deepcopy(body)
        body.pop('handle', None)
        if kind in ('set', 'map') and _dynamic(body):
            body.pop('elem', None)
        if kind == 'table':
            tables.append({'family': body['family'], 'name': body['name']})
        items.append((order[kind], len(items), {kind: body}))
    commands = []
    for table in tables:
        commands += [{'add': {'table': table}}, {'delete': {'table': table}}]
    commands += [{'add': obj} for _, _, obj in sorted(items, key=lambda entry: entry[:2])]
    return {'nftables': commands}


def in_namespace(steps, snapshot):
    """Replay `steps`, optionally load `snapshot`, and return the resulting listing. Never touches the host ruleset."""
    with tempfile.TemporaryDirectory(prefix='pin-firewall-') as directory:
        os.chmod(directory, 0o700)
        script = ['set -u', 'test -z "$(nft list ruleset)" || { echo "namespace not empty" >&2; exit 97; }']
        for step in steps:
            script.append(' '.join("'%s'" % part for part in step) + ' >/dev/null 2>&1 || { echo "boot step failed: %s" >&2; exit 98; }' % step[0])
        if snapshot is not None:
            path = Path(directory) / 'snapshot.json'
            path.write_text(json.dumps(snapshot))
            script.append("nft -j -f '%s' || exit 99" % path)
        script.append('nft -j -s list ruleset')
        done = run(['unshare', '-n', 'bash', '-c', '\n'.join(script)], check=False, timeout=90)
        if done.returncode:
            die('namespace replay failed (%d): %s' % (done.returncode, done.stderr.decode(errors='replace').strip()[-200:]))
        return json.loads(done.stdout)


def tables(rules):
    return sorted('%s %s' % (i['table']['family'], i['table']['name']) for i in rules['nftables'] if 'table' in i)


def check(args):
    module, baseline = guard()
    live = ruleset()
    left_alone = external(live, module)
    print('live policy equals guard baseline :', module.firewall_digest(live) == baseline['firewall_sha256'])
    print('live tables                       :', tables(live))
    print('tables left to their owners       :', sorted('%s %s' % key for key in left_alone))
    if SNAPSHOT.exists():
        stored = json.loads(SNAPSHOT.read_bytes())
        print('snapshot equals live policy       :', stored == loadable(strip(live, left_alone)))
    else:
        print('snapshot                          : absent')
    print('boot unit                         :', run(['systemctl', 'is-enabled', UNIT.name], check=False).stdout.decode().strip() or 'absent')


def simulate(args):
    module, baseline = guard()
    live = ruleset()
    left_alone = external(live, module)
    # The namespace holds only what this tool and the boot steps build, so it is
    # compared with the live policy minus the tables left to their owners.
    wanted = module.firewall_digest(strip(live, left_alone))
    print('live policy equals guard baseline :', module.firewall_digest(live) == baseline['firewall_sha256'])
    print('tables left to their owners       :', sorted('%s %s' % key for key in left_alone))
    steps = [step for step in BOOT_STEPS if Path(step[-1] if step[0].endswith('nft') else step[0]).exists()]
    plain = in_namespace(steps, None)
    print('boot steps replayed               :', [step[0].rsplit('/', 1)[-1] + (' ' + step[-1].rsplit('/', 1)[-1] if len(step) > 1 else '') for step in steps])
    print('tables after boot WITHOUT snapshot:', tables(plain))
    print('guard accepts boot WITHOUT snapshot:', module.firewall_digest(plain) == wanted)
    if SNAPSHOT.exists() or args.candidate:
        snapshot = loadable(strip(live, left_alone)) if args.candidate else json.loads(SNAPSHOT.read_bytes())
        restored = in_namespace(steps, snapshot)
        print('tables after boot WITH snapshot   :', tables(restored))
        print('guard accepts boot WITH snapshot  :', module.firewall_digest(restored) == wanted)


def snapshot(args):
    module, baseline = guard()
    live = ruleset()
    if module.firewall_digest(live) != baseline['firewall_sha256']:
        die('live policy differs from the guard baseline; refusing to pin an unreviewed state')
    left_alone = external(live, module)
    owned = strip(live, left_alone)
    wanted = module.firewall_digest(owned)      # equals the baseline on a node without foreign tables
    candidate = loadable(owned)
    replay = in_namespace([], candidate)
    if module.firewall_digest(replay) != wanted:
        die('snapshot does not reproduce the pinned policy in a clean namespace')
    steps = [step for step in BOOT_STEPS if Path(step[-1] if step[0].endswith('nft') else step[0]).exists()]
    if module.firewall_digest(in_namespace(steps, candidate)) != wanted:
        die('snapshot does not reproduce the pinned policy after the boot sequence')
    STORE.mkdir(mode=0o700, exist_ok=True)
    os.chmod(STORE, 0o700)
    handle, temp = tempfile.mkstemp(dir=str(STORE), prefix='.pinned.')
    with os.fdopen(handle, 'w') as stream:
        json.dump(candidate, stream, sort_keys=True)
        stream.flush()
        os.fsync(stream.fileno())
    os.chmod(temp, 0o600)
    os.replace(temp, SNAPSHOT)
    print('snapshot written: %d commands, %d tables (%d left to their owners); reproduces the pinned policy in a clean namespace and after the boot sequence' % (
        len(candidate['nftables']), len(tables(owned)), len(left_alone)))


def restore(args):
    module, baseline = guard()
    if module.firewall_digest(ruleset()) == baseline['firewall_sha256']:
        print('firewall already equals the pinned policy; nothing loaded')
        return
    if not SNAPSHOT.exists():
        die('no snapshot to restore')
    info = SNAPSHOT.lstat()
    if info.st_uid != 0 or info.st_mode & 0o077:
        die('snapshot is not root-private')
    run(['nft', '-j', '-f', str(SNAPSHOT)])
    if module.firewall_digest(ruleset()) != baseline['firewall_sha256']:
        die('restored firewall still differs from the pinned policy')
    print('pinned firewall policy restored and verified')


def install_unit(args):
    source = Path(__file__).resolve()
    LIB.parent.mkdir(mode=0o755, exist_ok=True)
    if source != LIB:
        LIB.write_bytes(source.read_bytes())
    os.chmod(LIB, 0o755)
    UNIT.write_text(UNIT_TEXT)
    os.chmod(UNIT, 0o644)
    run(['systemctl', 'daemon-reload'])
    run(['systemctl', 'enable', UNIT.name])
    print('boot unit installed and enabled (not started):', UNIT.name)


def main():
    if os.geteuid() != 0:
        die('root required')
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest='action', required=True)
    sub.add_parser('check')
    sim = sub.add_parser('simulate-boot')
    sim.add_argument('--candidate', action='store_true', help='also replay with a snapshot built from the live policy (nothing is written)')
    sub.add_parser('snapshot')
    sub.add_parser('restore')
    sub.add_parser('install-unit')
    args = parser.parse_args()
    {'check': check, 'simulate-boot': simulate, 'snapshot': snapshot, 'restore': restore, 'install-unit': install_unit}[args.action](args)


if __name__ == '__main__':
    main()
