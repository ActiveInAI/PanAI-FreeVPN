#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Keep a node inside its monthly traffic plan: limited accounts pause first, unlimited accounts later.

The provider switches the whole machine off when the monthly plan is used up
(USA-LAX-A1, 2026-11-11 to 2026-11-20, which took the website down with the
VPN). This guard meters the node's own interface. Once the pause fraction of
the plan is reached (75%), every account outside the unlimited groups is taken
out of the forwarding inbounds of the running Xray; once the unlimited pause
fraction is reached (85%), the accounts of the unlimited groups follow. All of
them are put back when the plan resets (owner decisions 2026-11-21). Clients
of a paused account move to the remaining nodes on their own; Xray, nginx and
the website keep running.

  tick        Account the traffic since the last tick and converge. Run by the timer.
  status      Print the meter, which accounts are paused, and the live account counts.
  calibrate   Set the meter from the provider's own reading (--used-bytes, --period-end).
  install     Install the timer (does not start it) and drop the start conditions of the former whole-VPN pause.

Everything goes through the loopback Xray API at runtime: the on-disk Xray
configuration is never changed and Xray is never stopped or restarted. A
restart of Xray brings every account back from disk; the next tick takes the
paused ones out again. The API's exit status says nothing (it is 0 for an
account that was not found or already exists), so every change is read back.
Xray is only touched once its unit is fully active, so the start-up check of
the node sees the inventory it expects. Unreadable state changes nothing.
Prints numbers and dates only, never an account.
"""
import argparse
import calendar
import datetime
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.dont_write_bytecode = True
LIB = Path('/usr/local/lib/panai-quota-guard/quota-guard.py')
SETTINGS = Path('/etc/panai-quota-guard/settings.json')
STATE_DIR = Path('/var/lib/panai-quota-guard')
STATE = STATE_DIR / 'state.json'
MARKER = STATE_DIR / 'LIMITED_PAUSED'
FORMER_MARKER = STATE_DIR / 'VPN_PAUSED'           # whole-VPN pause of schema 1
FORMER_CONDITION = 'zzzzz-panai-quota-guard.conf'
FORMER_UNITS = ('xray.service', 'panai-development-exit.service')
WORKDIR = Path('/run/panai-quota-guard')
UNITS = Path('/etc/systemd/system')
SERVICE, TIMER = 'panai-quota-guard.service', 'panai-quota-guard.timer'
COUNT_MODES = ('rx+tx', 'tx', 'rx')
SERVICE_TEXT = '''[Unit]
Description=PanAI traffic plan guard: past the threshold only unlimited accounts stay on this node

[Service]
Type=oneshot
RuntimeDirectory=panai-quota-guard
RuntimeDirectoryMode=0700
ExecStart=/usr/bin/python3 -I -B %s tick
''' % LIB
TIMER_TEXT = '''[Unit]
Description=PanAI traffic plan guard, every minute

[Timer]
OnBootSec=45s
OnUnitActiveSec=60s
AccuracySec=5s

[Install]
WantedBy=timers.target
'''


def die(message):
    raise SystemExit('REFUSED: ' + message)


def validate_settings(value):
    keys = {'schema', 'interface', 'plan_bytes', 'pause_fraction', 'unlimited_pause_fraction', 'count', 'unit', 'xray', 'api', 'xray_config',
            'inbounds', 'unlimited_groups'}
    if not isinstance(value, dict) or set(value) != keys or value['schema'] != 3:
        raise ValueError('unrecognized quota guard settings')
    if not isinstance(value['interface'], str) or not value['interface'].isalnum():
        raise ValueError('invalid interface')
    if type(value['plan_bytes']) is not int or value['plan_bytes'] <= 0:
        raise ValueError('invalid plan size')
    if type(value['pause_fraction']) is not float or not 0.5 <= value['pause_fraction'] < 1:
        raise ValueError('pause fraction must be at least 0.5 and below 1')
    if type(value['unlimited_pause_fraction']) is not float or not value['pause_fraction'] <= value['unlimited_pause_fraction'] < 1:
        raise ValueError('unlimited accounts must pause at or after the limited ones and below 1')
    if value['count'] not in COUNT_MODES:
        raise ValueError('invalid counting mode')
    if not isinstance(value['unit'], str) or not value['unit'].endswith('.service'):
        raise ValueError('invalid unit')
    for key in ('xray', 'xray_config'):
        if not isinstance(value[key], str) or not value[key].startswith('/'):
            raise ValueError('invalid path for ' + key)
    if not isinstance(value['api'], str) or not re.fullmatch(r'127\.0\.0\.1:\d{2,5}', value['api']):
        raise ValueError('the Xray API must be a loopback address')
    for key in ('inbounds', 'unlimited_groups'):
        names = value[key]
        if (not isinstance(names, list) or not names or any(not isinstance(n, str) or not n or n.startswith('-') for n in names)
                or len(set(names)) != len(names)):
            raise ValueError('invalid list for ' + key)
    return value


def validate_state(value):
    keys = {'schema', 'period_end', 'reset_day', 'used_bytes', 'boot_id', 'rx', 'tx', 'updated_at'}
    if not isinstance(value, dict) or set(value) != keys or value['schema'] != 1:
        raise ValueError('unrecognized quota guard state')
    for key in ('period_end', 'reset_day', 'used_bytes', 'rx', 'tx', 'updated_at'):
        if type(value[key]) is not int or value[key] < 0:
            raise ValueError('invalid quota guard state field ' + key)
    if not 1 <= value['reset_day'] <= 31 or not isinstance(value['boot_id'], str):
        raise ValueError('invalid quota guard state')
    return value


def next_period_end(period_end, reset_day):
    """Same time of day on the reset day of the following month (UTC); short months use their last day."""
    moment = datetime.datetime.fromtimestamp(period_end, datetime.timezone.utc)
    year, month = (moment.year + 1, 1) if moment.month == 12 else (moment.year, moment.month + 1)
    day = min(reset_day, calendar.monthrange(year, month)[1])
    return int(moment.replace(year=year, month=month, day=day).timestamp())


def account(settings, state, counters, boot_id, now):
    """Return the state after adding the traffic seen since the last tick. Pure."""
    rx, tx = counters
    new = dict(state)
    if state['boot_id'] == boot_id and rx >= state['rx'] and tx >= state['tx']:
        delta_rx, delta_tx = rx - state['rx'], tx - state['tx']
    else:
        delta_rx, delta_tx = rx, tx                # new boot: the counters started again from zero
    new['used_bytes'] += {'rx+tx': delta_rx + delta_tx, 'tx': delta_tx, 'rx': delta_rx}[settings['count']]
    if now >= new['period_end']:
        new['used_bytes'] = 0                      # the plan reset; what crossed the boundary in this tick is dropped
        while now >= new['period_end']:
            new['period_end'] = next_period_end(new['period_end'], new['reset_day'])
    new.update(boot_id=boot_id, rx=rx, tx=tx, updated_at=int(now))
    return new


def must_pause(settings, state):
    return state['used_bytes'] >= int(settings['plan_bytes'] * settings['pause_fraction'])


def level(settings, state):
    """0: everyone is admitted. 1: limited accounts are paused. 2: unlimited accounts are paused as well."""
    if state['used_bytes'] >= int(settings['plan_bytes'] * settings['unlimited_pause_fraction']):
        return 2
    return 1 if must_pause(settings, state) else 0


def recorded_level(marker):
    """Level the marker stands for; 0 without a marker, -1 for one that cannot be read (it is then rewritten)."""
    if not marker.exists():
        return 0
    match = re.match(r'level ([12])\b', marker.read_text(errors='replace'))
    return int(match.group(1)) if match else -1


def atomic(path, data, mode):
    handle, temp = tempfile.mkstemp(dir=str(path.parent), prefix='.' + path.name + '.')
    try:
        with os.fdopen(handle, 'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temp, mode)
        os.replace(temp, path)
    except BaseException:
        if os.path.exists(temp):
            os.unlink(temp)
        raise


def read_counters(interface):
    base = Path('/sys/class/net') / interface / 'statistics'
    return int((base / 'rx_bytes').read_text()), int((base / 'tx_bytes').read_text())


def boot_identity():
    return Path('/proc/sys/kernel/random/boot_id').read_text().strip()


def systemctl(*args):
    return subprocess.run(['systemctl', *args], capture_output=True, timeout=120)


def group(email):
    return re.sub(r'-\d+$', '', email)


def roster(settings, config):
    """Inbound tag -> (inbound without accounts, {account name: client}) from the on-disk Xray configuration."""
    found = {}
    for inbound in config.get('inbounds', []):
        if inbound.get('tag') not in settings['inbounds']:
            continue
        clients = (inbound.get('settings') or {}).get('clients') or []
        names = [client.get('email') for client in clients]
        if any(not isinstance(name, str) or not name for name in names) or len(set(names)) != len(names):
            raise ValueError('accounts without a distinct name in a forwarding inbound')
        kept = sum(1 for name in names if group(name) in settings['unlimited_groups'])
        if not kept or kept == len(names):
            raise ValueError('a forwarding inbound must hold both unlimited and limited accounts')
        skeleton = {key: inbound[key] for key in ('tag', 'listen', 'port', 'protocol') if key in inbound}
        skeleton['settings'] = {key: item for key, item in inbound['settings'].items() if key != 'clients'}
        found[inbound['tag']] = (skeleton, dict(zip(names, clients)))
    if set(found) != set(settings['inbounds']):
        raise ValueError('forwarding inbound missing from the Xray configuration')
    return found


class Api:
    """The three calls the guard needs. Exit status 0 proves nothing: callers read back with names()."""

    def __init__(self, settings, workdir=WORKDIR):
        self.xray, self.server, self.workdir = settings['xray'], '--server=' + settings['api'], Path(workdir)

    def call(self, command, *args):
        done = subprocess.run([self.xray, 'api', command, self.server, '-timeout=30', *args], capture_output=True, timeout=60)
        if done.returncode:
            raise RuntimeError('Xray API %s failed' % command)
        return done.stdout.decode(errors='replace')

    def names(self, tag):
        users = json.loads(self.call('inbounduser', '-tag=' + tag)).get('users') or []
        return {user.get('email') for user in users if user}

    def remove(self, tag, names):
        self.call('rmu', '-tag=' + tag, *sorted(names))

    def add(self, inbound):
        self.workdir.mkdir(mode=0o700, exist_ok=True)
        handle, path = tempfile.mkstemp(dir=str(self.workdir), suffix='.json')   # holds identities: private, short-lived
        try:
            with os.fdopen(handle, 'w') as stream:
                json.dump({'inbounds': [inbound]}, stream)
            self.call('adu', path)
        finally:
            os.unlink(path)


def unit_active(settings, control=systemctl):
    # "activating" is not enough: it covers the node's own start-up check, which compares the live inventory with its baseline.
    return control('is-active', '--quiet', settings['unit']).returncode == 0


WHO = {1: 'limited accounts', 2: 'all accounts'}


def converge(settings, state, marker=MARKER, api=None, control=systemctl, read_config=None,
             say=lambda text: print(text, file=sys.stderr, flush=True)):
    """Make the live accounts match the meter. Returns 'paused' when the level changed to 1 or 2, 'resumed', or None."""
    percent = 100.0 * state['used_bytes'] / settings['plan_bytes']
    until = datetime.datetime.fromtimestamp(state['period_end'], datetime.timezone.utc).strftime('%Y-%m-%d %H:%M UTC')
    now, before = level(settings, state), recorded_level(marker)
    if not now and not before:
        return None                                # the normal case: Xray is not even asked
    if now and now != before:                      # written first, so an interrupted change is finished or undone by a later tick
        atomic(marker, ('level %d: %s paused at %.1f%% of the plan until %s\n' % (now, WHO[now], percent, until)).encode(), 0o644)
    if unit_active(settings, control):
        api = api or Api(settings)
        config = read_config() if read_config else json.loads(Path(settings['xray_config']).read_text())
        for tag, (skeleton, clients) in sorted(roster(settings, config).items()):
            known = set(clients)
            wanted = known if not now else set() if now == 2 else {name for name in known if group(name) in settings['unlimited_groups']}
            live = api.names(tag)
            if (live & known) - wanted:            # also on later ticks: a restart of Xray brings them back from disk
                api.remove(tag, (live & known) - wanted)
                if (api.names(tag) & known) - wanted:
                    raise RuntimeError('paused accounts are still admitted on ' + tag)
            if wanted - live:
                api.add(dict(skeleton, settings=dict(skeleton['settings'], clients=[clients[name] for name in sorted(wanted - live)])))
                if wanted - api.names(tag):
                    raise RuntimeError('accounts could not be put back on ' + tag)
    # Xray down or still starting: while paused the next tick acts; otherwise a start loads every account from disk.
    if not now:
        marker.unlink()
        say('quota guard: all accounts resumed at %.1f%% of the plan' % percent)
        return 'resumed'
    if now != before:
        say('quota guard: %s paused at %.1f%% of the plan until %s' % (WHO[now], percent, until))
        return 'paused'
    return None


def load(path, validate, private):
    info = path.lstat()
    if info.st_uid != 0 or info.st_mode & (0o077 if private else 0o022):
        raise RuntimeError('%s must be root-owned and not writable by others' % path.name)
    return validate(json.loads(path.read_text()))


def tick(args):
    settings = load(SETTINGS, validate_settings, False)
    state = load(STATE, validate_state, True)
    state = account(settings, state, read_counters(settings['interface']), boot_identity(), time.time())
    atomic(STATE, json.dumps(state, sort_keys=True).encode() + b'\n', 0o600)
    converge(settings, state)


def live_counts(settings):
    """Per inbound: accounts admitted right now, split by kind. Counts only."""
    if not unit_active(settings):
        return None
    api, counts = Api(settings), {}
    for tag, (_, clients) in sorted(roster(settings, json.loads(Path(settings['xray_config']).read_text())).items()):
        live = api.names(tag)
        kept = {name for name in clients if group(name) in settings['unlimited_groups']}
        counts[tag] = {'unlimited_live': len(live & kept), 'unlimited_all': len(kept),
                       'limited_live': len(live & (set(clients) - kept)), 'limited_all': len(clients) - len(kept),
                       'other_live': len(live - set(clients))}
    return counts


def status(args):
    settings = load(SETTINGS, validate_settings, False)
    state = load(STATE, validate_state, True)
    limit = int(settings['plan_bytes'] * settings['pause_fraction'])
    limit_unlimited = int(settings['plan_bytes'] * settings['unlimited_pause_fraction'])
    print(json.dumps({'used_gib': round(state['used_bytes'] / 2**30, 2), 'plan_gib': round(settings['plan_bytes'] / 2**30, 2),
                      'pause_at_gib': round(limit / 2**30, 2), 'unlimited_pause_at_gib': round(limit_unlimited / 2**30, 2), 'used_percent': round(100.0 * state['used_bytes'] / settings['plan_bytes'], 2),
                      'count': settings['count'], 'limited_paused': recorded_level(MARKER) != 0, 'unlimited_paused': recorded_level(MARKER) == 2, 'accounts': live_counts(settings),
                      'plan_resets_utc': datetime.datetime.fromtimestamp(state['period_end'], datetime.timezone.utc).strftime('%Y-%m-%d %H:%M'),
                      'metered_seconds_ago': int(time.time()) - state['updated_at']}))


def calibrate(args):
    settings = load(SETTINGS, validate_settings, False)
    if args.period_end <= time.time() or args.used_bytes < 0:
        die('period end must lie in the future and the reading must not be negative')
    rx, tx = read_counters(settings['interface'])
    reset_day = datetime.datetime.fromtimestamp(args.period_end, datetime.timezone.utc).day
    state = validate_state({'schema': 1, 'period_end': args.period_end, 'reset_day': reset_day, 'used_bytes': args.used_bytes,
                            'boot_id': boot_identity(), 'rx': rx, 'tx': tx, 'updated_at': int(time.time())})
    STATE_DIR.mkdir(mode=0o700, exist_ok=True)
    os.chmod(STATE_DIR, 0o755)                     # status is readable without the meter; the state file itself is private
    atomic(STATE, json.dumps(state, sort_keys=True).encode() + b'\n', 0o600)
    print('meter set: %.2f GiB used, plan resets %s UTC, reset day %d' % (
        args.used_bytes / 2**30, datetime.datetime.fromtimestamp(args.period_end, datetime.timezone.utc).strftime('%Y-%m-%d %H:%M'), reset_day))


def install(args):
    settings = load(SETTINGS, validate_settings, False)
    roster(settings, json.loads(Path(settings['xray_config']).read_text()))     # refuses settings that do not fit this node
    if FORMER_MARKER.exists():
        die('the former whole-VPN pause is in force; resume it before installing')
    source = Path(__file__).resolve()
    LIB.parent.mkdir(mode=0o755, exist_ok=True)
    if source != LIB:
        atomic(LIB, source.read_bytes(), 0o755)
    atomic(UNITS / SERVICE, SERVICE_TEXT.encode(), 0o644)
    atomic(UNITS / TIMER, TIMER_TEXT.encode(), 0o644)
    dropped = []
    for unit in FORMER_UNITS:
        former = UNITS / (unit + '.d') / FORMER_CONDITION
        if former.exists():
            former.unlink()
            dropped.append(unit)
    if systemctl('daemon-reload').returncode or systemctl('enable', TIMER).returncode:
        die('systemd did not accept the units')
    print('installed: %s, %s (enabled, not started); former start condition dropped from: %s' % (SERVICE, TIMER, ', '.join(dropped) or 'none'))


def main():
    if os.geteuid() != 0:
        die('root required')
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest='action', required=True)
    sub.add_parser('tick')
    sub.add_parser('status')
    cal = sub.add_parser('calibrate')
    cal.add_argument('--used-bytes', type=int, required=True)
    cal.add_argument('--period-end', type=int, required=True)
    sub.add_parser('install')
    args = parser.parse_args()
    {'tick': tick, 'status': status, 'calibrate': calibrate, 'install': install}[args.action](args)


if __name__ == '__main__':
    main()
