#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Keep a web-entry node inside its monthly traffic plan by pausing the VPN on it.

USA-LAX-A1 is the only entry the website can use over TCP, and the provider
switches the whole machine off when the monthly plan is used up, which takes
the website down with the VPN (2026-11-11 to 2026-11-20). This guard meters the
node's own interface, and once the pause fraction of the plan is reached it
stops Xray and keeps it stopped until the plan resets. nginx keeps serving the
website; clients move to the other nodes on their own.

  tick        Account the traffic since the last tick and converge. Run by the timer.
  status      Print the meter and whether the VPN is paused. Read-only.
  calibrate   Set the meter from the provider's own reading (--used-bytes, --period-end).
  install     Install the timer and the unit conditions (does not start the timer).

Stopping is enforced twice: the units are stopped, and a unit condition on the
pause marker refuses any later start (boot, certificate refresh, an operator).
Unreadable state changes nothing: the guard neither pauses nor resumes on it.
Prints numbers and dates only.
"""
import argparse
import calendar
import datetime
import json
import os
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
MARKER = STATE_DIR / 'VPN_PAUSED'
UNITS = Path('/etc/systemd/system')
SERVICE, TIMER = 'panai-quota-guard.service', 'panai-quota-guard.timer'
CONDITION = '[Unit]\nConditionPathExists=!%s\n' % MARKER
COUNT_MODES = ('rx+tx', 'tx', 'rx')
SERVICE_TEXT = '''[Unit]
Description=PanAI pause the VPN on this web entry before the monthly traffic plan runs out

[Service]
Type=oneshot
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
    keys = {'schema', 'interface', 'plan_bytes', 'pause_fraction', 'count', 'stop_units', 'start_units'}
    if not isinstance(value, dict) or set(value) != keys or value['schema'] != 1:
        raise ValueError('unrecognized quota guard settings')
    if not isinstance(value['interface'], str) or not value['interface'].isalnum():
        raise ValueError('invalid interface')
    if type(value['plan_bytes']) is not int or value['plan_bytes'] <= 0:
        raise ValueError('invalid plan size')
    if type(value['pause_fraction']) is not float or not 0.5 <= value['pause_fraction'] < 1:
        raise ValueError('pause fraction must be at least 0.5 and below 1')
    if value['count'] not in COUNT_MODES:
        raise ValueError('invalid counting mode')
    for key in ('stop_units', 'start_units'):
        units = value[key]
        if not isinstance(units, list) or not units or any(not isinstance(u, str) or not u.endswith('.service') for u in units):
            raise ValueError('invalid unit list')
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


def converge(settings, state, marker=MARKER, control=systemctl, say=lambda text: print(text, file=sys.stderr, flush=True)):
    """Make the marker and the units match the meter. Returns 'paused', 'resumed' or None."""
    percent = 100.0 * state['used_bytes'] / settings['plan_bytes']
    until = datetime.datetime.fromtimestamp(state['period_end'], datetime.timezone.utc).strftime('%Y-%m-%d %H:%M UTC')
    if must_pause(settings, state):
        fresh = not marker.exists()
        if fresh:
            atomic(marker, ('paused at %.1f%% of the plan until %s\n' % (percent, until)).encode(), 0o644)
        failed = []
        for unit in settings['stop_units']:        # also on later ticks: a unit that is up while the marker stands is stopped again
            if control('is-active', '--quiet', unit).returncode == 0 and control('stop', unit).returncode != 0:
                failed.append(unit)
        if failed:
            raise RuntimeError('could not stop ' + ', '.join(failed))
        if fresh:
            say('quota guard: VPN paused at %.1f%% of the plan until %s' % (percent, until))
            return 'paused'
        return None
    if marker.exists():
        marker.unlink()
        failed = [unit for unit in settings['start_units'] if control('start', unit).returncode != 0]
        if failed:
            raise RuntimeError('could not start ' + ', '.join(failed))
        say('quota guard: VPN resumed at %.1f%% of the plan' % percent)
        return 'resumed'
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


def status(args):
    settings = load(SETTINGS, validate_settings, False)
    state = load(STATE, validate_state, True)
    limit = int(settings['plan_bytes'] * settings['pause_fraction'])
    print(json.dumps({'used_gib': round(state['used_bytes'] / 2**30, 2), 'plan_gib': round(settings['plan_bytes'] / 2**30, 2),
                      'pause_at_gib': round(limit / 2**30, 2), 'used_percent': round(100.0 * state['used_bytes'] / settings['plan_bytes'], 2),
                      'count': settings['count'], 'paused': MARKER.exists(),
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
    os.chmod(STATE_DIR, 0o755)                     # the marker must be visible to systemd conditions; the state file itself is private
    atomic(STATE, json.dumps(state, sort_keys=True).encode() + b'\n', 0o600)
    print('meter set: %.2f GiB used, plan resets %s UTC, reset day %d' % (
        args.used_bytes / 2**30, datetime.datetime.fromtimestamp(args.period_end, datetime.timezone.utc).strftime('%Y-%m-%d %H:%M'), reset_day))


def install(args):
    settings = load(SETTINGS, validate_settings, False)
    source = Path(__file__).resolve()
    LIB.parent.mkdir(mode=0o755, exist_ok=True)
    if source != LIB:
        atomic(LIB, source.read_bytes(), 0o755)
    atomic(UNITS / SERVICE, SERVICE_TEXT.encode(), 0o644)
    atomic(UNITS / TIMER, TIMER_TEXT.encode(), 0o644)
    for unit in sorted(set(settings['stop_units'] + settings['start_units'])):
        directory = UNITS / (unit + '.d')
        directory.mkdir(mode=0o755, exist_ok=True)
        atomic(directory / 'zzzzz-panai-quota-guard.conf', CONDITION.encode(), 0o644)
    if systemctl('daemon-reload').returncode or systemctl('enable', TIMER).returncode:
        die('systemd did not accept the units')
    print('installed: %s, %s (enabled, not started), start condition on %s' % (SERVICE, TIMER, ', '.join(sorted(set(settings['stop_units'] + settings['start_units'])))))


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
