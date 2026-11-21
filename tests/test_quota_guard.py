# SPDX-License-Identifier: AGPL-3.0-or-later
"""quota-guard: meter a node's own traffic and pause the VPN before the plan runs out."""
import datetime
import importlib.util
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('quota_guard', ROOT / 'scripts' / 'quota-guard.py')
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)

GIB = 2**30


def utc(*parts):
    return int(datetime.datetime(*parts, tzinfo=datetime.timezone.utc).timestamp())


def settings(**over):
    value = {'schema': 1, 'interface': 'eth0', 'plan_bytes': 2000 * GIB, 'pause_fraction': 0.9, 'count': 'rx+tx',
             'stop_units': ['xray.service'], 'start_units': ['xray.service', 'panai-development-exit.service']}
    value.update(over)
    return value


def state(**over):
    value = {'schema': 1, 'period_end': utc(2026, 12, 20, 8, 35), 'reset_day': 20, 'used_bytes': 0, 'boot_id': 'boot-a',
             'rx': 1000, 'tx': 2000, 'updated_at': utc(2026, 11, 21, 3, 0)}
    value.update(over)
    return value


class Control:
    def __init__(self, active=(), failing=()):
        self.active, self.failing, self.calls = set(active), set(failing), []

    def __call__(self, *args):
        self.calls.append(args)
        verb, unit = args[0], args[-1]
        code = 0
        if verb == 'is-active':
            code = 0 if unit in self.active else 3
        elif unit in self.failing:
            code = 1
        elif verb == 'stop':
            self.active.discard(unit)
        elif verb == 'start':
            self.active.add(unit)
        return type('Done', (), {'returncode': code})()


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
        limit = int(2000 * GIB * 0.9)
        self.assertFalse(guard.must_pause(settings(), state(used_bytes=limit - 1)))
        self.assertTrue(guard.must_pause(settings(), state(used_bytes=limit)))

    def test_settings_and_state_are_strict(self):
        guard.validate_settings(settings())
        guard.validate_state(state())
        for bad in (settings(pause_fraction=1.0), settings(pause_fraction=0.2), settings(pause_fraction=1), settings(count='both'),
                    settings(plan_bytes=0), settings(stop_units=[]), settings(interface='eth0;x'), dict(settings(), extra=1)):
            self.assertRaises(ValueError, guard.validate_settings, bad)
        for bad in (state(used_bytes=-1), state(reset_day=0), state(used_bytes=1.5), dict(state(), extra=1)):
            self.assertRaises(ValueError, guard.validate_state, bad)


class Converging(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.marker = Path(self.temp.name) / 'VPN_PAUSED'
        self.said = []

    def tearDown(self):
        self.temp.cleanup()

    def converge(self, used, control):
        return guard.converge(settings(), state(used_bytes=used), marker=self.marker, control=control, say=self.said.append)

    def test_below_the_threshold_nothing_is_touched(self):
        control = Control(active=['xray.service'])
        self.assertIsNone(self.converge(1799 * GIB, control))
        self.assertFalse(self.marker.exists())
        self.assertEqual(control.calls, [])

    def test_reaching_the_threshold_writes_the_marker_and_stops_the_vpn_once(self):
        control = Control(active=['xray.service'])
        self.assertEqual(self.converge(1800 * GIB, control), 'paused')
        self.assertTrue(self.marker.exists())
        self.assertEqual(control.calls, [('is-active', '--quiet', 'xray.service'), ('stop', 'xray.service')])
        self.assertNotIn('xray.service', control.active)
        self.assertIsNone(self.converge(1801 * GIB, control))                                 # next tick: already paused
        self.assertEqual(control.calls[2:], [('is-active', '--quiet', 'xray.service')])
        self.assertEqual(len(self.said), 1)

    def test_a_unit_found_running_while_paused_is_stopped_again(self):
        control = Control(active=['xray.service'])
        self.converge(1800 * GIB, control)
        control.active.add('xray.service')                                                    # started behind the guard's back
        self.assertIsNone(self.converge(1800 * GIB, control))
        self.assertNotIn('xray.service', control.active)

    def test_after_the_plan_reset_the_marker_goes_and_both_units_start(self):
        control = Control(active=['xray.service'])
        self.converge(1800 * GIB, control)
        del control.calls[:]
        self.assertEqual(self.converge(0, control), 'resumed')
        self.assertFalse(self.marker.exists())
        self.assertEqual(control.calls, [('start', 'xray.service'), ('start', 'panai-development-exit.service')])
        self.assertIsNone(self.converge(0, control))                                          # and only once
        self.assertEqual(len(control.calls), 2)

    def test_a_stop_that_fails_is_an_error_and_the_marker_stays(self):
        control = Control(active=['xray.service'], failing=['xray.service'])
        self.assertRaises(RuntimeError, self.converge, 1800 * GIB, control)
        self.assertTrue(self.marker.exists())                                                 # the start condition still holds the VPN down

    def test_unit_condition_names_the_marker(self):
        self.assertEqual(guard.CONDITION, '[Unit]\nConditionPathExists=!/var/lib/panai-quota-guard/VPN_PAUSED\n')


if __name__ == '__main__':
    unittest.main()
