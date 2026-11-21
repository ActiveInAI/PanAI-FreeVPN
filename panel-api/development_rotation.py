# SPDX-License-Identifier: AGPL-3.0-or-later
"""Account-bound millisecond rotation. No logging or network effects.

Every third day, counted from the anchor, is a rotating day: for those 24 hours
an account keeps moving through ORDER and stays 3 to 7537 seconds on each node.
On the two days in between no node is named: the account exits from the node it
connected to (owner decision 2026-11-20; before that every day was a rotating
day and a stop lasted 13 to 37 minutes). The upper bound of a stop was 537
seconds until the owner set 7537 on 2026-11-21 (policy schema 5).

Per-account pseudorandom intervals are reproducible after restart without writing
an activity history. This schedule randomness is not a cryptographic credential.
"""
import hashlib
from functools import lru_cache
import re

ORDER = ['USA-LAX-A1', 'NZL-AKL-A1', 'USA-IAD-A1']
MIN_INTERVAL_MS = 3 * 1000
MAX_INTERVAL_MS = 7537 * 1000
PERIOD_MS = 3 * 24 * 60 * 60 * 1000       # e.g. Tuesday, Friday, next Monday
ACTIVE_MS = 24 * 60 * 60 * 1000           # the rotating day opens each period
LIMIT_BPS = 10_000_000
assert MAX_INTERVAL_MS < ACTIVE_MS < PERIOD_MS


def validate(policy):
    expected = {'schema', 'subject_sha256', 'anchor_unix', 'period_ms', 'active_ms', 'interval_min_ms', 'interval_max_ms', 'order', 'skip_unavailable', 'bandwidth_bps'}
    if not isinstance(policy, dict) or set(policy) != expected:
        raise ValueError('Unrecognized development rotation policy')
    if type(policy['schema']) is not int or policy['schema'] != 5:
        raise ValueError('Unsupported rotation policy schema')
    if not isinstance(policy['subject_sha256'], str) or not re.fullmatch('[0-9a-f]{64}', policy['subject_sha256']):
        raise ValueError('Invalid account policy binding')
    if type(policy['anchor_unix']) is not int or policy['anchor_unix'] < 0:
        raise ValueError('Invalid rotation anchor')
    for key, expected_value in [('interval_min_ms', MIN_INTERVAL_MS), ('interval_max_ms', MAX_INTERVAL_MS)]:
        if type(policy[key]) is not int or policy[key] != expected_value:
            raise ValueError('Rotation interval differs from approved 3 to 7537 seconds')
    if type(policy['period_ms']) is not int or policy['period_ms'] != PERIOD_MS:
        raise ValueError('Rotation period differs from approved three days')
    if type(policy['active_ms']) is not int or policy['active_ms'] != ACTIVE_MS:
        raise ValueError('Rotating time differs from approved one day per period')
    if policy['order'] != ORDER or policy['skip_unavailable'] is not False:
        raise ValueError('Rotation order or skip behavior differs from approval')
    if type(policy['bandwidth_bps']) is not int or policy['bandwidth_bps'] != LIMIT_BPS:
        raise ValueError('Bandwidth differs from approved 10 Mbps')
    return policy


def for_account(config, meta, uid):
    if not re.fullmatch(r'开发专用-(?:00[1-9]|01[0-6])', meta.get('name', '')):
        return None
    settings = config.get('development_rotation', {})
    if settings.get('enabled') is not True:
        return None
    if not isinstance(uid, str) or not uid:
        raise ValueError('Missing account identity')
    return validate({'schema': 5, 'subject_sha256': hashlib.sha256(uid.lower().encode()).hexdigest(),
                     'anchor_unix': settings.get('anchor_unix'), 'period_ms': PERIOD_MS, 'active_ms': ACTIVE_MS,
                     'interval_min_ms': MIN_INTERVAL_MS, 'interval_max_ms': MAX_INTERVAL_MS,
                     'order': list(ORDER), 'skip_unavailable': False, 'bandwidth_bps': LIMIT_BPS})


@lru_cache(maxsize=16384)
def _duration_ms(subject, anchor, cycle, index):
    width = MAX_INTERVAL_MS - MIN_INTERVAL_MS + 1
    # Rejection sampling avoids modulo bias, including both interval endpoints.
    ceiling = (1 << 256) - ((1 << 256) % width)
    attempt = 0
    while True:
        raw = f'panai-rotation-v5:{subject}:{anchor}:{cycle}:{index}:{attempt}'.encode()
        number = int.from_bytes(hashlib.sha256(raw).digest(), 'big')
        if number < ceiling:
            return MIN_INTERVAL_MS + number % width
        attempt += 1


def interval_ms(policy, cycle, index):
    """Length of stop `index` of the rotating day that opens three-day period `cycle`."""
    validate(policy)
    if type(cycle) is not int or cycle < 0 or type(index) is not int or index < 0:
        raise ValueError('Invalid rotation stop')
    return _duration_ms(policy['subject_sha256'], policy['anchor_unix'], cycle, index)


def _stop_and_end(policy, now):
    """(node, end_ms): the stop in force and when it ends. node is None outside a rotating day."""
    validate(policy)
    elapsed_ms = round((now - policy['anchor_unix']) * 1000)
    if elapsed_ms < 0:
        return None, 0                                  # the first rotating day starts at the anchor
    cycle, offset = divmod(elapsed_ms, PERIOD_MS)
    if offset >= ACTIVE_MS:
        return None, (cycle + 1) * PERIOD_MS
    end = index = 0
    while True:                                         # at most ACTIVE_MS / MIN_INTERVAL_MS stops in a day
        end += _duration_ms(policy['subject_sha256'], policy['anchor_unix'], cycle, index)
        if offset < end:
            # The stop that is running when the day ends is cut off there.
            return ORDER[index % len(ORDER)], cycle * PERIOD_MS + min(end, ACTIVE_MS)
        index += 1


def target_at(policy, now):
    """Node the account must exit from now, or None: not a rotating day, exit where the client connected."""
    return _stop_and_end(policy, now)[0]


def next_boundary(policy, now):
    return policy['anchor_unix'] + _stop_and_end(policy, now)[1] / 1000
