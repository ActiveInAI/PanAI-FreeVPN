# SPDX-License-Identifier: AGPL-3.0-or-later
"""Account-bound millisecond rotation. No logging or network effects.

From the anchor on an account keeps moving through ORDER without end and stays
3 to 7537 seconds on each node (owner decision 2026-11-21: stops of 3 to 7537
seconds, random, in an endless loop, with no fixed time of day). The anchor is
only where the count starts; nothing recurs at it. Before the anchor no node is
named and the account exits from the node it connected to.

History: stops of 13 to 37 minutes every day; then (2026-11-20) one rotating
day in three with stops of 3 to 537 seconds; then 7537 seconds (schema 5).
The bandwidth of a development account was 10 Mbps until the owner set 2 Mbps
on 2026-11-23.

Per-account pseudorandom intervals are reproducible after restart without writing
an activity history. This schedule randomness is not a cryptographic credential.
"""
import bisect
import hashlib
from functools import lru_cache
import re

ORDER = ['USA-LAX-A1', 'NZL-AKL-A1', 'USA-IAD-A1']
MIN_INTERVAL_MS = 3 * 1000
MAX_INTERVAL_MS = 7537 * 1000
LIMIT_BPS = 2_000_000
assert 0 < MIN_INTERVAL_MS < MAX_INTERVAL_MS


def validate(policy):
    expected = {'schema', 'subject_sha256', 'anchor_unix', 'interval_min_ms', 'interval_max_ms', 'order', 'skip_unavailable', 'bandwidth_bps'}
    if not isinstance(policy, dict) or set(policy) != expected:
        raise ValueError('Unrecognized development rotation policy')
    if type(policy['schema']) is not int or policy['schema'] != 6:
        raise ValueError('Unsupported rotation policy schema')
    if not isinstance(policy['subject_sha256'], str) or not re.fullmatch('[0-9a-f]{64}', policy['subject_sha256']):
        raise ValueError('Invalid account policy binding')
    if type(policy['anchor_unix']) is not int or policy['anchor_unix'] < 0:
        raise ValueError('Invalid rotation anchor')
    for key, expected_value in [('interval_min_ms', MIN_INTERVAL_MS), ('interval_max_ms', MAX_INTERVAL_MS)]:
        if type(policy[key]) is not int or policy[key] != expected_value:
            raise ValueError('Rotation interval differs from approved 3 to 7537 seconds')
    if policy['order'] != ORDER or policy['skip_unavailable'] is not False:
        raise ValueError('Rotation order or skip behavior differs from approval')
    if type(policy['bandwidth_bps']) is not int or policy['bandwidth_bps'] != LIMIT_BPS:
        raise ValueError('Bandwidth differs from approved 2 Mbps')
    return policy


def for_account(config, meta, uid):
    if not re.fullmatch(r'开发专用-(?:00[1-9]|01[0-6])', meta.get('name', '')):
        return None
    settings = config.get('development_rotation', {})
    if settings.get('enabled') is not True:
        return None
    if not isinstance(uid, str) or not uid:
        raise ValueError('Missing account identity')
    return validate({'schema': 6, 'subject_sha256': hashlib.sha256(uid.lower().encode()).hexdigest(),
                     'anchor_unix': settings.get('anchor_unix'),
                     'interval_min_ms': MIN_INTERVAL_MS, 'interval_max_ms': MAX_INTERVAL_MS,
                     'order': list(ORDER), 'skip_unavailable': False, 'bandwidth_bps': LIMIT_BPS})


@lru_cache(maxsize=16384)
def _duration_ms(subject, anchor, index):
    width = MAX_INTERVAL_MS - MIN_INTERVAL_MS + 1
    # Rejection sampling avoids modulo bias, including both interval endpoints.
    ceiling = (1 << 256) - ((1 << 256) % width)
    attempt = 0
    while True:
        raw = f'panai-rotation-v6:{subject}:{anchor}:{index}:{attempt}'.encode()
        number = int.from_bytes(hashlib.sha256(raw).digest(), 'big')
        if number < ceiling:
            return MIN_INTERVAL_MS + number % width
        attempt += 1


def interval_ms(policy, index):
    """Length of stop `index`, counted from the anchor."""
    validate(policy)
    if type(index) is not int or index < 0:
        raise ValueError('Invalid rotation stop')
    return _duration_ms(policy['subject_sha256'], policy['anchor_unix'], index)


# (subject, anchor) -> end of every stop computed so far, in milliseconds after the anchor.
# Only a speed-up: the list is a pure function of its key and is rebuilt after a restart.
_ENDS = {}


def _stop_and_end(policy, now):
    """(node, end_ms): the stop in force and when it ends. node is None before the anchor."""
    validate(policy)
    elapsed_ms = round((now - policy['anchor_unix']) * 1000)
    if elapsed_ms < 0:
        return None, 0                                  # the first stop starts at the anchor
    key = (policy['subject_sha256'], policy['anchor_unix'])
    if key not in _ENDS and len(_ENDS) >= 64:
        _ENDS.clear()
    ends = _ENDS.setdefault(key, [])
    while not ends or ends[-1] <= elapsed_ms:
        ends.append((ends[-1] if ends else 0) + _duration_ms(key[0], key[1], len(ends)))
    index = bisect.bisect_right(ends, elapsed_ms)
    return ORDER[index % len(ORDER)], ends[index]


def target_at(policy, now):
    """Node the account must exit from now, or None before the anchor: exit where the client connected."""
    return _stop_and_end(policy, now)[0]


def next_boundary(policy, now):
    return policy['anchor_unix'] + _stop_and_end(policy, now)[1] / 1000
