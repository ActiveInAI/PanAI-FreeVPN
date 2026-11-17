# SPDX-License-Identifier: AGPL-3.0-or-later
"""Account-bound millisecond rotation. No logging or network effects.

Per-account pseudorandom intervals are reproducible after restart without writing
an activity history. This schedule randomness is not a cryptographic credential.
"""
import hashlib
from functools import lru_cache
import re

ORDER = ['USA-LAX-A1', 'NZL-AKL-A1', 'USA-IAD-A1']
MIN_INTERVAL_MS = 13 * 60 * 1000
MAX_INTERVAL_MS = 37 * 60 * 1000
LIMIT_BPS = 10_000_000


def validate(policy):
    expected = {'schema', 'subject_sha256', 'anchor_unix', 'interval_min_ms', 'interval_max_ms', 'order', 'skip_unavailable', 'bandwidth_bps'}
    if not isinstance(policy, dict) or set(policy) != expected:
        raise ValueError('Unrecognized development rotation policy')
    if type(policy['schema']) is not int or policy['schema'] != 2:
        raise ValueError('Unsupported rotation policy schema')
    if not isinstance(policy['subject_sha256'], str) or not re.fullmatch('[0-9a-f]{64}', policy['subject_sha256']):
        raise ValueError('Invalid account policy binding')
    if type(policy['anchor_unix']) is not int or policy['anchor_unix'] < 0:
        raise ValueError('Invalid rotation anchor')
    for key, expected_value in [('interval_min_ms', MIN_INTERVAL_MS), ('interval_max_ms', MAX_INTERVAL_MS)]:
        if type(policy[key]) is not int or policy[key] != expected_value:
            raise ValueError('Rotation interval differs from approved 13 to 37 minutes')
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
    return validate({'schema': 2, 'subject_sha256': hashlib.sha256(uid.lower().encode()).hexdigest(),
                     'anchor_unix': settings.get('anchor_unix'),
                     'interval_min_ms': MIN_INTERVAL_MS, 'interval_max_ms': MAX_INTERVAL_MS,
                     'order': list(ORDER), 'skip_unavailable': False, 'bandwidth_bps': LIMIT_BPS})


@lru_cache(maxsize=16384)
def _duration_ms(subject, anchor, slot):
    width = MAX_INTERVAL_MS - MIN_INTERVAL_MS + 1
    # Rejection sampling avoids modulo bias, including both interval endpoints.
    ceiling = (1 << 256) - ((1 << 256) % width)
    attempt = 0
    while True:
        raw = f'panai-rotation-v2:{subject}:{anchor}:{slot}:{attempt}'.encode()
        number = int.from_bytes(hashlib.sha256(raw).digest(), 'big')
        if number < ceiling:
            return MIN_INTERVAL_MS + number % width
        attempt += 1


def interval_ms(policy, slot):
    validate(policy)
    if type(slot) is not int or slot < 0:
        raise ValueError('Invalid rotation slot')
    return _duration_ms(policy['subject_sha256'], policy['anchor_unix'], slot)


def _slot_and_end(policy, now):
    validate(policy)
    elapsed_ms = round((now - policy['anchor_unix']) * 1000)
    if elapsed_ms < 0:
        return None, 0
    end = 0
    for slot in range(1_000_000):
        end += _duration_ms(policy['subject_sha256'], policy['anchor_unix'], slot)
        if elapsed_ms < end:
            return slot, end
    raise ValueError('Rotation anchor is too old; refresh the account policy')


def target_at(policy, now):
    slot, _ = _slot_and_end(policy, now)
    return None if slot is None else ORDER[slot % len(ORDER)]


def next_boundary(policy, now):
    _, end = _slot_and_end(policy, now)
    return policy['anchor_unix'] + end / 1000
