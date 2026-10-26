#!/usr/bin/env python3
"""Explicit operator recovery: tombstone one uncommitted patch, never erase evidence.

Runs on the independent authority through its existing administrator channel.
It does not introduce automatic cancellation or expand the writer RPC surface.
"""
import importlib.util
import json
import os
from pathlib import Path
import sys

spec = importlib.util.spec_from_file_location('authority_cancel', Path(__file__).with_name('panel-ha-authority.py'))
a = importlib.util.module_from_spec(spec)
spec.loader.exec_module(a)


def cancel(store, pending, *, expected_base_sha256):
    required = {'operation_id', 'epoch', 'revision', 'patch_sha256', 'snapshot_sha256', 'patch'}
    if not isinstance(pending, dict) or set(pending) != required:
        raise RuntimeError('pending envelope not verified')
    operation = pending['operation_id']
    a.operation_id(operation)
    a.integer(pending['epoch'], 1)
    a.integer(pending['revision'])
    patch = a.encoded(pending['patch'])
    changes = a.verify_patch(patch, operation, pending['patch_sha256'])
    # This recovery is limited to a stale throttle policy, not arbitrary business writes.
    if set(changes) != {'ip-throttle.json'}:
        raise RuntimeError('pending recovery scope is not the reviewed throttle update')
    request_sha = a.ha.digest(a.encoded(['LAX', pending['epoch'], pending['revision'],
                                      pending['patch_sha256'], pending['snapshot_sha256']]))
    with store.transaction() as db:
        previous = store._receipt(db, operation, 'cancelled_commit_patch', request_sha)
        if previous is not None:
            if previous['sha256'] != expected_base_sha256:
                raise RuntimeError('existing cancellation checkpoint mismatch')
            return dict(previous, historical_receipt=True)
        row = store._row(db)
        if (row['holder'] != 'LAX' or row['phase'] != 'active'
                or row['epoch'] != pending['epoch'] or row['revision'] != pending['revision']
                or row['sha256'] != expected_base_sha256):
            raise RuntimeError('authority checkpoint changed; cancellation refused')
        raw = bytes(row['raw'])
        before = a.ha.verify_snapshot(raw, json.loads(raw)['operation_id'], row['sha256'])
        calculated = a.apply_patch_value(before, changes, operation)
        if a.ha.digest(calculated) != pending['snapshot_sha256']:
            raise RuntimeError('original pending result digest mismatch')
        receipt = dict(store._metadata(row), resolution='cancelled_uncommitted',
                       operation_id=operation, payload_sha256=pending['patch_sha256'],
                       rejected_snapshot_sha256=pending['snapshot_sha256'],
                       request_sha256=request_sha, historical_receipt=False)
        # The same operation ID is now occupied. commit_patch's existing _receipt
        # check rejects any delayed commit under this ID before changing authority.
        store._remember(db, operation, 'cancelled_commit_patch', request_sha, receipt)
    return receipt


if __name__ == '__main__':
    if os.getuid() != 0:
        raise SystemExit('root operator required')
    value = json.loads(sys.stdin.buffer.read(1024 * 1024 + 1))
    if set(value) != {'pending', 'expected_base_sha256'}:
        raise SystemExit('invalid recovery input')
    store = a.Authority('/var/lib/panai-panel-authority')
    result = cancel(store, value['pending'], expected_base_sha256=value['expected_base_sha256'])
    print(json.dumps(result, sort_keys=True))
