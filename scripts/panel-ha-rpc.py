#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Bounded stdin RPC for an SSH forced command; no network listener or shell exec."""
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import sys

spec = importlib.util.spec_from_file_location('rpc_authority', Path(__file__).with_name('panel-ha-authority.py'))
authority = importlib.util.module_from_spec(spec);spec.loader.exec_module(authority)
MAX_HEADER = 4096
MAX_PAYLOAD = 256 * 1024 * 1024
CALLERS = {'LAX': '93.179.112.188', 'IAD': '45.11.230.84', 'AKL':'194.5.147.41'}
WRITERS = ('LAX', 'IAD')
COMMAND = 'panai-ha-rpc-v1'


def independent_address(value):
    """No authority host is built in: it must be configured, canonical and neither writer."""
    try:
        if not isinstance(value, str) or str(ipaddress.ip_address(value)) != value:raise ValueError
    except ValueError:
        raise RuntimeError('independent authority target not verified') from None
    if value in [CALLERS[writer] for writer in WRITERS]:
        raise RuntimeError('independent authority target not verified')
    return value


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:raise RuntimeError('duplicate frame key')
        result[key] = value
    return result


def read_frame(stream):
    line = stream.readline(MAX_HEADER + 1)
    if len(line) > MAX_HEADER or not line.endswith(b'\n'):
        raise RuntimeError('invalid RPC frame header')
    value = json.loads(line, object_pairs_hook=unique_object)
    if not isinstance(value, dict) or type(value.get('schema')) is not int or value['schema'] != 1:
        raise RuntimeError('invalid RPC frame schema')
    authority.operation_id(value.get('request_id'))
    count = value.get('payload_bytes')
    if type(count) is not int or not 0 <= count <= MAX_PAYLOAD:
        raise RuntimeError('RPC payload exceeds bound')
    chunks = [];remaining = count
    while remaining:
        part = stream.read(min(1024 * 1024, remaining))
        if not part:raise RuntimeError('truncated RPC payload')
        chunks.append(part);remaining -= len(part)
    if stream.read(1):raise RuntimeError('trailing RPC payload')
    return value, b''.join(chunks)


def write_frame(stream, header, raw=b''):
    if not isinstance(raw, bytes) or len(raw) > MAX_PAYLOAD:
        raise RuntimeError('invalid outgoing RPC payload')
    value = dict(header, schema=1, payload_bytes=len(raw))
    authority.operation_id(value.get('request_id'))
    data = json.dumps(value, sort_keys=True, allow_nan=False).encode() + b'\n'
    if len(data) > MAX_HEADER:raise RuntimeError('RPC response header exceeds bound')
    stream.write(data);stream.write(raw);stream.flush()


def authenticated_caller(caller, environment, authority=None):
    """caller and authority are pinned in root-owned authorized_keys forced command arguments."""
    authority = independent_address(authority)
    if caller not in CALLERS:raise RuntimeError('unknown authenticated observer')
    if environment.get('SSH_ORIGINAL_COMMAND') != COMMAND:
        raise RuntimeError('forced RPC command identity missing')
    parts = environment.get('SSH_CONNECTION', '').split()
    if len(parts) != 4:raise RuntimeError('authenticated SSH connection metadata missing')
    if str(ipaddress.ip_address(parts[0])) != CALLERS[caller]:
        raise RuntimeError('SSH source does not match pinned caller')
    if any(not part.isdigit() or not 1 <= int(part) <= 65535 for part in (parts[1], parts[3])):
        raise RuntimeError('SSH connection port metadata invalid')
    if str(ipaddress.ip_address(parts[2])) != authority:
        raise RuntimeError('SSH destination is not the canonical authority')
    return caller


def dispatch(store, caller, header, raw, read_only=False):
    if caller not in CALLERS:raise RuntimeError('unknown authenticated caller')
    base = {'schema', 'request_id', 'payload_bytes', 'action'}
    action = header.get('action')
    if action in ('status', 'snapshot'):
        if set(header) != base or raw:raise RuntimeError('unexpected read request fields')
        if action == 'status':return store.status(), b''
        result = store.snapshot();payload = result.pop('raw')
        return result, payload
    if action=='node_intents':
        if set(header)!=base or raw:raise RuntimeError('unexpected node intent view fields')
        result=store.node_intents();payload=result.pop('raw');return result,payload
    if action=='checkpoint_receipt':
        if set(header)!=base|{'checkpoint_operation_id'} or raw:raise RuntimeError('unexpected checkpoint receipt fields')
        return store.checkpoint_receipt(header['checkpoint_operation_id']),b''
    if action=='handover_checkpoint':
        if set(header)!=base|{'handover_operation_id'} or raw:raise RuntimeError('unexpected frozen checkpoint request')
        result=store.handover_snapshot(header['handover_operation_id']);payload=result.pop('raw')
        result.update(phase='fencing_pending',sha256=result['snapshot_sha256'])
        return result,payload
    if read_only or caller not in WRITERS:raise RuntimeError('observer cannot mutate authority')
    if action == 'commit':
        fields = {'epoch', 'revision', 'operation_id', 'snapshot_sha256'}
        if set(header) != base | fields:raise RuntimeError('unexpected commit fields')
        if header['operation_id'] != header['request_id']:
            raise RuntimeError('commit operation and request identities differ')
        result = store.commit(caller, header['epoch'], header['revision'],
                              header['operation_id'], raw, header['snapshot_sha256'])
        return result, b''
    if action == 'receipt':
        if set(header) != base | {'commit_operation_id'} or raw:
            raise RuntimeError('unexpected receipt query fields')
        return store.commit_receipt(caller, header['commit_operation_id']), b''
    if action == 'commit_patch':
        fields={'epoch','revision','operation_id','patch_sha256','snapshot_sha256'}
        if set(header)!=base|fields or header['operation_id']!=header['request_id']:
            raise RuntimeError('invalid state patch request fields')
        return store.commit_patch(caller,header['epoch'],header['revision'],header['operation_id'],raw,
                                  header['patch_sha256'],header['snapshot_sha256']),b''
    # Initialization, fencing, role transfer and arbitrary commands are never client RPC actions.
    raise RuntimeError('RPC action not permitted')


def serve(store, caller, incoming, outgoing, read_only=False):
    header, raw = read_frame(incoming)
    result, payload = dispatch(store, caller, header, raw,read_only=read_only)
    write_frame(outgoing, {'request_id': header['request_id'], 'ok': True, 'result': result}, payload)


def main():
    import argparse
    import signal
    parser = argparse.ArgumentParser();parser.add_argument('--caller', choices=tuple(CALLERS), required=True)
    parser.add_argument('--authority')
    parser.add_argument('--read-only',action='store_true')
    args = parser.parse_args()
    if os.getuid() != 0:raise RuntimeError('root-owned forced command required')
    signal.alarm(45)
    caller = authenticated_caller(args.caller, os.environ, args.authority)
    store = authority.Authority('/var/lib/panai-panel-authority')  # Open only; never initialize on request.
    serve(store, caller, sys.stdin.buffer, sys.stdout.buffer,read_only=args.read_only)


if __name__ == '__main__':
    try:main()
    except Exception:
        # Neither exception text nor request/state data may enter SSH or system logs.
        raise SystemExit('HA RPC refused or incomplete; reconcile operation, no automatic retry')
