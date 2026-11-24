#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Authenticated authority client. Unknown write outcomes are never retried."""
import importlib.util
import hashlib
import io
import json
import os
from pathlib import Path
import re
import selectors
import stat
import subprocess
import tempfile
import time
import uuid

spec = importlib.util.spec_from_file_location('authority_rpc_client', Path(__file__).with_name('panel-ha-rpc.py'))
rpc = importlib.util.module_from_spec(spec);spec.loader.exec_module(rpc)


class UnknownOutcome(RuntimeError):
    pass


MAX_REPLY = rpc.MAX_HEADER + rpc.MAX_PAYLOAD


def bounded_run(command, *, input, capture_output, timeout):
    """Bound stdout while receiving; discard stderr rather than logging peer data."""
    if not capture_output or len(input) > MAX_REPLY:raise RuntimeError('invalid bounded RPC input')
    with tempfile.TemporaryFile() as source:
        source.write(input);source.seek(0)
        process = subprocess.Popen(command, stdin=source, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        deadline = time.monotonic() + timeout
        output = [];size = 0
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(process.stdout, selectors.EVENT_READ)
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:raise subprocess.TimeoutExpired(command, timeout)
                    events = selector.select(remaining)
                    if not events:raise subprocess.TimeoutExpired(command, timeout)
                    data = os.read(process.stdout.fileno(), min(65536, MAX_REPLY - size + 1))
                    if not data:break
                    size += len(data)
                    if size > MAX_REPLY:raise UnknownOutcome('authority reply exceeds bound; no retry')
                    output.append(data)
            code = process.wait(timeout=max(0.001, deadline - time.monotonic()))
            return subprocess.CompletedProcess(command, code, b''.join(output), b'')
        finally:
            try:
                if process.poll() is None:
                    process.kill();process.wait(timeout=5)
            finally:process.stdout.close()


def protected_file(path, private=True):
    if not isinstance(path, str) or not Path(path).is_absolute():
        raise RuntimeError('absolute authority credential reference required')
    p = Path(path);info = p.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
            or info.st_mode & (0o077 if private else 0o022) or p.resolve() != p):
        raise RuntimeError('unsafe authority client reference')
    return p


class Client:
    def __init__(self, config_path='/etc/panai-panel/ha-authority-client.json', runner=bounded_run):
        self.runner = runner
        p = protected_file(str(config_path))
        value = json.loads(p.read_bytes(), object_pairs_hook=rpc.unique_object)
        if not isinstance(value, dict) or set(value) != {'schema', 'host', 'caller', 'ssh_key', 'known_hosts'}:
            raise RuntimeError('authority client configuration structure invalid')
        if type(value['schema']) is not int or value['schema'] != 1:
            raise RuntimeError('independent authority target not verified')
        rpc.independent_address(value['host'])
        if value['caller'] not in rpc.CALLERS:raise RuntimeError('unknown authority transport identity')
        self.caller = value['caller']
        key = protected_file(value['ssh_key']);known = protected_file(value['known_hosts'], private=False)
        parent=p.parent.lstat()
        if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid!=os.getuid()
                or parent.st_mode&0o077):
            raise RuntimeError('authority socket parent must be owner-only')
        directory=p.parent/'.ha-authority-ssh'
        try:directory.mkdir(mode=0o700)
        except FileExistsError:pass
        info=directory.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.getuid()
                or info.st_mode&0o077 or directory.resolve()!=directory):
            raise RuntimeError('unsafe authority multiplex socket directory')
        identity=hashlib.sha256(b'compressed-v1\0'+p.read_bytes()+key.read_bytes()+known.read_bytes()).hexdigest()[:24]
        control=str(directory/('rpc-'+identity))
        if len(os.fsencode(control))>100:raise RuntimeError('authority socket path too long')
        self.command = ['ssh', '-C', '-F', '/dev/null', '-i', str(key), '-o', 'IdentitiesOnly=yes',
                        '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes',
                        '-o', 'GlobalKnownHostsFile=/dev/null', '-o', 'VerifyHostKeyDNS=no',
                        '-o', 'UserKnownHostsFile=' + str(known), '-o', 'ConnectTimeout=6',
                        '-o', 'ServerAliveInterval=5', '-o', 'ServerAliveCountMax=2',
                        '-o', 'ControlMaster=auto', '-o', 'ControlPersist=60',
                        '-o', 'ControlPath='+control,
                        'root@' + value['host'], rpc.COMMAND]

    def resolve_commit(self, operation, epoch, revision, expected):
        """Confirm only the exact past request; this never grants current write rights."""
        rpc.authority.operation_id(operation)
        rpc.authority.integer(epoch, 1);rpc.authority.integer(revision)
        if not isinstance(expected, str) or not re.fullmatch('[0-9a-f]{64}', expected):
            raise RuntimeError('original commit digest required for reconciliation')
        receipt, _ = self.request('receipt', commit_operation_id=operation)
        if (receipt['epoch'] != epoch or receipt['revision'] != revision + 1
                or receipt['sha256'] != expected or receipt['phase'] != 'active'):
            raise UnknownOutcome('historical receipt does not match original pending commit')
        return receipt

    def resolve_patch(self, operation, epoch, revision, expected_patch, expected_state):
        receipt=self.resolve_commit(operation,epoch,revision,expected_state)
        if receipt.get('request_kind')!='commit_patch' or receipt.get('payload_sha256')!=expected_patch:
            raise UnknownOutcome('historical patch receipt does not match original pending operation')
        return receipt

    def request(self, action, operation=None, raw=b'', **fields):
        if action not in ('status', 'snapshot', 'node_intents', 'checkpoint_receipt', 'handover_checkpoint', 'commit', 'commit_patch', 'receipt'):
            raise RuntimeError('client RPC action not permitted')
        if self.caller not in ('LAX','IAD') and action not in ('status','snapshot','node_intents','checkpoint_receipt','handover_checkpoint'):
            raise RuntimeError('observer transport cannot mutate authority')
        if action == 'receipt':
            if set(fields) != {'commit_operation_id'} or raw:raise RuntimeError('unexpected receipt query fields')
            rpc.authority.operation_id(fields['commit_operation_id'])
        elif action=='checkpoint_receipt':
            if set(fields)!={'checkpoint_operation_id'} or raw:raise RuntimeError('invalid checkpoint receipt fields')
            rpc.authority.operation_id(fields['checkpoint_operation_id'])
        elif action=='handover_checkpoint':
            if set(fields)!={'handover_operation_id'} or raw:raise RuntimeError('invalid frozen checkpoint fields')
            rpc.authority.operation_id(fields['handover_operation_id'])
        elif action not in ('commit','commit_patch') and (fields or raw):raise RuntimeError('unexpected read fields')
        request_id = operation if operation is not None else uuid.uuid4().hex
        if action in ('commit','commit_patch'):
            required={'epoch','revision','snapshot_sha256'}|({'patch_sha256'} if action=='commit_patch' else set())
            if set(fields) != required:
                raise RuntimeError('invalid commit fields')
            rpc.authority.integer(fields['epoch'], 1);rpc.authority.integer(fields['revision'])
            if action=='commit':rpc.authority.ha.verify_snapshot(raw, request_id, fields['snapshot_sha256'])
            else:rpc.authority.verify_patch(raw,request_id,fields['patch_sha256'])
        header = dict(fields, request_id=request_id, action=action)
        if action in ('commit','commit_patch'):header['operation_id'] = request_id
        outgoing = io.BytesIO();rpc.write_frame(outgoing, header, raw)
        try:
            result = self.runner(self.command, input=outgoing.getvalue(), capture_output=True, timeout=55)
            if result.returncode != 0:raise UnknownOutcome('authority RPC not confirmed; no retry')
            response, payload = rpc.read_frame(io.BytesIO(result.stdout))
            if (set(response) != {'schema', 'request_id', 'payload_bytes', 'ok', 'result'}
                    or response['request_id'] != request_id or response['ok'] is not True
                    or not isinstance(response['result'], dict)):
                raise UnknownOutcome('authority response identity not verified; no retry')
            if action not in ('snapshot','node_intents','handover_checkpoint') and payload:
                raise UnknownOutcome('unexpected authority response data; no retry')
            metadata = response['result']
            rpc.authority.host(metadata.get('holder'))
            rpc.authority.integer(metadata.get('epoch'), 1);rpc.authority.integer(metadata.get('revision'))
            if (metadata.get('phase') not in ('active', 'fencing_pending')
                    or not isinstance(metadata.get('sha256'), str)
                    or not re.fullmatch('[0-9a-f]{64}', metadata['sha256'])):
                raise UnknownOutcome('authority metadata not verified; no retry')
            if action in ('commit','commit_patch') and (metadata['holder'] != self.caller or metadata['epoch'] != fields['epoch']
                    or metadata['revision'] != fields['revision'] + 1 or metadata['sha256'] != fields['snapshot_sha256']
                    or metadata['phase'] != 'active' or type(metadata.get('historical_receipt')) is not bool):
                raise UnknownOutcome('commit receipt does not match request; no retry')
            if action=='commit_patch' and (metadata.get('request_kind')!='commit_patch'
                    or metadata.get('payload_sha256')!=fields['patch_sha256']):
                raise UnknownOutcome('patch receipt does not match request; no retry')
            if action=='handover_checkpoint':
                rpc.authority.verify_transfer(payload,fields['handover_operation_id'],metadata)
                rpc.authority.host(metadata.get('destination'))
                if metadata['destination']==metadata['holder']:raise UnknownOutcome('frozen destination matches predecessor')
            if action=='node_intents':
                if rpc.authority.ha.digest(payload)!=metadata.get('payload_sha256'):
                    raise UnknownOutcome('node intent payload digest mismatch')
                view=json.loads(payload)
                if (not isinstance(view,dict) or set(view)!={'schema','record_name','record_present','record'}
                        or view['schema']!=1 or view['record_name']!='ha-effects.json' or type(view['record_present']) is not bool
                        or not isinstance(view['record'],dict)):
                    raise UnknownOutcome('node intent view structure invalid')
            if action == 'receipt' and (metadata['holder'] != self.caller
                    or metadata.get('historical_receipt') is not True
                    or metadata.get('commit_operation_id') != fields['commit_operation_id']):
                raise UnknownOutcome('historical receipt identity not verified; no retry')
            if action=='checkpoint_receipt' and (metadata.get('checkpoint_operation_id')!=fields['checkpoint_operation_id'] or metadata.get('historical_receipt') is not True):
                raise UnknownOutcome('historical checkpoint identity mismatch')
            if action in ('snapshot','checkpoint_receipt'):
                rpc.authority.operation_id(metadata.get('checkpoint_operation_id'))
                rpc.authority.integer(metadata.get('covered_sequence'))
            if action == 'snapshot' and rpc.authority.ha.digest(payload) != response['result'].get('sha256'):
                raise UnknownOutcome('authority snapshot digest not verified; no retry')
            if action == 'snapshot':
                value = json.loads(payload)
                if not isinstance(value, dict):raise UnknownOutcome('snapshot structure invalid; no retry')
                rpc.authority.operation_id(value.get('operation_id'))
                rpc.authority.ha.verify_snapshot(payload, value['operation_id'], metadata['sha256'])
            return response['result'], payload
        except UnknownOutcome:raise
        except Exception:
            raise UnknownOutcome('authority RPC outcome unknown; reconcile operation before retry') from None
