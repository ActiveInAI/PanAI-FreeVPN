#!/usr/bin/env python3
"""Receive only verified state; never extract code, nginx config or credentials."""
import importlib.util
import json
import os
from pathlib import Path
import re
import tempfile
import fcntl
from contextlib import contextmanager

CONTROL = Path(__file__).with_name('panel-ha-control.py')
spec=importlib.util.spec_from_file_location('ha_control_receiver',CONTROL)
ha=importlib.util.module_from_spec(spec);spec.loader.exec_module(ha)


class Receiver:
    def __init__(self, control, peer_proof):
        self.control=control
        self.peer_proof=peer_proof  # Authenticated live peer RPC, never bundle-supplied proof.

    @contextmanager
    def operation_lock(self):
        fd=os.open(self.control.root/'operation.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'a') as lock:
            info=os.fstat(lock.fileno())
            if info.st_uid!=os.getuid() or info.st_mode&0o077:raise RuntimeError('unsafe operation lock')
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            yield

    def fresh_proof(self, operation):
        proof=self.peer_proof(operation)
        if not (proof.get('operation_id')==operation and proof.get('fence_operation_id')==operation
                and proof.get('fence_phase')=='writers_stopped'
                and proof.get('writer_policy_verified') is True
                and proof.get('safe_to_takeover') is True):
            raise RuntimeError('current peer stop proof missing')

    def prepare(self, raw, operation, expected):
        with self.operation_lock():return self._prepare(raw,operation,expected)

    def _prepare(self, raw, operation, expected):
        if not re.fullmatch('[0-9a-f]{32}',operation):raise RuntimeError('invalid transaction')
        value=ha.verify_snapshot(raw,operation,expected)
        self.fresh_proof(operation)
        directory=self.control.root/'operations'/operation/'receive'
        directory.mkdir(parents=True,mode=0o700,exist_ok=True)
        journal=directory/'journal.json'
        if journal.exists():raise RuntimeError('receive attempt exists; reconcile instead of replay')
        descriptor,name=tempfile.mkstemp(dir=directory)
        with os.fdopen(descriptor,'wb') as output:
            output.write(raw);output.flush();os.fsync(output.fileno())
        os.replace(name,directory/'bundle.json')
        ha.atomic(journal,{'operation_id':operation,'phase':'prepared','snapshot_sha256':expected,
                           'actor_uid':os.getuid()})
        return directory

    def apply(self, operation):
        with self.operation_lock():return self._apply(operation)

    def _apply(self, operation):
        directory=self.control.root/'operations'/operation/'receive'
        journal=json.loads(ha.protected(directory/'journal.json'))
        if journal['phase']!='prepared':raise RuntimeError('prior import outcome needs reconciliation')
        raw=ha.protected(directory/'bundle.json')
        value=ha.verify_snapshot(raw,operation,journal['snapshot_sha256'])
        self.fresh_proof(operation)
        if not self.control.status(operation)['safe_to_takeover']:
            raise RuntimeError('receiver must also be verified stopped')
        with self.control.exclusive(__import__('time').monotonic()+5):
            journal=json.loads(ha.protected(directory/'journal.json'))
            if journal['phase']!='prepared':raise RuntimeError('prior import outcome needs reconciliation')
            raw=ha.protected(directory/'bundle.json')
            value=ha.verify_snapshot(raw,operation,journal['snapshot_sha256'])
            if not self.control.status(operation)['safe_to_takeover']:
                raise RuntimeError('receiver stop proof changed while waiting')
            self.fresh_proof(operation)
            marker=self.control.marker()
            if marker.get('snapshot_sha256'):raise RuntimeError('old local snapshot must be reconciled first')
            ha.atomic(self.control.fence,dict(marker,phase='import_pending'))
            backup={}
            for name in ha.STATE_FILES:
                path=self.control.data/name
                backup[name]={'present':path.exists(),'value':json.loads(ha.state_record(path)) if path.exists() else None}
            ha.atomic(directory/'state.before.json',backup)
            ha.atomic(directory/'journal.json',dict(journal,phase='import_pending'))
            for name,record in value['records'].items():
                ha.atomic(self.control.data/name,record)
            for name in value['absent_files']:
                path=self.control.data/name
                if os.path.lexists(path):
                    if path.is_symlink() or not path.is_file():raise RuntimeError('unsafe stale state')
                    path.unlink()
            for name,record in value['records'].items():
                if json.loads(ha.state_record(self.control.data/name))!=record:
                    raise RuntimeError('receiver state readback mismatch')
            if any(os.path.lexists(self.control.data/name) for name in value['absent_files']):
                raise RuntimeError('stale optional state remains')
            if self.control.verified_policy()!=marker['policy_sha256']:
                raise RuntimeError('receiver policy changed; import remains fenced')
            self.fresh_proof(operation)
            ha.atomic(directory/'journal.json',dict(journal,phase='imported',files=len(value['records'])))
            ha.atomic(self.control.fence,marker)
        return {'operation_id':operation,'phase':'imported','files':len(value['records']),
                'API_started':False,'code_configuration_modified':False}
