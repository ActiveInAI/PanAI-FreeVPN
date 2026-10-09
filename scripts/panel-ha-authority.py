#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Durable single-authority state store, not yet wired to production writers.

No timeout grants write authority. Promotion requires a trusted, read-only fence
verifier supplied by the controller, never a proof supplied in a client request.
The integration must fence node/subscription effects as well as state commits.
"""
from contextlib import contextmanager
import importlib.util
import json
import os
from pathlib import Path
import re
import sqlite3
import stat

spec = importlib.util.spec_from_file_location('authority_control',
                                            Path(__file__).with_name('panel-ha-control.py'))
ha = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ha)


def operation_id(value):
    if not isinstance(value, str) or not re.fullmatch('[0-9a-f]{32}', value):
        raise RuntimeError('invalid operation identifier')


def host(value):
    if value not in ('LAX', 'IAD'):raise RuntimeError('unknown writer identity')


def integer(value, minimum=0):
    if type(value) is not int or value < minimum:raise RuntimeError('invalid authority counter')


def encoded(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, allow_nan=False).encode()


def verify_patch(raw, operation, expected):
    operation_id(operation)
    if not isinstance(raw, bytes) or len(raw)>256*1024*1024 or ha.digest(raw)!=expected:
        raise RuntimeError('state patch digest mismatch')
    value=json.loads(raw)
    if not isinstance(value,dict) or set(value)!={'schema','operation_id','changes'} or type(value['schema']) is not int or value['schema']!=1 or value['operation_id']!=operation:
        raise RuntimeError('state patch identity invalid')
    changes=value['changes']
    if not isinstance(changes,dict) or not changes or not set(changes).issubset(ha.STATE_FILES):
        raise RuntimeError('state patch inventory invalid')
    for name, change in changes.items():
        if not isinstance(change,dict) or type(change.get('present')) is not bool:
            raise RuntimeError('state patch record invalid')
        allowed=[{'base_sha256','present','value'},{'base_sha256','present','operations'}] if change['present'] else [{'base_sha256','present'}]
        if set(change) not in allowed:
            raise RuntimeError('state patch fields invalid')
        if 'operations' in change:
            ops=change['operations']
            if not isinstance(ops,list) or not ops or len(ops)>100000:raise RuntimeError('invalid record operations')
            for op in ops:
                if not isinstance(op,dict) or op.get('op') not in ('set','remove'):
                    raise RuntimeError('invalid record operation')
                if set(op)!=({'op','path','value'} if op['op']=='set' else {'op','path'}):
                    raise RuntimeError('invalid record operation fields')
                path=op['path']
                if not isinstance(path,list) or len(path)>32 or any(not isinstance(x,str) for x in path):
                    raise RuntimeError('invalid record operation path')
                if op['op']=='remove' and not path:raise RuntimeError('record root cannot be removed')
        base=change['base_sha256']
        if base is not None and (not isinstance(base,str) or not re.fullmatch('[0-9a-f]{64}',base)):
            raise RuntimeError('state patch base digest invalid')
        if not change['present'] and name in ha.STATE_FILES[:4]:
            raise RuntimeError('mandatory state cannot be removed')
    encoded(value)  # Reject non-finite values before starting a database transaction.
    return changes


def apply_patch_value(value, changes, operation):
    # Source snapshot has already been validated by the caller; never mutate it in place.
    value=json.loads(encoded(value))
    changes=json.loads(encoded(changes))
    for name, change in changes.items():
        if value['manifest'].get(name)!=change['base_sha256']:
            raise RuntimeError('state patch base record changed')
        if change['present']:
            if 'operations' in change:
                if name not in value['records']:raise RuntimeError('record operations require a base record')
                record=value['records'][name]
                for op in change['operations']:
                    path=op['path']
                    if not path:record=op['value'];continue
                    parent=record
                    for key in path[:-1]:
                        if not isinstance(parent,dict) or key not in parent:raise RuntimeError('record path base mismatch')
                        parent=parent[key]
                    if not isinstance(parent,dict):raise RuntimeError('record path does not address an object')
                    if op['op']=='set':parent[path[-1]]=op['value']
                    elif path[-1] in parent:parent.pop(path[-1])
                    else:raise RuntimeError('record removal base mismatch')
                value['records'][name]=record
            else:value['records'][name]=change['value']
            value['manifest'][name]=ha.digest(encoded(value['records'][name]))
        else:
            value['records'].pop(name,None);value['manifest'].pop(name,None)
    value['operation_id']=operation
    value['absent_files']=sorted(set(ha.STATE_FILES)-set(value['records']))
    raw=encoded(value);ha.verify_snapshot(raw,operation,ha.digest(raw))
    return raw


def verify_transfer(raw, operation, trusted_receipt):
    """Receipt must come from the authenticated authority, not from the bundle."""
    operation_id(operation)
    if not isinstance(trusted_receipt, dict) or trusted_receipt.get('operation_id') != operation:
        raise RuntimeError('trusted transfer receipt identity mismatch')
    checkpoint = {key: trusted_receipt.get(key) for key in
                  ('holder', 'epoch', 'revision', 'commit_operation_id', 'commit_sha256')}
    host(checkpoint['holder']);integer(checkpoint['epoch'], 1);integer(checkpoint['revision'])
    operation_id(checkpoint['commit_operation_id'])
    for value in (checkpoint['commit_sha256'], trusted_receipt.get('snapshot_sha256')):
        if not isinstance(value, str) or not re.fullmatch('[0-9a-f]{64}', value):
            raise RuntimeError('trusted transfer digest missing')
    value = ha.verify_snapshot(raw, operation, trusted_receipt['snapshot_sha256'])
    if value.get('authority_checkpoint') != checkpoint:
        raise RuntimeError('snapshot checkpoint does not match trusted authority receipt')
    return value


class Authority:
    def __init__(self, directory, *, create=False):
        self.directory = Path(directory).absolute()
        info = self.directory.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid()
                or info.st_mode & 0o077 or self.directory.resolve() != self.directory):
            raise RuntimeError('unsafe authority directory')
        self.path = self.directory / 'authority.sqlite3'
        marker = self.directory / 'INITIALIZED'
        if create:
            # Creation is an explicit administrative action, never a recovery fallback.
            if os.path.lexists(marker) or os.path.lexists(self.path):
                raise RuntimeError('authority directory already used; reconcile, never reinitialize')
            fd = os.open(marker, os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_WRONLY, 0o600)
            with os.fdopen(fd, 'wb') as output:
                output.write(b'authority initialization attempted\n');output.flush();os.fsync(output.fileno())
            self._sync_directory()
            fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_WRONLY, 0o600)
            os.close(fd)
        else:
            self._check_file(marker)
            self._check_file(self.path)
        with self._connection() as db:
            if create:
                db.execute('BEGIN IMMEDIATE')
                db.execute('CREATE TABLE authority (id INTEGER PRIMARY KEY CHECK(id=1), '
                           'holder TEXT NOT NULL, epoch INTEGER NOT NULL, revision INTEGER NOT NULL, '
                           'phase TEXT NOT NULL, operation TEXT, destination TEXT, '
                           'raw BLOB NOT NULL, sha256 TEXT NOT NULL)')
                db.execute('CREATE TABLE operations (operation TEXT PRIMARY KEY, kind TEXT NOT NULL, '
                           'request_sha TEXT NOT NULL, receipt BLOB NOT NULL)')
                db.execute('PRAGMA user_version=1');db.commit()
                self._sync_directory()
            elif db.execute('PRAGMA user_version').fetchone()[0] != 1:
                raise RuntimeError('unknown or incomplete authority schema')

    @staticmethod
    def _check_file(path):
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise RuntimeError('unsafe authority state file')

    def _sync_directory(self):
        descriptor = os.open(self.directory, os.O_DIRECTORY | os.O_NOFOLLOW)
        try:os.fsync(descriptor)
        finally:os.close(descriptor)

    @contextmanager
    def _connection(self):
        self._check_file(self.path)
        for suffix in ('-journal', '-wal', '-shm'):
            path = Path(str(self.path) + suffix)
            if os.path.lexists(path):self._check_file(path)
        db = sqlite3.connect(self.path.as_uri() + '?mode=rw', uri=True,
                             timeout=5, isolation_level=None)
        try:
            db.row_factory = sqlite3.Row
            db.execute('PRAGMA trusted_schema=OFF')
            if db.execute('PRAGMA journal_mode=DELETE').fetchone()[0] != 'delete':
                raise RuntimeError('authority journal mode not verified')
            db.execute('PRAGMA synchronous=FULL')
            if db.execute('PRAGMA synchronous').fetchone()[0] != 2:
                raise RuntimeError('authority durability not verified')
            yield db
        finally:db.close()

    @contextmanager
    def transaction(self):
        with self._connection() as db:
            db.execute('BEGIN IMMEDIATE')
            try:
                yield db
                db.commit()
            except BaseException:
                db.rollback();raise

    @staticmethod
    def _row(db):
        row = db.execute('SELECT * FROM authority WHERE id=1').fetchone()
        if row is None:raise RuntimeError('authority has not been explicitly initialized')
        return row

    @staticmethod
    def _metadata(row):
        return dict({key: row[key] for key in ('holder', 'epoch', 'revision', 'phase', 'sha256')},
                    actor_uid=os.getuid())

    @staticmethod
    def checkpoint_metadata(row):
        value=json.loads(row['raw']);sequence=value['records'].get('ha-effects.json',{}).get('next_sequence',1)
        if type(sequence) is not int or sequence<1:raise RuntimeError('committed intent sequence invalid')
        return dict(Authority._metadata(row),checkpoint_operation_id=value['operation_id'],covered_sequence=sequence-1)

    @staticmethod
    def _receipt(db, operation, kind, request_sha):
        row = db.execute('SELECT * FROM operations WHERE operation=?', (operation,)).fetchone()
        if row is None:return None
        if row['kind'] != kind or row['request_sha'] != request_sha:
            raise RuntimeError('operation identifier reused for a different request')
        return json.loads(row['receipt'])

    @staticmethod
    def _remember(db, operation, kind, request_sha, receipt):
        db.execute('INSERT INTO operations VALUES (?,?,?,?)',
                   (operation, kind, request_sha, encoded(receipt)))

    @staticmethod
    def _payload(operation, raw, expected):
        operation_id(operation)
        if not isinstance(raw, bytes):raise RuntimeError('state payload must be bytes')
        ha.verify_snapshot(raw, operation, expected)

    def bootstrap(self, holder, operation, raw):
        host(holder);self._payload(operation, raw, ha.digest(raw))
        with self.transaction() as db:
            if db.execute('SELECT 1 FROM authority').fetchone():
                raise RuntimeError('authority already initialized; never overwrite it')
            db.execute('INSERT INTO authority VALUES (1,?,1,0,\'active\',NULL,NULL,?,?)',
                       (holder, raw, ha.digest(raw)))
            receipt = self.checkpoint_metadata(self._row(db))
            self._remember(db, operation, 'bootstrap', ha.digest(raw), receipt)
        return receipt

    def status(self):
        with self._connection() as db:
            row=db.execute('SELECT holder,epoch,revision,phase,sha256 FROM authority WHERE id=1').fetchone()
            if row is None:raise RuntimeError('authority has not been explicitly initialized')
            return self._metadata(row)

    def commit_receipt(self, holder, operation):
        """Read a past commit without attempting that write again."""
        host(holder);operation_id(operation)
        with self._connection() as db:
            row = db.execute('SELECT kind,receipt FROM operations WHERE operation=?', (operation,)).fetchone()
            if row is None or row['kind'] not in ('commit','commit_patch'):raise RuntimeError('confirmed commit receipt not found')
            receipt = json.loads(row['receipt'])
            if receipt['holder'] != holder:raise RuntimeError('commit receipt caller mismatch')
            return dict(receipt, historical_receipt=True, commit_operation_id=operation)

    def snapshot(self):
        with self._connection() as db:
            row = self._row(db)
            raw = bytes(row['raw'])
            if ha.digest(raw) != row['sha256']:raise RuntimeError('stored state digest mismatch')
            return dict(self.checkpoint_metadata(row), raw=raw)

    def checkpoint_receipt(self,operation):
        operation_id(operation)
        with self._connection() as db:
            row=db.execute('SELECT kind,receipt FROM operations WHERE operation=?',(operation,)).fetchone()
            if row is None or row['kind'] not in ('bootstrap','commit','commit_patch'):raise RuntimeError('committed checkpoint receipt missing')
            value=json.loads(row['receipt'])
            if value.get('checkpoint_operation_id')!=operation:raise RuntimeError('checkpoint receipt version not bound')
            return dict(value,historical_receipt=True)

    def node_intents(self):
        """Read only the small intent record, never retransmit the full ledger."""
        with self._connection() as db:
            row=self._row(db);raw=bytes(row['raw'])
            if ha.digest(raw)!=row['sha256']:raise RuntimeError('stored state digest mismatch')
            value=json.loads(raw);name='ha-effects.json';present=name in value['records']
            record=value['records'].get(name,{'next_sequence':1,'intents':{}})
            payload=encoded({'schema':1,'record_name':name,'record_present':present,'record':record})
            return dict(self._metadata(row),payload_sha256=ha.digest(payload),raw=payload)

    def commit(self, holder, epoch, revision, operation, raw, expected):
        host(holder);integer(epoch, 1);integer(revision);self._payload(operation, raw, expected)
        request_sha = ha.digest(encoded([holder, epoch, revision, expected]))
        with self.transaction() as db:
            previous = self._receipt(db, operation, 'commit', request_sha)
            if previous is not None:return dict(previous, historical_receipt=True)
            row = self._row(db)
            if (row['phase'] != 'active' or row['holder'] != holder
                    or row['epoch'] != epoch or row['revision'] != revision):
                raise RuntimeError('stale writer, revision or pending handover')
            if ha.digest(bytes(row['raw'])) != row['sha256']:
                raise RuntimeError('prior committed state digest mismatch')
            db.execute('UPDATE authority SET revision=revision+1,raw=?,sha256=? WHERE id=1',
                       (raw, expected))
            receipt = dict(self.checkpoint_metadata(self._row(db)), historical_receipt=False)
            self._remember(db, operation, 'commit', request_sha, receipt)
        return receipt

    def commit_patch(self, holder, epoch, revision, operation, raw, expected_patch, expected_state):
        host(holder);integer(epoch,1);integer(revision)
        changes=verify_patch(raw,operation,expected_patch)
        if not isinstance(expected_state,str) or not re.fullmatch('[0-9a-f]{64}',expected_state):
            raise RuntimeError('expected complete state digest missing')
        request_sha=ha.digest(encoded([holder,epoch,revision,expected_patch,expected_state]))
        with self.transaction() as db:
            prior=self._receipt(db,operation,'commit_patch',request_sha)
            if prior is not None:return dict(prior,historical_receipt=True)
            row=self._row(db)
            if row['phase']!='active' or row['holder']!=holder or row['epoch']!=epoch or row['revision']!=revision:
                raise RuntimeError('stale state patch writer or revision')
            before=ha.verify_snapshot(bytes(row['raw']),json.loads(row['raw'])['operation_id'],row['sha256'])
            updated=apply_patch_value(before,changes,operation)
            if ha.digest(updated)!=expected_state:raise RuntimeError('state patch complete digest mismatch')
            db.execute('UPDATE authority SET revision=revision+1,raw=?,sha256=? WHERE id=1',(updated,expected_state))
            receipt=dict(self.checkpoint_metadata(self._row(db)),historical_receipt=False,
                         request_kind='commit_patch',payload_sha256=expected_patch)
            self._remember(db,operation,'commit_patch',request_sha,receipt)
        return receipt

    def begin_handover(self, operation, source, destination, epoch, revision):
        operation_id(operation);host(source);host(destination);integer(epoch, 1);integer(revision)
        if source == destination:raise RuntimeError('source and destination must differ')
        request_sha = ha.digest(encoded([source, destination, epoch, revision]))
        with self.transaction() as db:
            previous = self._receipt(db, operation, 'handover', request_sha)
            if previous is not None:return dict(previous, historical_receipt=True)
            row = self._row(db)
            if (row['phase'] != 'active' or row['holder'] != source
                    or row['epoch'] != epoch or row['revision'] != revision):
                raise RuntimeError('handover source epoch or revision changed')
            db.execute('UPDATE authority SET phase=\'fencing_pending\',operation=?,destination=? WHERE id=1',
                       (operation, destination))
            receipt = dict(self._metadata(self._row(db)), operation_id=operation, historical_receipt=False)
            self._remember(db, operation, 'handover', request_sha, receipt)
        return receipt

    def handover_snapshot(self, operation):
        """Bind a frozen committed snapshot to a distinct transfer transaction.

        The transfer has a new digest. Never relabel original bytes while claiming
        their old digest. The trusted authority receipt binds both identities.
        """
        operation_id(operation)
        with self._connection() as db:
            row = self._row(db)
            if row['phase'] != 'fencing_pending' or row['operation'] != operation:
                raise RuntimeError('handover checkpoint is not frozen for this operation')
            raw = bytes(row['raw'])
            if ha.digest(raw) != row['sha256']:raise RuntimeError('stored state digest mismatch')
            value = json.loads(raw)
            if not isinstance(value, dict):raise RuntimeError('stored snapshot structure invalid')
            commit_operation = value.get('operation_id');operation_id(commit_operation)
            ha.verify_snapshot(raw, commit_operation, row['sha256'])
            value['operation_id'] = operation
            value['authority_checkpoint'] = {'holder': row['holder'], 'epoch': row['epoch'],
                'revision': row['revision'], 'commit_operation_id': commit_operation,
                'commit_sha256': row['sha256']}
            transferred = encoded(value)
            expected = ha.digest(transferred)
            ha.verify_snapshot(transferred, operation, expected)
            receipt = dict(value['authority_checkpoint'], operation_id=operation,
                           snapshot_sha256=expected,destination=row['destination'], raw=transferred)
            verify_transfer(transferred, operation, receipt)
            return receipt

    def complete_handover(self, operation, verify_fence):
        """verify_fence is a trusted read-only observer, NOT an isolation action.

        The controller must have separately latched and performed isolation. This
        method never retries a side effect and cannot accept request-supplied proof.
        """
        operation_id(operation)
        with self.transaction() as db:
            old = db.execute('SELECT * FROM operations WHERE operation=?', (operation,)).fetchone()
            if old is None or old['kind'] != 'handover':raise RuntimeError('unknown handover')
            previous = json.loads(old['receipt'])
            if previous['phase'] == 'active':return dict(previous, historical_receipt=True)
            row = self._row(db)
            if row['phase'] != 'fencing_pending' or row['operation'] != operation:
                raise RuntimeError('pending handover identity mismatch')
            if verify_fence(operation, row['holder'], row['epoch'], row['revision'], row['sha256']) is not True:
                raise RuntimeError('independent source fencing is not verified')
            if ha.digest(bytes(row['raw'])) != row['sha256']:
                raise RuntimeError('frozen committed state digest mismatch')
            db.execute('UPDATE authority SET holder=destination,epoch=epoch+1,phase=\'active\', '
                       'operation=NULL,destination=NULL WHERE id=1')
            receipt = dict(self._metadata(self._row(db)), operation_id=operation, historical_receipt=False)
            db.execute('UPDATE operations SET receipt=? WHERE operation=?', (encoded(receipt), operation))
        return receipt
