# SPDX-License-Identifier: AGPL-3.0-or-later
"""Synchronous grouped state commits; JSON files are confirmed local projections.

Opt-in only after all registered writers are migrated. Unknown outcomes block
new mutations and are reconciled by their original receipt, never resubmitted.
"""
from contextlib import contextmanager
from contextvars import ContextVar
import copy
import fcntl
from functools import wraps
import importlib.util
import json
import os
from pathlib import Path
import stat
import threading
import uuid

_current=ContextVar('panai_state_transaction',default=None)
_reading=ContextVar('panai_state_read_view',default=None)
_override=ContextVar('panai_state_backend',default=None)
_process_lock=threading.RLock()
_configured=None
_loaded=False
_policy_sha=None
POLICY=Path('/etc/panai-panel/ha-state-policy.json')


class StateBlocked(BaseException):
    """Cannot be swallowed by legacy best-effort exception/rollback handlers."""


def load_protocol():
    path=Path('/usr/local/lib/panai-panel/panel-ha-client.py')
    if not path.is_file():path=Path(__file__).resolve().parents[1]/'scripts/panel-ha-client.py'
    spec=importlib.util.spec_from_file_location('panai_state_protocol',path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module


def deep_operations(before,after,path=()):
    if before==after:return []
    if isinstance(before,dict) and isinstance(after,dict):
        operations=[]
        for key in sorted(set(before)-set(after)):
            operations.append({'op':'remove','path':list(path+(key,))})
        for key in sorted(after):
            if key not in before:operations.append({'op':'set','path':list(path+(key,)),'value':after[key]})
            else:operations.extend(deep_operations(before[key],after[key],path+(key,)))
        return operations
    return [{'op':'set','path':list(path),'value':after}]


def load_node_protocol():
    path=Path('/usr/local/lib/panai-panel/panel-ha-node-gate.py')
    if not path.is_file():path=Path(__file__).resolve().parents[1]/'scripts/panel-ha-node-gate.py'
    spec=importlib.util.spec_from_file_location('panai_node_protocol',path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module


class Backend:
    def __init__(self,root,client,holder,epoch,protocol=None,effect_runner=None):
        self.root=Path(root);self.client=client;self.holder=holder;self.epoch=epoch
        self.protocol=protocol or load_protocol();self.authority=self.protocol.rpc.authority
        self.ha=self.authority.ha;self.authority.host(holder);self.authority.integer(epoch,1)
        info=self.root.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.getuid() or info.st_mode&0o077 or self.root.resolve()!=self.root:
            raise StateBlocked('unsafe local state projection directory')
        self.meta=self.root/'.ha-state-meta.json';self.pending=self.root/'.ha-state-pending.json'
        self.effect_runner=effect_runner
        self._read_verified={};self._read_verified_lock=threading.Lock()
        self._pending_read_cache=None;self._pending_read_lock=threading.Lock()
        self._prepared_read=None

    @contextmanager
    def lock(self,name,shared=False):
        fd=os.open(self.root/name,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'a') as handle:
            info=os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or info.st_mode&0o077:
                raise StateBlocked('unsafe state projection lock')
            fcntl.flock(handle,fcntl.LOCK_SH if shared else fcntl.LOCK_EX)
            yield

    def guard(self,status):
        if (status.get('phase')!='active' or status.get('holder')!=self.holder
                or type(status.get('epoch')) is not int or status['epoch']!=self.epoch):
            raise StateBlocked('writer role or epoch not current')

    def _project(self,status,raw):
        value=json.loads(raw);self.ha.verify_snapshot(raw,value['operation_id'],status['sha256'])
        with self.lock('.ha-state-projection.lock'):
            for name in self.ha.STATE_FILES:
                p=self.root/name
                if os.path.lexists(p):self.ha.state_record(p)
                if name in value['records']:
                    wanted=value['records'][name]
                    same=p.is_file() and self.ha.digest(self.authority.encoded(json.loads(p.read_bytes())))==value['manifest'][name]
                    if not same:self.ha.atomic(p,wanted)
                elif os.path.lexists(p):p.unlink()
            envelope={k:v for k,v in value.items() if k not in ('records','manifest','absent_files')}
            self.ha.atomic(self.meta,{'status':status,'envelope':envelope,
                                     'manifest':value['manifest'],'absent_files':value['absent_files']})

    def bootstrap(self):
        """Projection setup is a separate maintenance action, not a write fallback."""
        with _process_lock,self.lock('.ha-state-writer.lock'):
            if os.path.lexists(self.meta) or os.path.lexists(self.pending):
                raise StateBlocked('projection already initialized; reconcile instead')
            status,raw=self.client.request('snapshot');self.guard(status);self._project(status,raw)

    def restore_generation(self,operation,verify_stopped):
        """Controlled destination restore; keep prior projection and pending evidence."""
        self.authority.operation_id(operation)
        with _process_lock,self.lock('.ha-state-writer.lock'):
            if verify_stopped() is not True:raise StateBlocked('destination writers not independently stopped')
            status,raw=self.client.request('snapshot');self.guard(status)
            directory=self.root/'.ha-generation-restores'/operation;journal=directory/'journal.json'
            if os.path.lexists(journal):
                value=json.loads(self.ha.protected(journal))
                if value.get('phase')!='restored' or value.get('epoch')!=self.epoch:
                    raise StateBlocked('generation restore outcome needs inspection; no replay')
                meta=json.loads(self.ha.protected(self.meta))
                if any(meta['status'].get(key)!=status.get(key) for key in ('holder','epoch','revision','sha256')):
                    raise StateBlocked('completed generation projection changed')
                self._base(meta);return
            if os.path.lexists(self.meta):
                old=json.loads(self.ha.protected(self.meta))
                if old.get('status',{}).get('epoch',self.epoch)>=self.epoch:
                    raise StateBlocked('existing projection is not a predecessor generation')
            directory.mkdir(parents=True,mode=0o700)
            self.ha.atomic(journal,{'operation_id':operation,'phase':'restore_pending','holder':self.holder,
                                   'epoch':self.epoch,'revision':status['revision'],'sha256':status['sha256'],'actor_uid':os.getuid()})
            for name in self.ha.STATE_FILES+('.ha-state-meta.json','.ha-state-pending.json'):
                path=self.root/name
                if os.path.lexists(path):
                    data=self.ha.state_record(path);saved=directory/name
                    with saved.open('xb') as out:
                        os.fchmod(out.fileno(),0o600);out.write(data);out.flush();os.fsync(out.fileno())
            self._project(status,raw)
            if os.path.lexists(self.pending):self.pending.unlink()
            self.ha.atomic(journal,{'operation_id':operation,'phase':'restored','holder':self.holder,
                                   'epoch':self.epoch,'revision':status['revision'],'sha256':status['sha256'],'actor_uid':os.getuid()})

    def _base(self,meta):
        records={}
        for name in self.ha.STATE_FILES:
            p=self.root/name
            if name in meta['manifest']:
                value=json.loads(self.ha.state_record(p))
                if self.ha.digest(self.authority.encoded(value))!=meta['manifest'][name]:
                    raise StateBlocked('unmanaged local state change detected')
                records[name]=value
            elif os.path.lexists(p):raise StateBlocked('unexpected local state record detected')
        return dict(meta['envelope'],records=records,manifest=dict(meta['manifest']),absent_files=list(meta['absent_files']))

    def _read_records(self,meta):
        """Capture immutable bytes, verifying every file even when its mtime is unchanged."""
        records={}
        for name in self.ha.STATE_FILES:
            p=self.root/name
            if name not in meta['manifest']:
                if os.path.lexists(p):raise StateBlocked('unexpected local state record detected')
                continue
            raw=self.ha.state_record(p)
            fingerprint=(self.ha.digest(raw),meta['manifest'][name])
            with self._read_verified_lock:
                if self._read_verified.get(name)!=fingerprint:
                    value=json.loads(raw)
                    if self.ha.digest(self.authority.encoded(value))!=fingerprint[1]:
                        raise StateBlocked('unmanaged local state change detected')
                    self._read_verified[name]=fingerprint
            records[name]=raw
        return records

    def _authority_read_records(self,status):
        """Read committed authority data without altering an unknown local write."""
        self.guard(status)
        def identity(value):return tuple(value[k] for k in ('holder','epoch','revision','sha256'))
        with self._pending_read_lock:
            cached=self._pending_read_cache
            if cached is not None and cached[0]==identity(status):return cached[1]
            # A fresh authority digest can confirm bytes already prepared by this
            # process. Never expose a proposed commit before that exact proof.
            prepared=self._prepared_read
            if prepared is not None and prepared[0]==identity(status):
                value=json.loads(prepared[1])
                self.ha.verify_snapshot(prepared[1],value['operation_id'],status['sha256'])
                records={name:self.authority.encoded(item) for name,item in value['records'].items()}
                self._pending_read_cache=(identity(status),records)
                return records
            with self.lock('.ha-state-projection.lock',shared=True):
                meta=json.loads(self.ha.protected(self.meta))
                if identity(meta['status'])==identity(status):return self._read_records(meta)
            try:
                confirmed,raw=self.client.request('snapshot');self.guard(confirmed)
                value=json.loads(raw)
                self.ha.verify_snapshot(raw,value['operation_id'],confirmed['sha256'])
                records={name:self.authority.encoded(item) for name,item in value['records'].items()}
            except StateBlocked:raise
            except Exception:raise StateBlocked('committed authority read unavailable') from None
            self._pending_read_cache=(identity(confirmed),records)
            return records

    @contextmanager
    def transaction(self):
        if _reading.get() is not None:
            raise StateBlocked('mutation inside read-only state view refused')
        active=_current.get()
        if active is not None:
            if active.backend is not self:raise StateBlocked('nested state backend mismatch')
            yield active;return
        with _process_lock,self.lock('.ha-state-writer.lock'):
            if os.path.lexists(self.pending):raise StateBlocked('previous state outcome needs reconciliation')
            meta=json.loads(self.ha.protected(self.meta))
            status,_=self.client.request('status');self.guard(status)
            if any(status[k]!=meta['status'][k] for k in ('epoch','revision','sha256','holder')):
                raise StateBlocked('projection is not the confirmed current revision')
            self._drain_effects()
            meta=json.loads(self.ha.protected(self.meta))
            base=self._base(meta);tx=Transaction(self,meta,base);token=_current.set(tx)
            try:
                yield tx
                # Every migrated mutator stages changes; direct writes must never be acknowledged.
                self._base(meta)
                tx.commit()
            finally:_current.reset(token)
            self._drain_effects()

    def _drain_effects(self):
        """Called under writer lock; only committed intents may reach a node."""
        meta=json.loads(self.ha.protected(self.meta));base=self._base(meta)
        effects=base['records'].get('ha-effects.json',{'next_sequence':1,'intents':{}})
        intents=effects.get('intents',{})
        active=[item for item in intents.values() if not isolated_node(base['records'].get('ha-node-status.json',{}),item['target'],self.holder,self.epoch)]
        if not active:return
        if self.effect_runner is None:raise StateBlocked('committed node intents await a configured fenced executor')
        status,_=self.client.request('status');self.guard(status)
        if any(status[key]!=meta['status'][key] for key in ('revision','sha256','epoch')):
            raise StateBlocked('node intents are not at the current committed checkpoint')
        try:
            for intent in sorted(active,key=lambda item:item['sequence']):
                if self.effect_runner(self.holder,self.epoch,intent) is not True:
                    raise StateBlocked('node intent not confirmed; original receipt requires reconciliation')
        except Exception:
            raise StateBlocked('node intent outcome unknown; no business replay') from None
        acknowledged=copy.deepcopy(effects)
        for intent in active:del acknowledged['intents'][intent['operation_id']]
        tx=Transaction(self,meta,base);tx.save('ha-effects.json',acknowledged);tx.commit()

    def reconcile_effects(self):
        with _process_lock,self.lock('.ha-state-writer.lock'):
            if os.path.lexists(self.pending):raise StateBlocked('state receipt needs reconciliation first')
            self._drain_effects()

    def recover_predecessor_effects(self):
        """After trusted generation transfer, reconcile old receipts before adoption."""
        with _process_lock,self.lock('.ha-state-writer.lock'):
            if os.path.lexists(self.pending):raise StateBlocked('state receipt needs reconciliation first')
            meta=json.loads(self.ha.protected(self.meta));status,_=self.client.request('status');self.guard(status)
            if any(status[key]!=meta['status'][key] for key in ('revision','epoch','sha256')):
                raise StateBlocked('recovery projection checkpoint changed')
            base=self._base(meta);effects=copy.deepcopy(base['records'].get('ha-effects.json',{'next_sequence':1,'intents':{}}))
            if self.effect_runner is None or not hasattr(self.effect_runner,'observe'):
                raise StateBlocked('independent node receipt observer required')
            for operation,intent in list(effects['intents'].items()):
                if isolated_node(base['records'].get('ha-node-status.json',{}),intent['target'],self.holder,self.epoch):continue
                if intent['source']==self.holder and intent['source_epoch']==self.epoch:continue
                try:receipt=self.effect_runner.observe(self.holder,self.epoch,intent)
                except Exception:raise StateBlocked('predecessor effect observation unknown') from None
                aborted=receipt is not None and intent['kind']=='kick' and receipt.get('phase')=='aborted_unconfirmed' and receipt.get('safe_node_configuration_verified') is True
                if receipt is not None and receipt.get('phase')!='done' and not aborted:
                    raise StateBlocked('predecessor node operation still pending')
                del effects['intents'][operation]
                if receipt is None:
                    # The node authenticated its new generation; old epoch cannot start this intent.
                    adopted=dict(intent,source=self.holder,source_epoch=self.epoch,
                                 operation_id=uuid.uuid4().hex,sequence=effects['next_sequence'])
                    effects['next_sequence']+=1;effects['intents'][adopted['operation_id']]=adopted
            tx=Transaction(self,meta,base);tx.save('ha-effects.json',effects);tx.commit()
            self._drain_effects()

    def initialize_isolation(self,operation,target,observe):
        """Trusted takeover controller records a fresh independent physical fence."""
        self.authority.operation_id(operation)
        if self.holder!='IAD' or target!='USA-LAX-A1':raise StateBlocked('unexpected whole-host isolation target')
        with _process_lock,self.lock('.ha-state-writer.lock'):
            if os.path.lexists(self.pending):raise StateBlocked('state receipt needs reconciliation first')
            meta=json.loads(self.ha.protected(self.meta));status,_=self.client.request('status');self.guard(status)
            if any(status[key]!=meta['status'][key] for key in ('epoch','revision','sha256')):
                raise StateBlocked('takeover projection checkpoint changed')
            proof=observe(operation)
            if not isinstance(proof,dict) or proof.get('operation_id')!=operation or proof.get('proof_kind')!='provider_vm_stopped' or proof.get('power_state')!='stopped':
                raise StateBlocked('fresh physical source isolation not verified')
            if proof.get('revision')!=status['revision'] or proof.get('commit_sha256')!=status['sha256']:
                raise StateBlocked('physical source proof differs from frozen committed state')
            binding=proof.get('binding_sha256')
            if not isinstance(binding,str) or len(binding)!=64:raise StateBlocked('physical service binding missing')
            base=self._base(meta);nodes=copy.deepcopy(base['records'].get('ha-node-status.json',{'nodes':{}}))
            if target in nodes['nodes']:raise StateBlocked('existing node isolation must be reconciled')
            nodes['nodes'][target]={'phase':'isolated','declared_by':self.holder,'declared_epoch':self.epoch,
                                   'operation_id':operation,'binding_sha256':binding,
                                   'checkpoint_sha256':status['sha256'],'actor_uid':os.getuid()}
            tx=Transaction(self,meta,base);tx.save('ha-node-status.json',nodes);tx.commit()

    def rejoin_node(self,target,observe):
        """Trusted controller admits a freshly verified forwarding checkpoint."""
        with _process_lock,self.lock('.ha-state-writer.lock'):
            if os.path.lexists(self.pending):raise StateBlocked('state receipt needs reconciliation first')
            meta=json.loads(self.ha.protected(self.meta));status,_=self.client.request('status');self.guard(status)
            if any(status[key]!=meta['status'][key] for key in ('epoch','revision','sha256')):
                raise StateBlocked('node rejoin projection checkpoint changed')
            base=self._base(meta);nodes=copy.deepcopy(base['records'].get('ha-node-status.json',{'nodes':{}}))
            if not isolated_node(nodes,target,self.holder,self.epoch):raise StateBlocked('node is not isolated for this generation')
            proof=observe(target);checkpoint=(proof or {}).get('checkpoint',{})
            if (not isinstance(proof,dict) or proof.get('phase')!='ready' or proof.get('node')!=target
                    or any(proof.get(key) is not True for key in ('configuration_verified','subscriptions_verified','kernel_verified'))
                    or checkpoint.get('holder')!=self.holder or checkpoint.get('epoch')!=self.epoch):
                raise StateBlocked('node rejoin forwarding proof not verified')
            covered=proof.get('covered_sequence');revision=checkpoint.get('revision')
            effects=copy.deepcopy(base['records'].get('ha-effects.json',{'next_sequence':1,'intents':{}}))
            if type(covered) is not int or not 0<=covered<effects['next_sequence'] or type(revision) is not int or not 0<=revision<=status['revision']:
                raise StateBlocked('node rejoin checkpoint is outside the committed sequence')
            if not isinstance(checkpoint.get('sha256'),str) or len(checkpoint['sha256'])!=64:
                raise StateBlocked('node rejoin checkpoint digest missing')
            if not isinstance(proof.get('boot_id'),str) or not proof['boot_id']:
                raise StateBlocked('node rejoin current kernel identity missing')
            operation=checkpoint.get('checkpoint_operation_id')
            try:
                receipt,_=self.client.request('checkpoint_receipt',checkpoint_operation_id=operation)
            except Exception:raise StateBlocked('node rejoin historical checkpoint not verified') from None
            if (any(receipt.get(key)!=checkpoint.get(key) for key in ('holder','epoch','revision','sha256','checkpoint_operation_id'))
                    or receipt.get('covered_sequence')!=covered):
                raise StateBlocked('node rejoin coverage is not bound to committed state')
            for operation,intent in list(effects['intents'].items()):
                if intent['target']==target and intent['sequence']<=covered:
                    del effects['intents'][operation]
            del nodes['nodes'][target]
            tx=Transaction(self,meta,base);tx.save('ha-node-status.json',nodes);tx.save('ha-effects.json',effects);tx.commit()
            self._drain_effects()
            return {'node':target,'phase':'rejoined','epoch':self.epoch,'covered_sequence':covered}

    def poll_rejoins(self):
        """Poll isolated nodes without clearing their state on transport failure."""
        with _process_lock,self.lock('.ha-state-writer.lock'):
            if os.path.lexists(self.pending):raise StateBlocked('node rejoin requires confirmed state')
            meta=json.loads(self.ha.protected(self.meta));status,_=self.client.request('status');self.guard(status)
            if any(status[key]!=meta['status'][key] for key in ('epoch','revision','sha256')):
                raise StateBlocked('node rejoin polling checkpoint changed')
            nodes=self._base(meta)['records'].get('ha-node-status.json',{'nodes':{}})
            targets=[node for node in nodes['nodes'] if isolated_node(nodes,node,self.holder,self.epoch)]
        if not targets:return []
        if self.effect_runner is None or not hasattr(self.effect_runner,'boot_proof'):
            raise StateBlocked('trusted node boot observer not configured')
        results=[]
        for target in targets:
            # Network failure is only absence of a proof, never permission to rejoin.
            try:proof=self.effect_runner.boot_proof(self.holder,self.epoch,target)
            except Exception:continue
            results.append(self.rejoin_node(target,lambda node,proof=proof:proof))
        return results

    def reconcile(self):
        with _process_lock,self.lock('.ha-state-writer.lock'):
            pending=json.loads(self.ha.protected(self.pending))
            # A missing receipt is not proof that a delayed remote write cannot still commit.
            self.client.resolve_patch(pending['operation_id'],pending['epoch'],pending['revision'],
                                      pending['patch_sha256'],pending['snapshot_sha256'])
            status,raw=self.client.request('snapshot');self._project(status,raw)
            self.finish_pending(pending['operation_id'])

    def finish_pending(self,operation):
        pending=json.loads(self.ha.protected(self.pending))
        if pending['operation_id']!=operation:raise StateBlocked('pending state identity changed')
        # Retain bounded audit metadata, not an unbounded second copy of usage changes.
        self.ha.atomic(self.root/'.ha-state-last-confirmed.json',
                       dict({k:pending[k] for k in ('operation_id','epoch','patch_sha256','snapshot_sha256')},
                            base_revision=pending['revision'],committed_revision=pending['revision']+1))
        self.pending.unlink()
        fd=os.open(self.root,os.O_DIRECTORY)
        try:os.fsync(fd)
        finally:os.close(fd)


class Transaction:
    def __init__(self,backend,meta,base):
        self.backend=backend;self.meta=meta;self.base=base;self.values={}

    def read(self,name,default=None):
        if name not in self.backend.ha.STATE_FILES:raise StateBlocked('state path not registered')
        return copy.deepcopy(self.values.get(name,self.base['records'].get(name,default)))

    def save(self,name,value):
        if name not in self.backend.ha.STATE_FILES:raise StateBlocked('state path not registered')
        self.values[name]=json.loads(self.backend.authority.encoded(value))

    def effect(self,kind,target,payload):
        if target not in ('USA-LAX-A1','USA-IAD-A1','NLD-AMS-A1','NZL-AKL-A1'):
            raise StateBlocked('node intent target not permitted')
        load_node_protocol().validate_effect(kind,payload)
        # Own the queue once per transaction. Reading or encoding the complete
        # accumulated queue for every append makes a full publication quadratic.
        effects=self.values.get('ha-effects.json')
        if effects is None:effects=self.read('ha-effects.json',{'next_sequence':1,'intents':{}})
        sequence=effects['next_sequence']
        if type(sequence) is not int or sequence<1:raise StateBlocked('invalid node intent sequence')
        operation=uuid.uuid4().hex
        intent={'operation_id':operation,'sequence':sequence,
            'source':self.backend.holder,'source_epoch':self.backend.epoch,
            'kind':kind,'target':target,'payload':copy.deepcopy(payload)}
        obsolete=[]
        if isolated_node(self.read('ha-node-status.json',{}),target,self.backend.holder,self.backend.epoch):
            resource=payload.get('uuid') if kind in ('user','kick') else payload.get('subid') if kind=='subscription' else 'firewall'
            for operation,old in list(effects['intents'].items()):
                old_resource=old['payload'].get('uuid') if kind in ('user','kick') else old['payload'].get('subid') if kind=='subscription' else 'firewall'
                if old['target']==target and old['kind']==kind and old_resource==resource:
                    obsolete.append(operation)
        for old_operation in obsolete:del effects['intents'][old_operation]
        effects['intents'][intent['operation_id']]=intent
        effects['next_sequence']=sequence+1;self.values['ha-effects.json']=effects
        return intent['operation_id']

    def commit(self):
        b=self.backend;changes={}
        for name,value in self.values.items():
            previous=self.base['records'].get(name)
            if name in self.base['records'] and value==previous:continue
            change={'base_sha256':self.base['manifest'].get(name),'present':True,'value':value}
            if name in self.base['records']:
                ops=deep_operations(previous,value)
                if ops and len(b.authority.encoded(ops))<len(b.authority.encoded(value)):
                    change.pop('value');change['operations']=ops
            changes[name]=change
        if not changes:
            status,_=b.client.request('status');b.guard(status)
            if any(status.get(key)!=self.meta['status'].get(key) for key in ('epoch','revision','sha256')):
                raise StateBlocked('unchanged transaction lost its authority checkpoint')
            return
        operation=uuid.uuid4().hex
        patch=b.authority.encoded({'schema':1,'operation_id':operation,'changes':changes})
        new_raw=b.authority.apply_patch_value(self.base,changes,operation)
        patch_sha=b.ha.digest(patch);state_sha=b.ha.digest(new_raw)
        status=self.meta['status']
        b._prepared_read=((b.holder,b.epoch,status['revision']+1,state_sha),new_raw)
        b.ha.atomic(b.pending,{'operation_id':operation,'epoch':b.epoch,'revision':status['revision'],
                               'patch_sha256':patch_sha,'snapshot_sha256':state_sha,'patch':json.loads(patch)})
        try:
            receipt,_=b.client.request('commit_patch',operation,patch,epoch=b.epoch,revision=status['revision'],
                                      patch_sha256=patch_sha,snapshot_sha256=state_sha)
            b._project(receipt,new_raw)
            b.finish_pending(operation)
        except Exception:
            raise StateBlocked('state commit or projection outcome unknown; no replay') from None


def get_backend():
    injected=_override.get()
    if injected is not None:return injected
    global _configured,_loaded,_policy_sha
    if _loaded:
        try:raw=_configured.ha.protected(POLICY)
        except Exception:raise StateBlocked('loaded writer policy became unavailable') from None
        if _configured.ha.digest(raw)!=_policy_sha:
            raise StateBlocked('writer policy changed; process restart required')
        return _configured
    try:info=POLICY.lstat()
    except FileNotFoundError:return None
    protocol=load_protocol();raw=protocol.rpc.authority.ha.protected(POLICY);value=json.loads(raw)
    required={'schema','enabled','holder','epoch','client_config'}
    if not isinstance(value,dict) or set(value)!=required or type(value['enabled']) is not bool or type(value['schema']) is not int or value['schema']!=1:
        raise StateBlocked('invalid state writer policy')
    if value['enabled']:
        if value['client_config']!='/etc/panai-panel/ha-authority-client.json':raise StateBlocked('unexpected state authority reference')
        client=protocol.Client(value['client_config'])
        if client.caller!=value['holder']:raise StateBlocked('state writer transport identity mismatch')
        from panai_ha_effects import Client as EffectClient
        effects=EffectClient(protocol)
        if effects.holder!=value['holder']:raise StateBlocked('node effect transport identity mismatch')
        _configured=Backend(Path('/etc/panai-panel'),client,value['holder'],value['epoch'],protocol,effects)
        _policy_sha=protocol.rpc.authority.ha.digest(raw);_loaded=True
    return _configured


def enabled():return get_backend() is not None


def prepare_startup(fence=Path('/root/a1-standby/PRIMARY_FENCED')):
    """Recover a confirmed prior commit before startup reads local projections."""
    backend=get_backend()
    if backend is None:return
    if os.path.lexists(fence):raise StateBlocked('fenced writer cannot recover startup state')
    try:
        status,_=backend.client.request('status');backend.guard(status)
        if backend.pending.exists():backend.reconcile()
    except Exception:
        raise StateBlocked('startup commit receipt remains unconfirmed; no replay') from None


def isolated_node(value,target,holder,epoch):
    entry=(value or {}).get('nodes',{}).get(target)
    if entry is None:return False
    if (not isinstance(entry,dict) or entry.get('phase')!='isolated'
            or entry.get('declared_by')!=holder or entry.get('declared_epoch')!=epoch):
        raise StateBlocked('node isolation generation is not current')
    return True


def node_is_offline(target):
    backend=get_backend()
    if backend is None:return False
    return isolated_node(load('ha-node-status.json',{}),target,backend.holder,backend.epoch)


def check_writer_role():
    """Every writer startup checks its pinned epoch, including after cold boot."""
    backend=get_backend()
    if backend is not None:
        try:
            status,_=backend.client.request('status');backend.guard(status)
            return status
        except Exception:raise StateBlocked('writer authority unavailable') from None


@contextmanager
def using_backend(backend):
    token=_override.set(backend)
    try:yield backend
    finally:_override.reset(token)


@contextmanager
def transaction():
    backend=get_backend()
    if backend is None:yield None
    else:
        with backend.transaction() as current:yield current


@contextmanager
def read_view(status=None):
    """One verified, request-local snapshot; never hold projection locks during I/O.

    A confirmed projection arriving after capture is visible on the next request.
    An unknown local write may only use a verified committed authority snapshot.
    It never unlocks mutations or edits the pending journal.
    """
    backend=get_backend()
    if backend is None:yield;return
    active=_reading.get()
    if active is not None:
        if active[0] is not backend:raise StateBlocked('read view backend mismatch')
        yield;return
    if _current.get() is not None:raise StateBlocked('read view inside mutation refused')
    records=None
    with backend.lock('.ha-state-projection.lock',shared=True):
        if os.path.lexists(backend.pending):backend.ha.protected(backend.pending)
        else:
            meta=json.loads(backend.ha.protected(backend.meta))
            records=backend._read_records(meta)
    if records is None:
        if status is None:
            try:status,_=backend.client.request('status')
            except Exception:raise StateBlocked('writer authority unavailable') from None
        records=backend._authority_read_records(status)
    token=_reading.set((backend,records,{}))
    try:yield
    finally:_reading.reset(token)


def load(name,default=None):
    current=_current.get()
    if current is not None:return current.read(name,default)
    backend=get_backend()
    if backend is None:raise StateBlocked('state projection is not enabled')
    view=_reading.get()
    if view is not None:
        if view[0] is not backend or name not in backend.ha.STATE_FILES:
            raise StateBlocked('read view identity or state path invalid')
        # Parse each requested record once; no mutable value is shared across GETs.
        if name not in view[1]:return copy.deepcopy(default)
        if name not in view[2]:view[2][name]=json.loads(view[1][name])
        return view[2][name]
    with backend.lock('.ha-state-projection.lock',shared=True):
        if os.path.lexists(backend.pending):raise StateBlocked('state projection is not confirmed')
        path=backend.root/name
        if name not in backend.ha.STATE_FILES:raise StateBlocked('state path not registered')
        meta=json.loads(backend.ha.protected(backend.meta))
        if name not in meta['manifest']:
            if os.path.lexists(path):raise StateBlocked('unexpected local state record detected')
            return copy.deepcopy(default)
        value=json.loads(backend.ha.state_record(path))
        if backend.ha.digest(backend.authority.encoded(value))!=meta['manifest'][name]:
            raise StateBlocked('unconfirmed local projection cannot be read')
        return value


def save(name,value):
    current=_current.get()
    if current is None:raise StateBlocked('unmanaged state write refused')
    current.save(name,value)


def effect(kind,target,payload):
    current=_current.get()
    if current is None:raise StateBlocked('node effect requires a state transaction')
    return current.effect(kind,target,payload)


def atomic(function=None, *, commit_on=()):
    """Return a business result only after its state transaction is confirmed."""
    def decorate(fn):
        @wraps(fn)
        def call(*args,**kwargs):
            failure=None;result=None
            with transaction():
                try:result=fn(*args,**kwargs)
                except commit_on as exc:failure=exc
            if failure is not None:raise failure
            return result
        return call
    return decorate(function) if function is not None else decorate
