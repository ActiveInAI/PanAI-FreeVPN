#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Serialize declarative node effects against a protected writer generation.

No caller-supplied shell, file path, role transfer or epoch adoption is exposed.
A trusted controller advances the generation only after in-flight effects drain.
An incomplete effect remains latched until its exact outcome is inspected.
"""
from contextlib import contextmanager
import fcntl
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import time

_spec=importlib.util.spec_from_file_location('node_gate_control',Path(__file__).with_name('panel-ha-control.py'))
ha=importlib.util.module_from_spec(_spec);_spec.loader.exec_module(ha)
HOSTS={'LAX','IAD'}


def identity(holder,epoch):
    if holder not in HOSTS or type(epoch) is not int or epoch<1:
        raise RuntimeError('invalid writer generation')


def operation_id(value):
    if not isinstance(value,str) or not re.fullmatch('[0-9a-f]{32}',value):
        raise RuntimeError('invalid node operation identity')


def encoded(value):
    return json.dumps(value,ensure_ascii=False,sort_keys=True,allow_nan=False).encode()


def validate_effect(kind,payload):
    if not isinstance(payload,dict):raise RuntimeError('invalid effect payload')
    if kind in ('user','kick'):
        if set(payload)!={'uuid','alias','present'} or type(payload['present']) is not bool:
            raise RuntimeError('invalid user effect')
        if not isinstance(payload['uuid'],str) or not re.fullmatch('[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}',payload['uuid']):
            raise RuntimeError('invalid account identifier')
        if not isinstance(payload['alias'],str) or not 1<=len(payload['alias'])<=80 or re.search(r'[\s\x00-\x1f<>"\'\\]',payload['alias']):
            raise RuntimeError('invalid account alias')
        if kind=='kick' and payload['present'] is not True:raise RuntimeError('invalid disconnect intent')
    elif kind=='subscription':
        fields={'subid','links','config','present'}
        if 'audit_previous_sha256' in payload:
            if (payload.get('present') is not True or not payload.get('config')
                    or not isinstance(payload['audit_previous_sha256'],str)
                    or not re.fullmatch('[0-9a-f]{64}',payload['audit_previous_sha256'])):
                raise RuntimeError('invalid masked rotation reference')
            fields.add('audit_previous_sha256')
        if set(payload)!=fields or type(payload['present']) is not bool:
            raise RuntimeError('invalid subscription effect')
        if not isinstance(payload['subid'],str) or not re.fullmatch('u[0-9a-f]{8,32}',payload['subid']):
            raise RuntimeError('invalid subscription identifier')
        if any(not isinstance(payload[key],str) or len(payload[key].encode())>1024*1024 for key in ('links','config')):
            raise RuntimeError('subscription effect exceeds bound')
        if payload['present'] and not payload['links']:raise RuntimeError('subscription content missing')
        if not payload['present'] and (payload['links'] or payload['config']):raise RuntimeError('deleted subscription contains data')
    elif kind=='firewall':
        fields={'block4','block6','throttle4','throttle6','node4','node6','slow4','slow6'}
        if set(payload)!=fields:raise RuntimeError('invalid firewall effect')
        for key,values in payload.items():
            if not isinstance(values,list) or len(values)>65535:raise RuntimeError('invalid firewall address list')
            for address in values:
                if not isinstance(address,str) or str(ipaddress.ip_address(address))!=address or ipaddress.ip_address(address).version!=int(key[-1]):
                    raise RuntimeError('invalid canonical firewall address')
    else:raise RuntimeError('effect type not permitted')
    return payload


class Gate:
    def __init__(self,root):
        self.ha=ha
        self.root=Path(root);info=self.root.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.getuid() or info.st_mode&0o077
                or self.root.resolve()!=self.root):raise RuntimeError('unsafe node gate root')
        self.policy=self.root/'generation.json';self.journal=self.root/'effect.json'
        self.receipts=self.root/'receipts'

    @contextmanager
    def lock(self):
        fd=os.open(self.root/'gate.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'a') as stream:
            info=os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or info.st_mode&0o077:
                raise RuntimeError('unsafe node gate lock')
            deadline=time.monotonic()+35
            while True:
                try:fcntl.flock(stream,fcntl.LOCK_EX|fcntl.LOCK_NB);break
                except BlockingIOError:
                    if time.monotonic()>=deadline:raise RuntimeError('node operation lock deadline exceeded')
                    time.sleep(.02)
            yield

    def generation(self):
        value=json.loads(ha.protected(self.policy))
        if not isinstance(value,dict) or set(value)!={'holder','epoch','operation_id'}:
            raise RuntimeError('invalid node generation record')
        identity(value['holder'],value['epoch']);operation_id(value['operation_id']);return value

    def settled(self):
        """A durable terminal receipt also settles a crash before journal update."""
        if not os.path.lexists(self.journal):return True
        value=json.loads(ha.protected(self.journal))
        if value.get('phase') in ('done','aborted_unconfirmed'):return True
        operation_id(value.get('operation_id'));saved=self.receipts/(value['operation_id']+'.json')
        if not os.path.lexists(saved):return False
        receipt=json.loads(ha.protected(saved))
        if receipt.get('phase')!='done' or any(receipt.get(k)!=value.get(k) for k in ('operation_id','request_sha256','holder','epoch','sequence','kind')):
            raise RuntimeError('terminal node receipt differs from pending journal')
        ha.atomic(self.journal,receipt);return True

    def initialize(self,holder,epoch,operation):
        """One-time trusted provisioning; never called by writer RPC."""
        identity(holder,epoch);operation_id(operation)
        with self.lock():
            if os.path.lexists(self.policy) or os.path.lexists(self.journal):raise RuntimeError('node generation already initialized')
            self.receipts.mkdir(mode=0o700)
            boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip()
            ha.atomic(self.root/'boot-identity.json',{'boot_id':boot})
            ha.atomic(self.policy,{'holder':holder,'epoch':epoch,'operation_id':operation})

    def boot_ready(self):
        identity=json.loads(ha.protected(self.root/'boot-identity.json'))
        current=Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        if identity.get('boot_id')!=current:return False
        marker=self.root/'boot-status.json'
        if not os.path.lexists(marker):return True  # Provisioning binds an already verified running node.
        value=json.loads(ha.protected(marker))
        return value.get('phase')=='ready' and value.get('boot_id')==current

    def advance(self,source,epoch,destination,operation):
        """Trusted handover only. Waits for the same effect lock to drain."""
        identity(source,epoch);identity(destination,epoch+1);operation_id(operation)
        if source==destination:raise RuntimeError('node generation must change holder')
        with self.lock():
            value=self.generation()
            if value=={'holder':destination,'epoch':epoch+1,'operation_id':operation}:
                return dict(value,historical_receipt=True)
            if value['holder']!=source or value['epoch']!=epoch:
                raise RuntimeError('node generation changed; reconcile handover')
            if not self.settled():
                raise RuntimeError('node effect outcome not reconciled')
            ha.atomic(self.policy,{'holder':destination,'epoch':epoch+1,'operation_id':operation})
            return self.generation()

    def apply(self,holder,epoch,sequence,operation,kind,payload,execute):
        identity(holder,epoch);operation_id(operation);validate_effect(kind,payload)
        if type(sequence) is not int or sequence<1:raise RuntimeError('invalid node effect sequence')
        digest=ha.digest(encoded({'holder':holder,'epoch':epoch,'sequence':sequence,'operation_id':operation,'kind':kind,'payload':payload}))
        with self.lock():
            current=self.generation()
            if current['holder']!=holder or current['epoch']!=epoch:raise RuntimeError('stale node writer refused')
            if not self.boot_ready():raise RuntimeError('forwarding startup not yet verified')
            saved=self.receipts/(operation+'.json')
            if os.path.lexists(saved):
                old=json.loads(ha.protected(saved))
                if old.get('request_sha256')!=digest:raise RuntimeError('node operation identity reused')
                if old.get('phase')!='done':raise RuntimeError('saved node receipt incomplete')
                return dict(old,historical_receipt=True)
            if os.path.lexists(self.journal):
                old=json.loads(ha.protected(self.journal))
                if old.get('operation_id')==operation:
                    if old.get('request_sha256')!=digest:raise RuntimeError('node operation identity reused')
                    if old.get('phase')!='done':raise RuntimeError('node outcome unknown; inspect original operation')
                    return dict(old,historical_receipt=True)
                settled=old.get('phase') in ('done','aborted_unconfirmed')
                if old.get('phase')=='aborted_after_changed_boot':
                    settled=old.get('epoch',epoch)>=1 and old.get('epoch',epoch)<epoch and self.boot_ready()
                if not settled:raise RuntimeError('previous node outcome unknown')
                if old.get('epoch')==epoch and sequence<=old.get('sequence',0):raise RuntimeError('outdated node effect refused')
            receipt={'holder':holder,'epoch':epoch,'sequence':sequence,'operation_id':operation,'kind':kind,'request_sha256':digest}
            # Pending contains only request binding, never account data or subscription content.
            ha.atomic(self.journal,dict(receipt,phase='pending'))
            if execute(kind,payload) is not True:raise RuntimeError('node effect not verified; outcome latched')
            receipt.update(phase='done',historical_receipt=False)
            ha.atomic(saved,receipt);ha.atomic(self.journal,receipt)
            return receipt

    def reconcile(self,holder,epoch,sequence,operation,kind,payload,inspect):
        """Only inspect exact desired state; never repeat an effect."""
        identity(holder,epoch);operation_id(operation);validate_effect(kind,payload)
        if type(sequence) is not int or sequence<1:raise RuntimeError('invalid node effect sequence')
        digest=ha.digest(encoded({'holder':holder,'epoch':epoch,'sequence':sequence,'operation_id':operation,'kind':kind,'payload':payload}))
        with self.lock():
            current=self.generation();receipt=json.loads(ha.protected(self.journal))
            if current['holder']!=holder or current['epoch']!=epoch or receipt.get('operation_id')!=operation or receipt.get('request_sha256')!=digest:
                raise RuntimeError('node reconciliation identity changed')
            if receipt.get('phase')=='done':return receipt
            if inspect(kind,payload) is not True:raise RuntimeError('node effect still unverified')
            receipt.update(phase='done',reconciled_read_only=True)
            ha.atomic(self.receipts/(operation+'.json'),receipt);ha.atomic(self.journal,receipt);return receipt

    def reconcile_frozen(self,handover,node,intent,observe,inspect,repair=None):
        """Trusted controller inspects an exact predecessor intent from authority.

        observe must perform its own authenticated authority query. Caller-provided
        receipts, desired state and timeout-based promotion are never sufficient.
        """
        operation_id(handover)
        observed=observe(handover)
        if not isinstance(observed,dict) or observed.get('operation_id')!=handover or observed.get('phase')!='fencing_pending':
            raise RuntimeError('independent frozen checkpoint not verified')
        if observed.get('holder')!=intent.get('source') or observed.get('epoch')!=intent.get('source_epoch'):
            raise RuntimeError('predecessor checkpoint generation differs')
        records=observed.get('records',{});intents=records.get('ha-effects.json',{}).get('intents',{})
        if intents.get(intent.get('operation_id'))!=intent or intent.get('target')!=node:
            raise RuntimeError('predecessor intent is not committed for this node')
        if not isinstance(observed.get('commit_sha256'),str) or not re.fullmatch('[0-9a-f]{64}',observed['commit_sha256']):
            raise RuntimeError('frozen checkpoint binding missing')
        if intent.get('kind')=='kick':
            if repair is None:raise RuntimeError('disconnect outcome cannot be inferred; frozen recovery required')
            import node_policy,panai_identity
            meta=records.get('roster.json',{}).get(intent['payload']['uuid'])
            cfg=records.get('panel-shared-config.json')
            if not isinstance(cfg,dict):raise RuntimeError('frozen placement policy missing')
            allowed=node_policy.nodes_for_user(cfg,meta) if meta is not None else []
            desired={'uuid':intent['payload']['uuid'],'alias':panai_identity.email_for(intent['payload']['uuid'],meta) if meta else intent['payload']['alias'],
                     'present':any(node_policy.node_code(item)==node for item in allowed)}
            operation=intent['operation_id'];digest=ha.digest(encoded({'holder':intent['source'],'epoch':intent['source_epoch'],
                'sequence':intent['sequence'],'operation_id':operation,'kind':'kick','payload':intent['payload']}))
            with self.lock():
                current=self.generation();receipt=json.loads(ha.protected(self.journal))
                if current['holder']!=intent['source'] or current['epoch']!=intent['source_epoch'] or receipt.get('operation_id')!=operation or receipt.get('request_sha256')!=digest:
                    raise RuntimeError('frozen disconnect identity changed')
                if receipt.get('phase') in ('done','aborted_unconfirmed'):return receipt
                if inspect('user',desired) is not True:
                    if receipt.get('repair_attempts',0)!=0:raise RuntimeError('disconnect recovery budget exhausted')
                    receipt.update(repair_attempts=1,repair_actor_uid=os.getuid(),handover_operation_id=handover)
                    ha.atomic(self.journal,receipt)
                    if repair('user',desired) is not True or inspect('user',desired) is not True:
                        raise RuntimeError('account configuration recovery not verified')
                receipt.update(phase='aborted_unconfirmed',safe_node_configuration_verified=True,
                               handover_operation_id=handover,recovery_actor_uid=os.getuid())
                ha.atomic(self.receipts/(operation+'.json'),receipt);ha.atomic(self.journal,receipt);return receipt
        if repair is None:
            return self.reconcile(intent['source'],intent['source_epoch'],intent['sequence'],
                                  intent['operation_id'],intent['kind'],intent['payload'],inspect)
        # Only the three declarative setters can be resumed with the original
        # idempotency identity. Notifications, disconnects and power actions are absent.
        validate_effect(intent['kind'],intent['payload'])
        operation=intent['operation_id']
        digest=ha.digest(encoded({'holder':intent['source'],'epoch':intent['source_epoch'],
            'sequence':intent['sequence'],'operation_id':operation,'kind':intent['kind'],'payload':intent['payload']}))
        with self.lock():
            current=self.generation();receipt=json.loads(ha.protected(self.journal))
            if current['holder']!=intent['source'] or current['epoch']!=intent['source_epoch'] or receipt.get('operation_id')!=operation or receipt.get('request_sha256')!=digest:
                raise RuntimeError('frozen repair identity changed')
            if receipt.get('phase')=='done':return receipt
            if inspect(intent['kind'],intent['payload']) is not True:
                if receipt.get('repair_attempts',0)!=0:raise RuntimeError('frozen repair budget exhausted; inspect outcome')
                receipt.update(repair_attempts=1,repair_actor_uid=os.getuid(),handover_operation_id=handover)
                ha.atomic(self.journal,receipt)
                if repair(intent['kind'],intent['payload']) is not True or inspect(intent['kind'],intent['payload']) is not True:
                    raise RuntimeError('frozen declarative repair not verified')
            receipt.update(phase='done',reconciled_frozen=True)
            ha.atomic(self.receipts/(operation+'.json'),receipt);ha.atomic(self.journal,receipt);return receipt

    def compact_receipts(self,observe):
        """Only discard completed receipts proven absent from a current checkpoint."""
        checkpoint=observe()
        if not isinstance(checkpoint,dict) or checkpoint.get('phase') not in ('active','fencing_pending'):
            raise RuntimeError('independent receipt retention checkpoint missing')
        if not isinstance(checkpoint.get('sha256'),str) or not re.fullmatch('[0-9a-f]{64}',checkpoint['sha256']):
            raise RuntimeError('receipt retention checkpoint digest missing')
        pending=checkpoint.get('records',{}).get('ha-effects.json',{}).get('intents',{})
        if not isinstance(pending,dict):raise RuntimeError('receipt retention intent inventory invalid')
        with self.lock():
            current=self.generation()
            if checkpoint.get('holder')!=current['holder'] or checkpoint.get('epoch')!=current['epoch']:
                raise RuntimeError('receipt retention generation differs')
            latest=json.loads(ha.protected(self.journal)) if os.path.lexists(self.journal) else {}
            removed=0
            for path in self.receipts.glob('*.json'):
                receipt=json.loads(ha.protected(path));operation_id(receipt.get('operation_id'))
                if receipt.get('phase') not in ('done','aborted_unconfirmed','aborted_after_changed_boot') or path.name!=receipt['operation_id']+'.json':
                    raise RuntimeError('receipt retention encountered invalid receipt')
                if receipt['operation_id'] not in pending and receipt['operation_id']!=latest.get('operation_id'):
                    path.unlink();removed+=1
            fd=os.open(self.receipts,os.O_DIRECTORY)
            try:os.fsync(fd)
            finally:os.close(fd)
            return removed

    def receipt(self,holder,epoch,source,source_epoch,sequence,operation,kind,payload):
        """A successor may inspect a predecessor's exact completed operation."""
        identity(holder,epoch);identity(source,source_epoch);operation_id(operation);validate_effect(kind,payload)
        digest=ha.digest(encoded({'holder':source,'epoch':source_epoch,'sequence':sequence,
                                  'operation_id':operation,'kind':kind,'payload':payload}))
        with self.lock():
            current=self.generation()
            if current['holder']!=holder or current['epoch']!=epoch:raise RuntimeError('receipt observer generation stale')
            saved=self.receipts/(operation+'.json')
            if os.path.lexists(saved):
                value=json.loads(ha.protected(saved))
                if value.get('request_sha256')!=digest:raise RuntimeError('original node receipt binding mismatch')
                return value
            if not os.path.lexists(self.journal):return None
            value=json.loads(ha.protected(self.journal))
            if value.get('operation_id')!=operation:
                if value.get('epoch')==source_epoch and value.get('sequence',0)>=sequence:
                    raise RuntimeError('prior operation receipt no longer available')
                return None
            if value.get('request_sha256')!=digest:raise RuntimeError('original node receipt binding mismatch')
            return value
