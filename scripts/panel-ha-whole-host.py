#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Whole-LAX-host takeover from independently committed state and power proof.

No source SSH or live source export is required. Pending actions are reconciled
by their original identities. An incomplete attempt is latched, never replayed.
"""
import importlib.util
import json
import os
from pathlib import Path
import time


def sibling(name):
    spec=importlib.util.spec_from_file_location('whole_'+name.replace('-','_'),Path(__file__).with_name(name+'.py'))
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module


ha=sibling('panel-ha-control');authority=sibling('panel-ha-authority')


class Transition:
    def __init__(self,root,backend):self.root=Path(root);self.backend=backend
    def execute(self,operation):
        authority.operation_id(operation);directory=self.root/'operations'/operation/'whole-host'
        with self.backend.operation_lock():
            journal=directory/'journal.json'
            if os.path.lexists(journal):raise RuntimeError('existing whole-host attempt requires reconciliation; no replay')
            initial=self.backend.preflight(operation)
            if initial.get('holder')!='LAX' or initial.get('phase')!='active':raise RuntimeError('canonical primary role not active')
            directory.mkdir(parents=True,mode=0o700)
            value={'operation_id':operation,'actor_uid':os.getuid(),'source':'LAX','destination':'IAD',
                   'source_epoch':initial['epoch'],'frozen_revision':initial['revision'],'frozen_commit_sha256':initial['sha256']}
            def phase(name,**extra):
                value.update(extra,phase=name);ha.atomic(journal,value)
            phase('freeze_pending')
            self.backend.freeze(operation,initial['epoch'],initial['revision'])
            frozen=self.backend.frozen(operation)
            if any(frozen[key]!=initial[key] for key in ('holder','epoch','revision')) or frozen['commit_sha256']!=initial['sha256']:
                raise RuntimeError('frozen authoritative checkpoint changed')
            phase('physical_fence_pending')
            proof=self.backend.isolate(operation,frozen)
            self.verify_physical(proof,operation,frozen)
            phase('nodes_pending',physical_binding_sha256=proof['binding_sha256'])
            self.backend.reconcile_nodes(operation,frozen)
            self.backend.advance_nodes(operation,frozen)
            self.verify_physical(self.backend.physical_proof(operation),operation,frozen)
            phase('authority_activation_pending')
            promoted=self.backend.promote(operation)
            if promoted.get('holder')!='IAD' or promoted.get('epoch')!=initial['epoch']+1 or promoted.get('phase')!='active' or promoted.get('sha256')!=initial['sha256']:
                raise RuntimeError('destination authoritative role not verified')
            phase('projection_pending',authority_epoch=promoted['epoch'])
            self.backend.restore_destination(operation,proof,promoted)
            phase('service_activation_pending')
            self.backend.activate_destination(operation)
            if self.backend.destination_healthy(operation) is not True:raise RuntimeError('actual destination service not verified')
            self.verify_physical(self.backend.physical_proof(operation),operation,frozen)
            current=self.backend.current_state()
            if current['holder']!='IAD' or current['epoch']!=promoted['epoch'] or current['phase']!='active' or current['revision']<initial['revision']:
                raise RuntimeError('destination current committed state not verified')
            self.backend.commit_role(operation,current)
            phase('active',snapshot_sha256=current['sha256'],current_revision=current['revision'])
            return dict(value,acknowledged_state_loss=0)

    @staticmethod
    def verify_physical(proof,operation,frozen):
        if (not isinstance(proof,dict) or proof.get('operation_id')!=operation
                or proof.get('proof_kind')!='provider_vm_stopped' or proof.get('power_state')!='stopped'
                or proof.get('revision')!=frozen['revision'] or proof.get('commit_sha256')!=frozen['commit_sha256']
                or not isinstance(proof.get('binding_sha256'),str) or len(proof['binding_sha256'])!=64):
            raise RuntimeError('fresh physical source proof differs from committed checkpoint')

import fcntl
import shlex
import subprocess
import socket
from contextlib import contextmanager


def primary_healthy():
    """Pure bounded read-only observer; never import a production monitor script."""
    for attempt in range(3):
        result=subprocess.run(['curl','--fail','--noproxy','*','--resolve','vpn.arch-gpt.com:443:93.179.112.188',
            '--connect-timeout','4','--max-time','8','-sS','https://vpn.arch-gpt.com/healthz'],capture_output=True,timeout=10)
        if result.returncode==0:
            try:
                if json.loads(result.stdout).get('version'):return True
            except ValueError:pass
    return False


class NativeBackend:
    def __init__(self):
        transition=sibling('panel-ha-transition');self.native=transition.NativeBackend()
        if self.native.address!='45.11.230.84':raise RuntimeError('whole-host controller must run on canonical IAD')
        self.control=self.native.control;self.root=self.control.root
        self.policy=json.loads(ha.protected(self.control.data/'whole-host-policy.json'))
        required={'schema','enabled','source','destination','authority','authority_management_key','known_hosts','source_readiness_sha256'}
        if (set(self.policy)!=required or type(self.policy['schema']) is not int or self.policy['schema']!=1
                or type(self.policy['enabled']) is not bool or self.policy['source']!='LAX'
                or self.policy['destination']!='IAD' or self.policy['authority']!='185.239.69.219'):
            raise RuntimeError('invalid canonical whole-host control policy')
        client=sibling('panel-ha-client');self.client_module=client
        self.client=client.Client('/etc/panai-panel/ha-authority-client.json')
        self.provider_module=sibling('panel-provider-fence');self.provider=self.provider_module.Provider()
        self.backend=None;self.frozen_value=None

    @contextmanager
    def operation_lock(self):
        fd=os.open(self.root/'whole-host.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'a') as stream:
            info=os.fstat(stream.fileno())
            if info.st_uid!=os.getuid() or info.st_mode&0o077:raise RuntimeError('unsafe whole-host lock')
            fcntl.flock(stream,fcntl.LOCK_EX|fcntl.LOCK_NB);yield

    def authority_command(self,action,operation=None,epoch=None,revision=None):
        words=['/usr/bin/python3','/usr/local/lib/panai-panel/panel-ha-authority-control.py',action]
        if operation:words.append(operation)
        if epoch is not None:words+=['--epoch',str(epoch),'--revision',str(revision)]
        args=['ssh','-F','/dev/null','-i',self.policy['authority_management_key'],'-o','IdentitiesOnly=yes','-o','BatchMode=yes',
              '-o','StrictHostKeyChecking=yes','-o','GlobalKnownHostsFile=/dev/null',
              '-o','UserKnownHostsFile='+self.policy['known_hosts'],'-o','ConnectTimeout=6',
              'root@'+self.policy['authority'],shlex.join(words)]
        result=subprocess.run(args,capture_output=True,timeout=58)
        if result.returncode:raise RuntimeError('authority action not confirmed; reconcile original operation')
        return json.loads(result.stdout)

    def preflight(self,operation):
        if self.policy['enabled'] is not True:raise RuntimeError('whole-host takeover is not armed')
        if self.native.peer!='93.179.112.188':raise RuntimeError('canonical source observer binding changed')
        self.control.verified_policy()
        marker=self.control.marker()
        if (self.control.state()!=ha.STOPPED or not marker or marker.get('phase')!='writers_stopped'
                or os.path.lexists(self.root/'ACTIVE')):
            raise RuntimeError('standby writer is not safely stopped or has an unresolved role')
        path=self.control.data/'whole-host-readiness.json';raw=ha.protected(path)
        if ha.digest(raw)!=self.policy['source_readiness_sha256']:raise RuntimeError('reviewed source readiness changed')
        readiness=json.loads(raw)
        fields=('all_registered_writers_transactional','source_epoch_startup_guard_verified',
                'node_epoch_gate_verified','committed_authority_verified','independent_control_verified')
        if readiness.get('source')!='LAX' or readiness.get('destination')!='IAD' or any(readiness.get(field) is not True for field in fields):
            raise RuntimeError('whole-host readiness incomplete')
        # Two independent observations are required; absence of SSH alone is insufficient.
        if primary_healthy():raise RuntimeError('standby sees a healthy primary')
        try:
            with socket.create_connection(('93.179.112.188',22),timeout=3):ssh_reachable=True
        except OSError:ssh_reachable=False
        if ssh_reachable:raise RuntimeError('primary SSH reachable; whole-host power fence refused')
        remote=self.authority_command('observe')
        if remote.get('independent_primary_unhealthy') is not True:raise RuntimeError('independent authority sees a healthy primary')
        if remote.get('independent_source_ssh_unavailable') is not True:raise RuntimeError('independent authority can reach source SSH')
        local,_=self.client.request('status')
        if any(local[key]!=remote[key] for key in ('holder','epoch','revision','phase','sha256')):
            raise RuntimeError('independent authority observations changed')
        self.readiness=readiness;return local

    def freeze(self,operation,epoch,revision):return self.authority_command('freeze',operation,epoch,revision)
    def frozen(self,operation):
        metadata,raw=self.client.request('handover_checkpoint',handover_operation_id=operation)
        self.client_module.rpc.authority.verify_transfer(raw,operation,metadata)
        self.frozen_value=metadata;return metadata

    def fence_readiness(self,operation):
        current=self.frozen(operation);observed=self.authority_command('observe')
        return {'operation_id':operation,'source':'LAX','primary_unhealthy':True,
                'independent_observer_unhealthy':observed.get('independent_primary_unhealthy') is True,
                'startup_writer_guard_verified':self.readiness['source_epoch_startup_guard_verified'],
                'committed_checkpoint_frozen':current['phase']=='fencing_pending','destination_ready':self.control.state()==ha.STOPPED,
                'revision':current['revision'],'commit_sha256':current['commit_sha256']}

    def isolate(self,operation,frozen):
        return self.provider_module.Fence(self.root,self.provider,self.fence_readiness).execute(operation)
    def physical_proof(self,operation):
        proof=json.loads(ha.protected(self.root/'operations'/operation/'provider-fence'/'journal.json'))
        observed=self.provider.inspect()
        if observed['binding_sha256']!=proof['binding_sha256'] or observed['power_state']!='stopped':
            raise RuntimeError('current provider power proof not verified')
        return dict(proof,power_state=observed['power_state'],observed_at=observed['observed_at'])

    def node_command(self,node,action,operation):
        address={'USA-IAD-A1':'45.11.230.84','NLD-AMS-A1':'185.239.69.219','NZL-AKL-A1':'194.5.147.41'}[node]
        words=['/usr/bin/python3','/usr/local/lib/panai-panel/panel-ha-node-control.py',action,operation]
        if node=='USA-IAD-A1':args=words
        else:args=['ssh','-F','/dev/null','-i',self.native.key,'-o','IdentitiesOnly=yes','-o','BatchMode=yes',
            '-o','StrictHostKeyChecking=yes','-o','ConnectTimeout=6','root@'+address,shlex.join(words)]
        result=subprocess.run(args,capture_output=True,timeout=58)
        if result.returncode:raise RuntimeError('node control action not confirmed; inspect original operation')
        return json.loads(result.stdout)
    def reconcile_nodes(self,operation,frozen):
        for node in ('USA-IAD-A1','NLD-AMS-A1','NZL-AKL-A1'):self.node_command(node,'repair-frozen',operation)
    def advance_nodes(self,operation,frozen):
        for node in ('USA-IAD-A1','NLD-AMS-A1','NZL-AKL-A1'):
            result=self.node_command(node,'advance-frozen',operation)
            if result.get('holder')!='IAD' or result.get('epoch')!=frozen['epoch']+1 or result.get('operation_id')!=operation:
                raise RuntimeError('node generation advance not verified')
    def promote(self,operation):return self.authority_command('complete',operation)

    def restore_destination(self,operation,proof,promoted):
        self.native.stop_destination(operation)
        sys_path='/opt/panai-panel'
        import sys
        sys.path.insert(0,sys_path);import panai_ha_state
        policy={'schema':1,'enabled':True,'holder':'IAD','epoch':promoted['epoch'],
                'client_config':'/etc/panai-panel/ha-authority-client.json'}
        ha.atomic(self.control.data/'ha-state-policy.json',policy)
        self.backend=panai_ha_state.get_backend()
        if self.backend is None:raise RuntimeError('destination synchronous writer not configured')
        self.backend.restore_generation(operation,lambda:self.control.state()==ha.STOPPED and self.control.marker().get('phase')=='writers_stopped')
        self.backend.initialize_isolation(operation,'USA-LAX-A1',lambda op:self.physical_proof(op))
        self.backend.recover_predecessor_effects()
        self.control.verified_policy()

    def activate_destination(self,operation):
        with self.native.controller_lock(),self.control.exclusive(time.monotonic()+5):
            if self.control.state()!=ha.STOPPED or self.control.marker().get('operation_id')!=operation:
                raise RuntimeError('destination stop transaction changed')
            current=self.current_state()
            ha.atomic(self.root/'ACTIVE',{'operation_id':operation,'phase':'activation_pending',
                                         'snapshot_sha256':current['sha256'],'authority_epoch':current['epoch']})
            archive=self.root/'operations'/operation/'whole-host'/'fence-before-activation.json'
            ha.durable_move(self.control.fence,archive)
        self.native.start_destination(operation)
    def destination_healthy(self,operation):return self.native.destination_healthy(operation)
    def current_state(self):return self.client.request('status')[0]
    def commit_role(self,operation,current):
        ha.atomic(self.root/'ACTIVE',{'operation_id':operation,'phase':'active','snapshot_sha256':current['sha256'],
                                     'authority_epoch':current['epoch'],'whole_host':True})


def main():
    import argparse
    parser=argparse.ArgumentParser();parser.add_argument('operation');args=parser.parse_args()
    if os.getuid()!=0:raise RuntimeError('native root whole-host control required')
    authority.operation_id(args.operation);backend=NativeBackend()
    print(json.dumps(Transition(backend.root,backend).execute(args.operation),allow_nan=False))


if __name__=='__main__':
    try:main()
    except Exception:raise SystemExit('whole-host takeover not confirmed; preserve frozen transaction, no replay')
