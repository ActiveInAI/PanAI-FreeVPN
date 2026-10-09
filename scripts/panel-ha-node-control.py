#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Native privileged control backed by independently authenticated authority reads.

This is never an SSH writer RPC action. It exposes no provider power operation,
role transfer, state overwrite, arbitrary command, or caller-supplied checkpoint.
"""
import importlib.util
import json
import os
from pathlib import Path
import sys


def sibling(name):
    spec=importlib.util.spec_from_file_location('node_control_'+name.replace('-','_'),Path(__file__).with_name(name+'.py'))
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module


ng=sibling('panel-ha-node-gate');client_module=sibling('panel-ha-client')
NODES={'USA-LAX-A1':'LAX','USA-IAD-A1':'IAD','NLD-AMS-A1':'AMS','NZL-AKL-A1':'AKL'}


class Control:
    def __init__(self,root='/var/lib/panai-node-authority',observer=None,executor=None):
        self.gate=ng.Gate(root);self.root=Path(root)
        policy=json.loads(ng.ha.protected(self.root/'node.json'))
        if set(policy)!={'schema','node'} or type(policy['schema']) is not int or policy['schema']!=1 or policy['node'] not in NODES:
            raise RuntimeError('canonical local node identity missing')
        self.node=policy['node'];self.observer=observer or client_module.Client('/etc/panai-node-authority/observer.json')
        if self.observer.caller!=NODES[self.node]:raise RuntimeError('independent node observer identity changed')
        if executor is None:
            base=Path('/opt/panai-panel')
            if not base.is_dir():base=Path(__file__).resolve().parents[1]/'panel-api'
            sys.path.insert(0,str(base));from panai_ha_effects import Executor
            executor=Executor(self.node)
        self.executor=executor

    def frozen(self,operation):
        metadata,raw=self.observer.request('handover_checkpoint',handover_operation_id=operation)
        value=client_module.rpc.authority.verify_transfer(raw,operation,metadata)
        return dict(metadata,records=value['records'])

    def snapshot(self):
        metadata,raw=self.observer.request('snapshot');value=json.loads(raw)
        ng.ha.verify_snapshot(raw,value['operation_id'],metadata['sha256'])
        return dict(metadata,records=value['records'])

    def reconcile(self,operation,repair=False):
        checkpoint=self.frozen(operation);verified=0
        for intent in sorted(checkpoint['records'].get('ha-effects.json',{}).get('intents',{}).values(),key=lambda item:item['sequence']):
            if intent['target']!=self.node:continue
            current=self.gate.generation()
            receipt=self.gate.receipt(current['holder'],current['epoch'],intent['source'],intent['source_epoch'],
                                     intent['sequence'],intent['operation_id'],intent['kind'],intent['payload'])
            if receipt is None:continue
            aborted=intent['kind']=='kick' and receipt.get('phase')=='aborted_unconfirmed' and receipt.get('safe_node_configuration_verified') is True
            if receipt.get('phase')!='done' and not aborted:
                self.gate.reconcile_frozen(operation,self.node,intent,self.frozen,self.executor.inspect,
                                           self.executor if repair else None)
            verified+=1
        return {'operation_id':operation,'node':self.node,'verified_intents':verified,'read_only_effect_inspection':not repair}

    def advance(self,operation):
        checkpoint=self.frozen(operation)
        ng.identity(checkpoint['holder'],checkpoint['epoch']);ng.identity(checkpoint['destination'],checkpoint['epoch']+1)
        result=self.gate.advance(checkpoint['holder'],checkpoint['epoch'],checkpoint['destination'],operation)
        return dict(result,node=self.node)

    def compact(self):
        def observe():
            metadata,raw=self.observer.request('node_intents');view=json.loads(raw)
            return dict(metadata,records={'ha-effects.json':view['record']})
        return {'node':self.node,'removed_terminal_receipts':self.gate.compact_receipts(observe)}

    def inspect(self):
        current=self.gate.generation();remote,_=self.observer.request('status')
        self.executor.verify_runtime_configuration()  # Actual config/runtime comparison; return no account inventory.
        pending=json.loads(ng.ha.protected(self.gate.journal)).get('phase') if self.gate.journal.exists() else None
        return {'node':self.node,'generation':current,'effect_phase':pending,'boot_ready':self.gate.boot_ready(),'runtime_ready':True,
                'authority_holder':remote['holder'],'authority_epoch':remote['epoch'],
                'authority_phase':remote['phase'],'authority_revision':remote['revision']}


def main():
    import argparse,signal
    parser=argparse.ArgumentParser();parser.add_argument('action',choices=['inspect','reconcile-frozen','repair-frozen','advance-frozen','compact'])
    parser.add_argument('operation',nargs='?');args=parser.parse_args()
    if os.getuid()!=0:raise RuntimeError('native root control required')
    if args.action in ('reconcile-frozen','repair-frozen','advance-frozen'):ng.operation_id(args.operation)
    elif args.operation is not None:raise RuntimeError('unexpected node control operation')
    signal.alarm(55);control=Control()
    if args.action=='inspect':result=control.inspect()
    elif args.action=='reconcile-frozen':result=control.reconcile(args.operation)
    elif args.action=='repair-frozen':result=control.reconcile(args.operation,repair=True)
    elif args.action=='advance-frozen':result=control.advance(args.operation)
    else:result=control.compact()
    print(json.dumps(result,allow_nan=False))


if __name__=='__main__':
    try:main()
    except Exception:raise SystemExit('node authority control not verified; preserve pending state and do not replay effects')
