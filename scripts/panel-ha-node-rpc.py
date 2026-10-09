#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""SSH forced-command receiver; only bounded, declarative node intents."""
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import signal
import sys

_spec=importlib.util.spec_from_file_location('node_rpc_gate',Path(__file__).with_name('panel-ha-node-gate.py'))
gate_module=importlib.util.module_from_spec(_spec);_spec.loader.exec_module(gate_module)
NODES={'USA-LAX-A1':'93.179.112.188','USA-IAD-A1':'45.11.230.84',
       'NLD-AMS-A1':'185.239.69.219','NZL-AKL-A1':'194.5.147.41'}
CALLERS={'LAX':NODES['USA-LAX-A1'],'IAD':NODES['USA-IAD-A1']}
COMMAND='panai-node-effect-v1'


def unique(pairs):
    result={}
    for key,value in pairs:
        if key in result:raise RuntimeError('duplicate node frame key')
        result[key]=value
    return result


def authenticate(caller,node,environment):
    if caller not in CALLERS or node not in NODES or environment.get('SSH_ORIGINAL_COMMAND')!=COMMAND:
        raise RuntimeError('node RPC caller identity missing')
    fields=environment.get('SSH_CONNECTION','').split()
    if len(fields)!=4 or str(ipaddress.ip_address(fields[0]))!=CALLERS[caller] or str(ipaddress.ip_address(fields[2]))!=NODES[node]:
        raise RuntimeError('node RPC source or destination differs from pin')
    if any(not port.isdigit() or not 1<=int(port)<=65535 for port in (fields[1],fields[3])):
        raise RuntimeError('node RPC connection ports invalid')


def dispatch(gate,executor,caller,node,value):
    if isinstance(value,dict) and value.get('action')=='boot-proof':
        if (set(value)!={'schema','action','holder','epoch'} or type(value['schema']) is not int
                or value['schema']!=1 or value['holder']!=caller):
            raise RuntimeError('invalid node boot observation frame')
        gate_module.identity(caller,value['epoch']);generation=gate.generation()
        if generation['holder']!=caller or generation['epoch']!=value['epoch'] or not gate.boot_ready():
            raise RuntimeError('node boot observation generation not ready')
        result=executor.boot_proof()
        if (not isinstance(result,dict) or result.get('node')!=node or result.get('phase')!='ready'
                or result.get('checkpoint',{}).get('holder')!=caller
                or result.get('checkpoint',{}).get('epoch')!=value['epoch']):
            raise RuntimeError('fresh boot observation differs from current generation')
        return {'schema':1,'action':'boot-proof','result':result}
    if not isinstance(value,dict) or set(value)!={'schema','action','holder','epoch','intent'} or type(value['schema']) is not int or value['schema']!=1:
        raise RuntimeError('invalid node RPC frame')
    if value['holder']!=caller:raise RuntimeError('node RPC holder mismatch')
    gate_module.identity(caller,value['epoch']);intent=value['intent']
    required={'operation_id','sequence','source','source_epoch','kind','target','payload'}
    if not isinstance(intent,dict) or set(intent)!=required or intent['target']!=node:
        raise RuntimeError('invalid committed intent identity')
    gate_module.identity(intent['source'],intent['source_epoch']);gate_module.operation_id(intent['operation_id'])
    if type(intent['sequence']) is not int or intent['sequence']<1 or intent['source_epoch']>value['epoch']:
        raise RuntimeError('invalid node intent sequence or source generation')
    gate_module.validate_effect(intent['kind'],intent['payload'])
    args=(caller,value['epoch'],intent['sequence'],intent['operation_id'],intent['kind'],intent['payload'])
    if value['action']=='receipt':
        result=gate.receipt(caller,value['epoch'],intent['source'],intent['source_epoch'],
            intent['sequence'],intent['operation_id'],intent['kind'],intent['payload'])
    elif value['action'] in ('apply','reconcile'):
        if intent['source']!=caller or intent['source_epoch']!=value['epoch']:
            raise RuntimeError('predecessor intent must be reconciled before generation adoption')
        if value['action']=='apply':result=gate.apply(*args,execute=executor)
        else:result=gate.reconcile(*args,inspect=executor.inspect)
    else:raise RuntimeError('node RPC action not permitted')
    return {'schema':1,'action':value['action'],'operation_id':intent['operation_id'],'result':result}


def main():
    import argparse
    parser=argparse.ArgumentParser();parser.add_argument('--caller',choices=tuple(CALLERS),required=True)
    parser.add_argument('--node',choices=tuple(NODES),required=True);args=parser.parse_args()
    if os.getuid()!=0:raise RuntimeError('root-owned node RPC required')
    signal.alarm(40);authenticate(args.caller,args.node,os.environ)
    raw=sys.stdin.buffer.read(3*1024*1024+1)
    if len(raw)>3*1024*1024:raise RuntimeError('node frame exceeds bound')
    value=json.loads(raw,object_pairs_hook=unique)
    modules=Path('/opt/panai-panel')
    if not modules.is_dir():modules=Path(__file__).resolve().parents[1]/'panel-api'
    sys.path.insert(0,str(modules))
    from panai_ha_effects import Executor
    gate=gate_module.Gate('/var/lib/panai-node-authority')
    result=dispatch(gate,Executor(args.node),args.caller,args.node,value)
    print(json.dumps(result,allow_nan=False))


if __name__=='__main__':
    try:main()
    except Exception:raise SystemExit('node effect refused or incomplete; inspect original receipt, no replay')
