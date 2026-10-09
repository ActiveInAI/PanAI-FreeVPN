#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Native privileged authority control; no writer RPC role or power actions."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import socket
import sys


def sibling(name):
    spec=importlib.util.spec_from_file_location('authority_control_'+name.replace('-','_'),Path(__file__).with_name(name+'.py'))
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module


a=sibling('panel-ha-authority');p=sibling('panel-provider-fence')


def verify_readiness(policy,path='/etc/panai-panel/whole-host-readiness.json'):
    raw=a.ha.protected(Path(path))
    if a.ha.digest(raw)!=policy.get('source_readiness_sha256'):
        raise RuntimeError('independent authority readiness digest changed')
    value=json.loads(raw)
    fields=('all_registered_writers_transactional','source_epoch_startup_guard_verified',
            'node_epoch_gate_verified','committed_authority_verified','independent_control_verified')
    if (value.get('source')!='LAX' or value.get('destination')!='IAD'
            or any(value.get(field) is not True for field in fields)):
        raise RuntimeError('independent authority readiness incomplete')
    return value


class Control:
    def __init__(self,store,provider,inspect_node,policy):
        self.store=store;self.provider=provider;self.inspect_node=inspect_node;self.policy=policy

    def observe(self):
        result=subprocess.run(['curl','--fail','--noproxy','*','--resolve','vpn.arch-gpt.com:443:93.179.112.188',
            '--connect-timeout','4','--max-time','8','-sS','https://vpn.arch-gpt.com/healthz'],capture_output=True,timeout=10)
        healthy=False
        if result.returncode==0:
            try:healthy=bool(json.loads(result.stdout).get('version'))
            except ValueError:pass
        try:
            with socket.create_connection(('93.179.112.188',22),timeout=3):ssh_unavailable=False
        except OSError:ssh_unavailable=True
        return dict(self.store.status(),independent_primary_unhealthy=not healthy,
                    independent_source_ssh_unavailable=ssh_unavailable)

    def freeze(self,operation,epoch,revision):
        if self.policy.get('enabled') is not True or self.policy.get('source')!='LAX' or self.policy.get('destination')!='IAD':
            raise RuntimeError('whole-host authority control not armed')
        observed=self.observe()
        if observed['independent_primary_unhealthy'] is not True:raise RuntimeError('independent observer sees a healthy primary')
        if observed['independent_source_ssh_unavailable'] is not True:raise RuntimeError('primary is reachable through SSH; whole-host fencing refused')
        return self.store.begin_handover(operation,'LAX','IAD',epoch,revision)

    def verify_fence(self,operation,source,epoch,revision,digest):
        if source!='LAX' or self.policy.get('enabled') is not True:return False
        observed=self.provider.inspect()
        if observed.get('power_state')!='stopped':return False
        frozen=self.store.handover_snapshot(operation)
        if frozen['holder']!=source or frozen['epoch']!=epoch or frozen['revision']!=revision or frozen['commit_sha256']!=digest:
            return False
        for node in ('USA-IAD-A1','NLD-AMS-A1','NZL-AKL-A1'):
            current=self.inspect_node(node)
            if (current.get('node')!=node or current.get('generation',{}).get('holder')!='IAD'
                    or current['generation'].get('epoch')!=epoch+1 or current['generation'].get('operation_id')!=operation
                    or current.get('boot_ready') is not True
                    or current.get('runtime_ready') is not True
                    or current.get('effect_phase') not in (None,'done','aborted_unconfirmed')):
                return False
        return self.provider.inspect().get('power_state')=='stopped'

    def complete(self,operation):
        return self.store.complete_handover(operation,self.verify_fence)


def main():
    import argparse,signal
    parser=argparse.ArgumentParser();parser.add_argument('action',choices=['observe','freeze','complete'])
    parser.add_argument('operation',nargs='?');parser.add_argument('--epoch',type=int);parser.add_argument('--revision',type=int)
    args=parser.parse_args()
    if os.getuid()!=0:raise RuntimeError('native root authority control required')
    signal.alarm(55)
    policy=json.loads(a.ha.protected(Path('/etc/panai-authority-control.json')))
    required={'schema','enabled','source','destination','node_ssh_key','known_hosts','source_readiness_sha256'}
    if set(policy)!=required or type(policy['schema']) is not int or policy['schema']!=1 or type(policy['enabled']) is not bool:
        raise RuntimeError('invalid protected whole-host authority policy')
    verify_readiness(policy)
    addresses={'USA-IAD-A1':'45.11.230.84','NLD-AMS-A1':'185.239.69.219','NZL-AKL-A1':'194.5.147.41'}
    def inspect(node):
        if node=='NLD-AMS-A1':command=['/usr/bin/python3',str(Path(__file__).with_name('panel-ha-node-control.py')),'inspect']
        else:
            command=['ssh','-F','/dev/null','-i',policy['node_ssh_key'],'-o','IdentitiesOnly=yes','-o','BatchMode=yes',
                '-o','StrictHostKeyChecking=yes','-o','GlobalKnownHostsFile=/dev/null','-o','UserKnownHostsFile='+policy['known_hosts'],
                '-o','ConnectTimeout=5','root@'+addresses[node],'/usr/bin/python3 /usr/local/lib/panai-panel/panel-ha-node-control.py inspect']
        result=subprocess.run(command,capture_output=True,timeout=12)
        if result.returncode:raise RuntimeError('independent node generation not verified')
        return json.loads(result.stdout)
    control=Control(a.Authority('/var/lib/panai-panel-authority'),p.Provider('/etc/panai-panel/provider-fence.json'),inspect,policy)
    if args.action=='observe':result=control.observe()
    elif args.action=='freeze':
        a.operation_id(args.operation);a.integer(args.epoch,1);a.integer(args.revision)
        result=control.freeze(args.operation,args.epoch,args.revision)
    else:a.operation_id(args.operation);result=control.complete(args.operation)
    print(json.dumps(result,allow_nan=False))


if __name__=='__main__':
    try:main()
    except Exception:raise SystemExit('independent authority control not verified; preserve frozen state, no role replay')
