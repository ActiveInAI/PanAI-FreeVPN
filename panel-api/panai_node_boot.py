#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Restore forwarding from an authenticated committed checkpoint before Xray starts.

This never grants panel writer authority. A recovered former primary retains its
old panel epoch and cannot become a writer by rebooting. Only native root startup
may join a proven isolated node after observing a changed kernel boot identity.
"""
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import uuid
import panai_ha_state as state
import panai_ha_effects as effects
import panai_admin as admin
import panai_identity
import panai_subscriptions
from panai_transport import managed_inbounds
from node_policy import nodes_for_user,node_code


def kernel_boot():return Path('/proc/sys/kernel/random/boot_id').read_text().strip()


def xray_stopped():
    result=subprocess.run(['systemctl','show','xray','--property=MainPID','--value'],capture_output=True,text=True,timeout=5)
    return result.returncode==0 and result.stdout.strip()=='0'


class Boot:
    def __init__(self,gate,observer,executor,boot_id=kernel_boot,stopped=xray_stopped):
        self.gate=gate;self.observer=observer;self.executor=executor;self.boot_id=boot_id;self.stopped=stopped
        self.protocol=state.load_protocol();self.identity=gate.root/'boot-identity.json'
        self.marker=gate.root/'boot-status.json';self.projection=gate.root/'boot-projection.json'

    def snapshot(self):
        metadata,raw=self.observer.request('snapshot')
        value=json.loads(raw);self.gate.ha.verify_snapshot(raw,value['operation_id'],metadata['sha256'])
        if metadata.get('phase')!='active':raise RuntimeError('committed writer role not active; forwarding startup refused')
        return metadata,value['records']

    def desired(self,metadata,records):
        roster=records.get('roster.json');cfg=records.get('panel-shared-config.json')
        if not isinstance(roster,dict) or not isinstance(cfg,dict):raise RuntimeError('canonical boot configuration missing')
        node=self.executor.node
        own=next((item for item in cfg.get('nodes',[]) if node_code(item)==node),None)
        if own is None or own.get('address')!=effects.NODES[node]:raise RuntimeError('canonical node identity changed')
        if 'web_host' in own and bool(own['web_host'])!=self.executor.web_host:
            raise RuntimeError('canonical web hosting role differs from trusted node identity')
        current,ib,info=self.executor.config_value();existing=ib['settings'].get('clients',[])
        path=self.gate.root/'managed-users.json'
        managed=set(json.loads(self.gate.ha.protected(path))) if path.exists() else set(roster)
        managed.update(roster)
        clients=[copy.deepcopy(item) for item in existing if item.get('id') not in managed]
        by_uid={item.get('id'):item for item in existing}
        subscriptions={}
        for uid,meta in roster.items():
            if any(node_code(candidate)==node for candidate in nodes_for_user(cfg,meta)):
                alias=panai_identity.email_for(uid,meta)
                if panai_identity.is_uuid(alias):raise RuntimeError('credential-shaped forwarding alias requires controlled migration')
                wanted=copy.deepcopy(by_uid.get(uid,{'id':uid}));wanted['email']=alias;clients.append(wanted)
            if meta.get('subid'):
                if not re.fullmatch('u[0-9a-f]{8,32}',meta['subid']):raise RuntimeError('canonical subscription identifier invalid')
                links,full=panai_subscriptions.render(uid,meta,cfg)
                subscriptions[meta['subid']]={'subid':meta['subid'],'links':links,'config':full,'present':True}
        blocks=records.get('ip-blocklist.json',{});throttle=records.get('ip-throttle.json',{})
        hard,soft=admin.tier_split(throttle,node)
        def split(values,version):
            import ipaddress
            return sorted(str(ipaddress.ip_address(address)) for address in values if ipaddress.ip_address(address).version==version)
        addresses=[item['address'] for item in cfg['nodes']]
        firewall={key:split(values,version) for key,values,version in (
            ('block4',blocks,4),('block6',blocks,6),('throttle4',soft,4),('throttle6',soft,6),
            ('slow4',hard,4),('slow6',hard,6),('node4',addresses,4),('node6',addresses,6))}
        # Use the most recent committed complete firewall intent if one is waiting.
        pending=[item for item in records.get('ha-effects.json',{}).get('intents',{}).values()
                 if item['target']==node and item['kind']=='firewall']
        if pending:firewall=copy.deepcopy(max(pending,key=lambda item:item['sequence'])['payload'])
        managed_tags={item['tag'] for item in managed_inbounds(current)}
        current['inbounds']=[dict(item,settings=dict(item['settings'],clients=[dict(c,flow='xtls-rprx-vision') for c in clients] if item.get('tag')=='vless-vision' else copy.deepcopy(clients))) if item.get('tag') in managed_tags else item for item in current['inbounds']]
        projection={'schema':1,'node':node,'checkpoint':metadata,'clients':clients,'subscriptions':subscriptions,
                    'firewall':firewall,'covered_sequence':records.get('ha-effects.json',{}).get('next_sequence',1)-1}
        return current,info,sorted(managed),projection

    def prepare(self):
        metadata,records=self.snapshot();node=self.executor.node;now=self.boot_id()
        if not self.stopped():raise RuntimeError('Xray still running; boot preparation refused')
        with self.gate.lock():
            generation=self.gate.generation();prior=json.loads(self.gate.ha.protected(self.identity))
            changed=generation['holder']!=metadata['holder'] or generation['epoch']!=metadata['epoch']
            if changed:
                isolated=records.get('ha-node-status.json',{}).get('nodes',{}).get(node,{})
                if (prior.get('boot_id')==now or generation['epoch']>=metadata['epoch']
                        or isolated.get('phase')!='isolated' or isolated.get('declared_by')!=metadata['holder']
                        or isolated.get('declared_epoch')!=metadata['epoch']):
                    raise RuntimeError('returning node lacks changed-boot and committed isolation proof')
                self.protocol.rpc.authority.operation_id(isolated.get('operation_id'))
            current,info,managed,projection=self.desired(metadata,records)
            self.gate.ha.atomic(self.marker,{'phase':'preparing','boot_id':now,'checkpoint':metadata})
            effects.atomic_bytes(self.executor.config,json.dumps(current,ensure_ascii=False,indent=2).encode(),
                                 stat.S_IMODE(info.st_mode),info.st_uid,info.st_gid)
            for payload in projection['subscriptions'].values():self.executor.subscription(payload)
            for path in self.executor.sub_dir.iterdir():
                match=re.fullmatch(r'(u[0-9a-f]{8,32})(?:\.json)?',path.name)
                if match and match[1] not in projection['subscriptions']:
                    self.executor.subscription({'subid':match[1],'links':'','config':'','present':False})
            self.executor.firewall(projection['firewall'])
            self.gate.ha.atomic(self.gate.root/'managed-users.json',managed)
            self.gate.ha.atomic(self.projection,projection)
            if changed:
                # The new kernel cannot retain predecessor commands or connections.
                if self.gate.journal.exists():
                    old=json.loads(self.gate.ha.protected(self.gate.journal))
                    old.update(phase='aborted_after_changed_boot',boot_checkpoint_sha256=metadata['sha256'])
                    self.gate.ha.atomic(self.gate.receipts/(old['operation_id']+'.json'),old)
                    self.gate.ha.atomic(self.gate.journal,old)
                self.gate.ha.atomic(self.gate.policy,{'holder':metadata['holder'],'epoch':metadata['epoch'],
                                                     'operation_id':isolated['operation_id']})
            self.gate.ha.atomic(self.identity,{'boot_id':now})
            self.gate.ha.atomic(self.marker,{'phase':'prepared','boot_id':now,'checkpoint':metadata,
                                            'covered_sequence':projection['covered_sequence']})
        return {'node':node,'phase':'prepared','epoch':metadata['epoch'],'revision':metadata['revision']}

    def verify(self):
        with self.gate.lock():
            projection=json.loads(self.gate.ha.protected(self.projection));marker=json.loads(self.gate.ha.protected(self.marker))
            if marker.get('boot_id')!=self.boot_id() or marker.get('phase') not in ('prepared','ready'):
                raise RuntimeError('boot verification identity changed')
            checkpoint=projection['checkpoint'];generation=self.gate.generation()
            if generation['holder']!=checkpoint['holder'] or generation['epoch']!=checkpoint['epoch']:
                raise RuntimeError('forwarding generation changed')
            receipt,_=self.observer.request('checkpoint_receipt',checkpoint_operation_id=checkpoint['checkpoint_operation_id'])
            if (any(receipt.get(key)!=checkpoint.get(key) for key in ('holder','epoch','revision','sha256','checkpoint_operation_id'))
                    or receipt.get('covered_sequence')!=projection['covered_sequence']):
                raise RuntimeError('boot restoration coverage not bound to committed checkpoint')
            expected={client.get('email',client['id']):client['id'] for client in projection['clients']}
            config,inbound,_=self.executor.config_value()
            canonical=lambda clients:sorted(json.dumps(client,sort_keys=True,allow_nan=False) for client in clients)
            if canonical(inbound['settings'].get('clients',[]))!=canonical(projection['clients']):
                raise RuntimeError('boot persistent account configuration not verified')
            for item in managed_inbounds(config):
                if canonical(item['settings'].get('clients',[]))!=canonical(projection['clients']):
                    raise RuntimeError('boot transport account configuration not verified')
            if len(expected)!=len(projection['clients']) or self.executor.runtime_users()!=expected:
                raise RuntimeError('boot runtime account inventory not verified')
            for payload in projection['subscriptions'].values():
                if self.executor.inspect_subscription(payload) is not True:raise RuntimeError('boot subscription not verified')
            if self.executor.inspect_firewall(projection['firewall']) is not True:raise RuntimeError('boot kernel policy not verified')
            status,_=self.observer.request('status')
            if status['phase']!='active' or status['holder']!=checkpoint['holder'] or status['epoch']!=checkpoint['epoch']:
                raise RuntimeError('boot authority generation no longer current')
            marker.update(phase='ready',node=self.executor.node,configuration_verified=True,
                          subscriptions_verified=True,kernel_verified=True)
            self.gate.ha.atomic(self.marker,marker)
            return marker

    def recover_prepare(self):
        """Resume only an exact same-kernel, still-stopped declarative preparation."""
        marker=json.loads(self.gate.ha.protected(self.marker))
        if marker.get('phase') not in ('preparing','prepared') or marker.get('boot_id')!=self.boot_id() or not self.stopped():
            raise RuntimeError('boot preparation recovery identity not verified')
        current,_=self.observer.request('status');prior=marker.get('checkpoint',{})
        if current['phase']!='active' or any(current[key]!=prior.get(key) for key in ('holder','epoch')):
            raise RuntimeError('boot preparation generation changed')
        return self.prepare()  # Restore current canonical desired state; never repeat a disconnect.


def main():
    import argparse,signal
    parser=argparse.ArgumentParser();parser.add_argument('action',choices=['prepare','recover-prepare','verify']);args=parser.parse_args()
    if os.getuid()!=0:raise RuntimeError('root startup required')
    signal.alarm(55);ng=state.load_node_protocol();gate=ng.Gate('/var/lib/panai-node-authority')
    policy=json.loads(ng.ha.protected(gate.root/'node.json'));protocol=state.load_protocol()
    observer=protocol.Client('/etc/panai-node-authority/observer.json')
    expected={'USA-LAX-A1':'LAX','USA-IAD-A1':'IAD','NZL-AKL-A1':'AKL'}
    if observer.caller!=expected.get(policy['node']):raise RuntimeError('startup observer identity differs')
    boot=Boot(gate,observer,effects.Executor(policy['node']))
    result=boot.prepare() if args.action=='prepare' else boot.recover_prepare() if args.action=='recover-prepare' else boot.verify()
    print(json.dumps(result,allow_nan=False))


if __name__=='__main__':
    try:main()
    except Exception:raise SystemExit('committed forwarding startup not verified; panel writer role unchanged')
