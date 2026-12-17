# SPDX-License-Identifier: AGPL-3.0-or-later
"""Bounded execution and transport for committed, declarative HA node intents."""
import copy
import grp
import importlib.util
import json
import os
import re
from pathlib import Path
import stat
import subprocess
import tempfile
import uuid
from panai_transport import managed_inbounds, H3_TAG, h3_rules_match, h3_policy_commands

NODES={'USA-LAX-A1':'192.0.2.231','USA-IAD-A1':'192.0.2.232','NZL-AKL-A1':'192.0.2.233'}
WEB_HOSTS={'USA-LAX-A1','USA-IAD-A1'}


def nginx_group_name(text):
    users = re.findall(r'^\s*user\s+([A-Za-z_][A-Za-z0-9_-]*)(?:\s+([A-Za-z_][A-Za-z0-9_-]*))?\s*;', text, re.MULTILINE)
    if len(users) != 1:
        raise RuntimeError('explicit unique nginx worker identity required')
    user, group = users[0]
    return group or user


def subscription_gid():
    if os.getuid() != 0:
        return os.getgid()
    config = Path('/etc/nginx/nginx.conf')
    info = config.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise RuntimeError('unsafe nginx worker identity configuration')
    gid = grp.getgrnam(nginx_group_name(config.read_text())).gr_gid
    if gid == 0:
        raise RuntimeError('privileged nginx subscription group refused')
    return gid


def atomic_bytes(path,data,mode,uid,gid):
    path=Path(path)
    if path.parent.resolve()!=path.parent or path.is_symlink():raise RuntimeError('unsafe node projection path')
    fd,name=tempfile.mkstemp(prefix='.ha-effect-',dir=path.parent)
    try:
        with os.fdopen(fd,'wb') as out:
            os.fchmod(out.fileno(),mode)
            if os.getuid()==0:os.fchown(out.fileno(),uid,gid)
            out.write(data);out.flush();os.fsync(out.fileno())
        os.replace(name,path)
        directory=os.open(path.parent,os.O_DIRECTORY)
        try:os.fsync(directory)
        finally:os.close(directory)
    finally:
        if os.path.lexists(name):os.unlink(name)


class Executor:
    """Paths and executables are trusted constructor inputs, never RPC fields."""
    def __init__(self,node,xray_config='/usr/local/etc/xray/config.json',sub_dir='/var/www/sub',
                 xray='/usr/local/bin/xray',runner=subprocess.run):
        if node not in NODES:raise RuntimeError('unknown local node')
        self.node=node;self.config=Path(xray_config);self.sub_dir=Path(sub_dir)
        self.web_host=node in WEB_HOSTS
        self.xray=xray;self.runner=runner

    def run(self,args,input=None):
        result=self.runner(args,input=input,capture_output=True,timeout=30)
        if result.returncode:raise RuntimeError('node command not confirmed')
        return result.stdout

    def runtime_users(self,tag='vless-in'):
        value=json.loads(self.run([self.xray,'api','inbounduser','--server=127.0.0.1:10085',
                                  '-tag='+tag]))  # Never put a credential-shaped legacy email in argv.
        if not isinstance(value,dict) or not isinstance(value.get('users'),list):
            raise RuntimeError('runtime user observation not verified')
        users={}
        for user in value['users']:
            if not isinstance(user,dict):raise RuntimeError('malformed runtime user observation')
            if not user:continue  # Native Xray returns [{}] for an absent email.
            account=user.get('account')
            if not isinstance(account,dict) or not isinstance(account.get('id'),str) or not account['id']:
                raise RuntimeError('runtime account identity missing')
            try:
                if str(uuid.UUID(account['id']))!=account['id'].lower():raise ValueError('noncanonical account')
            except ValueError:raise RuntimeError('runtime account identity malformed') from None
            if tag=='vless-vision' and account.get('flow')!='xtls-rprx-vision':
                raise RuntimeError('Unexpected Vision flow')
            email=user.get('email')
            if not isinstance(email,str) or email in users:raise RuntimeError('ambiguous runtime account')
            users[email]=user['account']['id'].lower()
        return users

    def runtime_user(self,email,tag='vless-in'):return self.runtime_users(tag).get(email)

    def config_value(self):
        info=self.config.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or info.st_mode&0o027 or self.config.resolve()!=self.config:
            raise RuntimeError('unsafe Xray configuration')
        value=json.loads(self.config.read_bytes())
        inbound=next((ib for ib in value['inbounds'] if ib.get('tag')=='vless-in'),None)
        if inbound is None:raise RuntimeError('managed inbound absent')
        return value,inbound,info

    def verify_runtime_configuration(self):
        config,_,_=self.config_value()
        inventories=[]
        for inbound in managed_inbounds(config):
            inventories.append(self._verify_inbound(inbound))
        if any(inventory!=inventories[0] for inventory in inventories[1:]):
            raise RuntimeError('managed transports have different account inventories')
        return True

    def _verify_inbound(self,inbound):
        clients=inbound['settings'].get('clients',[])
        expected={};identities=set()
        for client in clients:
            if not isinstance(client,dict) or not isinstance(client.get('id'),str):
                raise RuntimeError('persisted runtime account malformed')
            try:identity=str(uuid.UUID(client['id']))
            except ValueError:raise RuntimeError('persisted runtime account malformed') from None
            alias=client.get('email',client['id'])
            if not isinstance(alias,str) or alias in expected or identity in identities:
                raise RuntimeError('ambiguous persisted runtime account')
            identities.add(identity);expected[alias]=identity
        if self.runtime_users(inbound['tag'])!=expected:raise RuntimeError('persistent and running account inventory differ')
        return expected

    def inspect_user(self,payload):
        cfg,_,_=self.config_value()
        return all(self._inspect_inbound_user(payload,ib) for ib in managed_inbounds(cfg))

    def _inspect_inbound_user(self,payload,ib):
        uid=payload['uuid'];alias=payload['alias']
        clients=[c for c in ib['settings'].get('clients',[]) if c.get('id')==uid]
        active={email:identity for email,identity in self.runtime_users(ib['tag']).items() if identity==uid}
        if payload['present']:
            return len(clients)==1 and clients[0].get('email',uid)==alias and active=={alias:uid}
        return not clients and not active

    def user(self,payload):
        cfg,_,info=self.config_value()
        if self.inspect_user(payload):return True
        for inbound in managed_inbounds(cfg):
            if not self._inspect_inbound_user(payload,inbound):self._mutate_inbound_user(payload,inbound)
        atomic_bytes(self.config,json.dumps(cfg,ensure_ascii=False,indent=2).encode(),
                     stat.S_IMODE(info.st_mode),info.st_uid,info.st_gid)
        return self.inspect_user(payload)

    def _mutate_inbound_user(self,payload,ib):
        uid=payload['uuid'];alias=payload['alias'];tag=ib['tag']
        clients=ib['settings'].get('clients',[]);previous=[c for c in clients if c.get('id')==uid]
        if len(previous)>1:raise RuntimeError('duplicate persisted account')
        if any(c.get('email')==alias and c.get('id')!=uid for c in clients):raise RuntimeError('account alias collision')
        runtime=self.runtime_users(tag)
        runtime_aliases={email for email,identity in runtime.items() if identity==uid}
        aliases={alias,uid}|{c.get('email',uid) for c in previous}|runtime_aliases
        rebind=payload['present'] and bool(runtime_aliases-{alias})
        if any(runtime.get(email) is not None and runtime[email]!=uid for email in aliases):
            raise RuntimeError('runtime account alias collision')
        remove={email for email in aliases if runtime.get(email)==uid and (not payload['present'] or email!=alias or rebind)}
        for email in remove:
            try:uuid.UUID(email)
            except ValueError:pass
            else:raise RuntimeError('legacy credential email requires a guarded alias migration')
        for email in sorted(aliases):
            if email in remove:
                self.run([self.xray,'api','rmu','--server=127.0.0.1:10085','-tag='+tag,email])
        ib['settings']['clients']=[c for c in clients if c.get('id')!=uid]
        if payload['present']:
            wanted=dict(previous[0]) if previous else {'id':uid}
            if tag=='vless-vision':wanted['flow']='xtls-rprx-vision'
            wanted['email']=alias;ib['settings']['clients'].append(wanted)
            if self.runtime_user(alias,tag)!=uid:
                one=copy.deepcopy(ib);one['settings']['clients']=[wanted]
                fd,name=tempfile.mkstemp(prefix='.ha-adu-',dir=self.config.parent)
                try:
                    with os.fdopen(fd,'wb') as out:out.write(json.dumps({'inbounds':[one]}).encode())
                    self.run([self.xray,'api','adu','--server=127.0.0.1:10085',name])
                finally:os.unlink(name)

    def kick(self,payload):
        if not self.inspect_user(payload):raise RuntimeError('disconnect target is not a verified active account')
        try:uuid.UUID(payload['alias'])
        except ValueError:pass
        else:raise RuntimeError('credential-shaped runtime alias not permitted in process arguments')
        config,_,_=self.config_value()
        for inbound in managed_inbounds(config):
            self.run([self.xray,'api','rmu','--server=127.0.0.1:10085','-tag='+inbound['tag'],payload['alias']])
        return self.user(payload)

    def inspect_subscription(self,payload):
        if 'audit_previous_sha256' in payload:
            from panai_audit_rotation import AuditNode
            if not AuditNode(directory=self.sub_dir).matches(payload):
                return False
        for suffix,key in (('','links'),('.json','config')):
            path=self.sub_dir/(payload['subid']+suffix)
            if path.is_symlink():raise RuntimeError('unsafe subscription projection')
            expected=payload['present'] and bool(payload[key])
            if expected:
                if not path.is_file() or path.read_bytes()!=payload[key].encode():return False
                info=path.stat()
                if (info.st_uid!=os.getuid() or info.st_gid!=subscription_gid()
                        or stat.S_IMODE(info.st_mode)!=0o640):return False
            elif os.path.lexists(path):return False
        return True

    def subscription(self,payload):
        if not self.sub_dir.is_dir() or self.sub_dir.resolve()!=self.sub_dir:raise RuntimeError('unsafe subscription directory')
        if 'audit_previous_sha256' in payload:
            from panai_audit_rotation import AuditNode
            node = AuditNode(directory=self.sub_dir)
            node.execute('stage', node.from_effect(payload))
            return self.inspect_subscription(payload)
        for suffix,key in (('','links'),('.json','config')):
            path=self.sub_dir/(payload['subid']+suffix)
            if path.is_symlink():raise RuntimeError('unsafe subscription projection')
            if payload['present'] and payload[key]:
                gid=subscription_gid()
                atomic_bytes(path,payload[key].encode(),0o640,os.getuid(),gid)
            elif os.path.lexists(path):path.unlink()
        directory=os.open(self.sub_dir,os.O_DIRECTORY)
        try:os.fsync(directory)
        finally:os.close(directory)
        return self.inspect_subscription(payload)

    def inspect_firewall(self,payload):
        import panai_admin
        raw=self.run(['nft','-j','list','table',*panai_admin.NFT.split()])
        value=json.loads(raw);observed={};chains={};rules={}
        for row in value.get('nftables',[]):
            if 'chain' in row:
                chain=row['chain'];chains[chain.get('name')]=chain
            if 'rule' in row:
                rule=row['rule'];rules.setdefault(rule.get('chain'),[]).append(rule.get('expr'))
            item=row.get('set',{});name=item.get('name')
            if name not in payload:continue
            values=[]
            for element in item.get('elem',[]):
                if isinstance(element,str):values.append(element)
                else:raise RuntimeError('unexpected policy-set encoding')
            observed[name]=sorted(values)
        if observed!={key:sorted(values) for key,values in payload.items()}:return False
        required={'block_in':('input',-5),'node_in':('input',-6),
                  'throttle_in':('input',-4),'throttle_out':('output',6)}
        for name,(hook,priority) in required.items():
            chain=chains.get(name,{})
            if (chain.get('type'),chain.get('hook'),chain.get('prio'),chain.get('policy'))!=('filter',hook,priority,'accept'):
                return False
        def match(protocol,field,right):
            return {'match':{'op':'==','left':{'payload':{'protocol':protocol,'field':field}},'right':right}}
        expected={'block_in':[],'node_in':[],'throttle_in':[],'throttle_out':[]}
        for version,protocol in ((4,'ip'),(6,'ip6')):
            expected['block_in'].append([match('tcp','dport',int(panai_admin.PORT)),match(protocol,'saddr','@block'+str(version)),{'drop':None}])
            if not self.web_host:
                expected['node_in'].append([match('tcp','dport',int(panai_admin.PORT)),match(protocol,'saddr','@node'+str(version)),{'drop':None}])
            for chain,port,field,direction in (('throttle_in','dport','saddr','up'),('throttle_out','sport','daddr','dn')):
                for prefix,set_name,rate_text in (('thr','throttle',panai_admin.RATE_SOFT),('slw','slow',panai_admin.RATE_HARD)):
                    rate,unit=rate_text.split();unit,period=unit.split('/')
                    meter={'meter':{'key':{'payload':{'protocol':protocol,'field':field}},
                        'stmt':{'limit':{'rate':int(rate),'burst':0,'per':period,'inv':True,'rate_unit':unit,'burst_unit':'bytes'}},
                        'size':65535,'name':prefix+'_'+direction+str(version)}}
                    expected[chain].append([match('tcp',port,int(panai_admin.PORT)),match(protocol,field,'@'+set_name+str(version)),meter,{'drop':None}])
        def normalize(value):return json.dumps(value,sort_keys=True,separators=(',',':'))
        valid=all(sorted(map(normalize,rules.get(chain,[])))==sorted(map(normalize,expressions))
                  for chain,expressions in expected.items())
        config,_,_=self.config_value()
        if any(ib['tag']==H3_TAG for ib in managed_inbounds(config)):
            valid=valid and h3_rules_match(value,panai_admin.RATE_SOFT,panai_admin.RATE_HARD)
        return valid

    def firewall(self,payload):
        import panai_admin
        config,_,_=self.config_value()
        h3=any(ib['tag']==H3_TAG for ib in managed_inbounds(config))
        script=panai_admin.firewall_script({'web_host':self.web_host},
            payload['block4'],payload['block6'],payload['throttle4'],payload['throttle6'],
            payload['node4'],payload['node6'],payload['slow4'],payload['slow6'])
        self.run(['bash','-c',script])
        if h3:
            value=json.loads(self.run(['nft','-j','list','table',*panai_admin.NFT.split()]))
            if not h3_rules_match(value,panai_admin.RATE_SOFT,panai_admin.RATE_HARD):
                batch=h3_policy_commands(value,panai_admin.RATE_SOFT,panai_admin.RATE_HARD).encode()
                self.run(['nft','-c','-f','-'],input=batch)
                self.run(['nft','-f','-'],input=batch)
        return self.inspect_firewall(payload)

    def __call__(self,kind,payload):
        return {'user':self.user,'kick':self.kick,'subscription':self.subscription,'firewall':self.firewall}[kind](payload)

    def inspect(self,kind,payload):
        if kind=='kick':raise RuntimeError('disconnect completion is not inferable from current presence')
        return {'user':self.inspect_user,'subscription':self.inspect_subscription,'firewall':self.inspect_firewall}[kind](payload)

    def boot_proof(self):
        import panai_node_boot,panai_ha_state
        protocol=panai_ha_state.load_protocol();ng=panai_ha_state.load_node_protocol()
        observer=protocol.Client('/etc/panai-node-authority/observer.json')
        expected={'USA-LAX-A1':'LAX','USA-IAD-A1':'IAD','NZL-AKL-A1':'AKL'}
        if observer.caller!=expected[self.node]:raise RuntimeError('boot observer identity changed')
        return panai_node_boot.Boot(ng.Gate('/var/lib/panai-node-authority'),observer,self).verify()


class Client:
    def __init__(self,protocol,path='/etc/panai-panel/ha-node-effects-client.json',runner=None):
        self.protocol=protocol;self.runner=runner or protocol.bounded_run
        value=json.loads(protocol.protected_file(str(path)).read_bytes())
        if set(value)!={'schema','holder','ssh_key','known_hosts','nodes'} or type(value['schema']) is not int or value['schema']!=1:
            raise RuntimeError('invalid node effect client policy')
        protocol.rpc.authority.host(value['holder']);self.holder=value['holder']
        if value['nodes']!=NODES:raise RuntimeError('node effect targets changed')
        key=protocol.protected_file(value['ssh_key']);known=protocol.protected_file(value['known_hosts'],private=False)
        self.ssh=['ssh','-F','/dev/null','-i',str(key),'-o','IdentitiesOnly=yes','-o','BatchMode=yes',
            '-o','StrictHostKeyChecking=yes','-o','GlobalKnownHostsFile=/dev/null','-o','VerifyHostKeyDNS=no',
            '-o','UserKnownHostsFile='+str(known),'-o','ConnectTimeout=6','-o','ServerAliveInterval=5','-o','ServerAliveCountMax=2']

    def boot_proof(self,holder,epoch,target):
        if holder!=self.holder or target not in NODES:raise RuntimeError('boot observation target or caller changed')
        self.protocol.rpc.authority.integer(epoch,1)
        raw=json.dumps({'schema':1,'action':'boot-proof','holder':holder,'epoch':epoch}).encode()
        result=self.runner(self.ssh+['root@'+NODES[target],'panai-node-effect-v1'],
                           input=raw,capture_output=True,timeout=45)
        if result.returncode or len(result.stdout)>4096:raise RuntimeError('boot observation not confirmed')
        value=json.loads(result.stdout,object_pairs_hook=self.protocol.rpc.unique_object)
        if (not isinstance(value,dict) or set(value)!={'schema','action','result'}
                or type(value['schema']) is not int or value['schema']!=1 or value['action']!='boot-proof'):
            raise RuntimeError('boot observation reply invalid')
        proof=value['result']
        if (not isinstance(proof,dict) or proof.get('phase')!='ready' or proof.get('node')!=target
                or proof.get('checkpoint',{}).get('holder')!=holder or proof.get('checkpoint',{}).get('epoch')!=epoch):
            raise RuntimeError('boot observation reply generation changed')
        return proof

    def request(self,action,holder,epoch,intent):
        if holder!=self.holder or intent['target'] not in NODES:raise RuntimeError('node effect caller changed')
        header={'schema':1,'action':action,'holder':holder,'epoch':epoch,'intent':intent}
        raw=json.dumps(header,ensure_ascii=False,allow_nan=False).encode()
        if len(raw)>3*1024*1024:raise RuntimeError('node effect request exceeds bound')
        result=self.runner(self.ssh+['root@'+NODES[intent['target']],'panai-node-effect-v1'],
                           input=raw,capture_output=True,timeout=45)
        if result.returncode or len(result.stdout)>4096:raise RuntimeError('node effect reply not confirmed')
        value=json.loads(result.stdout,object_pairs_hook=self.protocol.rpc.unique_object)
        if set(value)!={'schema','action','operation_id','result'} or type(value['schema']) is not int or value['schema']!=1 or value['action']!=action or value['operation_id']!=intent['operation_id']:
            raise RuntimeError('node effect receipt identity mismatch')
        receipt=value['result']
        if receipt is not None:
            ng=self.protocol.rpc.authority.ha
            expected=ng.digest(json.dumps({'holder':intent['source'],'epoch':intent['source_epoch'],
                'sequence':intent['sequence'],'operation_id':intent['operation_id'],'kind':intent['kind'],
                'payload':intent['payload']},ensure_ascii=False,sort_keys=True,allow_nan=False).encode())
            if not isinstance(receipt,dict) or receipt.get('operation_id')!=intent['operation_id'] or receipt.get('request_sha256')!=expected:
                raise RuntimeError('node effect original request binding mismatch')
            if (receipt.get('holder')!=intent['source'] or receipt.get('epoch')!=intent['source_epoch']
                    or receipt.get('sequence')!=intent['sequence'] or receipt.get('kind')!=intent['kind']
                    or receipt.get('phase') not in ('pending','done','aborted_unconfirmed')):
                raise RuntimeError('node effect receipt generation or result mismatch')
        return receipt

    def __call__(self,holder,epoch,intent):
        receipt=self.request('receipt',holder,epoch,intent)
        if receipt is not None:
            if receipt.get('phase')=='done':return True
            receipt=self.request('reconcile',holder,epoch,intent)
            return receipt is not None and receipt.get('phase')=='done'
        if intent['source']!=holder or intent['source_epoch']!=epoch:
            # Adopt a never-started predecessor intent in a separately committed recovery operation.
            raise RuntimeError('predecessor intent needs explicit generation reconciliation')
        receipt=self.request('apply',holder,epoch,intent)
        return receipt is not None and receipt.get('phase')=='done'

    def observe(self,holder,epoch,intent):
        return self.request('receipt',holder,epoch,intent)
