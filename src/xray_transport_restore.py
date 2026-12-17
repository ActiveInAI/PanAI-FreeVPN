#!/usr/bin/env python3
"""Restore approved per-node transports through the existing local Xray API.

No root helper, routing change, account substitution or Xray restart is used.
Native API credentials stay in owner-only backups and never appear in diagnostics.
"""
import argparse
import base64
import copy
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import uuid

TARGETS={'USA-IAD-A1':'192.0.2.232',
         'NZL-AKL-A1':'192.0.2.233','USA-LAX-A1':'192.0.2.231'}
HOST='sub.vpn-origin.example';PATH='/panai-xhttp/'


class ApiReadFailure(RuntimeError):
    def __init__(self,transient=False):
        super().__init__('local API read unavailable')
        self.transient=transient


def digest(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':')).encode()).hexdigest()


def h3_stream():
    return {'network':'xhttp','security':'tls','tlsSettings':{'serverName':HOST,'alpn':['h3']},
            'xhttpSettings':{'host':HOST,'path':PATH,'mode':'packet-up'}}


def account_config(native):
    proxy=native['proxySettings']
    if not str(proxy.get('_TypedMessage_','')).endswith('vless.outbound.Config'):
        raise ValueError('unsupported proxy type')
    if set(proxy)!={'_TypedMessage_','vnext'}:raise ValueError('unexpected proxy fields')
    peer=proxy['vnext'];user=peer['user'];account=user['account']
    allowed={'_TypedMessage_','id','encryption','seconds','xorMode','XorMode','padding','flow'}
    if set(account)-allowed or set(user)-{'account','level','email'}:raise ValueError('unsupported account fields')
    uuid.UUID(account['id'])
    mode={0:'native',1:'xorpub',2:'random'}.get(account.get('xorMode',account.get('XorMode',0)))
    seconds=account.get('seconds',0)
    if mode is None or seconds not in (0,1) or account.get('flow'):raise ValueError('unsupported account transport mode')
    encryption=account['encryption']
    if encryption=='none':raise ValueError('approved nodes require existing ML-KEM encryption')
    if encryption!='none':
        encryption='mlkem768x25519plus.'+mode+'.'+('0rtt' if seconds else '1rtt')+'.'+((account['padding']+'.') if account.get('padding') else '')+encryption
    result={'id':account['id'],'encryption':encryption}
    for key in ('level','email'):
        if key in user:result[key]=user[key]
    return {'vnext':[{'address':peer['address'],'port':peer['port'],'users':[result]}]}


def legacy_stream(native):
    sender=native['senderSettings']
    if set(sender)-{'_TypedMessage_','streamSettings'}:raise ValueError('unsupported sender fields')
    stream=sender['streamSettings']
    if set(stream)-{'protocolName','securityType','securitySettings'}:raise ValueError('unsupported legacy stream options')
    if stream.get('protocolName') not in ('tcp','raw') or not stream.get('securityType','').endswith('reality.Config'):
        raise ValueError('unexpected prior transport')
    entries=stream['securitySettings']
    if len(entries)!=1:raise ValueError('ambiguous security configuration')
    value=entries[0]
    allowed={'_TypedMessage_','Fingerprint','fingerprint','publicKey','serverName','shortId','spiderX','spiderY'}
    if set(value)-allowed or any(value.get('spiderY',[])):raise ValueError('unsupported REALITY options')
    public=bytes(value['publicKey']);short=bytes(value['shortId'])
    if len(public)!=32 or len(short)!=8:raise ValueError('invalid REALITY public parameters')
    return {'network':'tcp','security':'reality','realitySettings':{
        'serverName':value['serverName'],'fingerprint':value.get('Fingerprint',value.get('fingerprint','chrome')),
        'publicKey':base64.urlsafe_b64encode(public).decode().rstrip('='),'shortId':short.hex(),
        'spiderX':value.get('spiderX','')}}


def profile(native,h3=False):
    tag=native.get('tag');peer=native.get('proxySettings',{}).get('vnext',{})
    if tag not in TARGETS or peer.get('address')!=TARGETS[tag] or peer.get('port')!=443:
        raise ValueError('canonical node identity differs')
    return {'tag':tag,'protocol':'vless','settings':account_config(native),
            'streamSettings':h3_stream() if h3 else legacy_stream(native)}


def dual_path_config(config):
    """Retain the native TCP templates while the watcher restores primary H3 tags."""
    data = copy.deepcopy(config)
    by_tag = {item['tag']: item for item in data['outbounds']}
    if len(by_tag) != len(data['outbounds']):
        raise ValueError('duplicate outbound')
    balancer, = [b for b in data['routing']['balancers'] if b['tag'] == 'auto']
    if balancer.get('strategy', {}).get('type') != 'leastPing':
        raise ValueError('unexpected selection strategy')
    selectors = balancer['selector']
    active = [code for code in selectors if code in TARGETS]
    if set(active) != set(TARGETS) or len(active) != len(TARGETS):
        raise ValueError('unexpected approved nodes')
    mirrors = ['tcp-' + code for code in active]
    observer = data['observatory']
    for entries in (selectors, observer['subjectSelector']):
        if set(entries) not in (set(active), set(active + mirrors)) or len(set(entries)) != len(entries):
            raise ValueError('unrecognized selector')
    for code, mirror in zip(active, mirrors):
        src = by_tag[code]
        peer, = src['settings']['vnext']
        if (src['protocol'] != 'vless' or src['streamSettings']['security'] != 'reality'
                or peer['address'] != TARGETS[code] or peer['port'] != 443):
            raise ValueError('unverified native endpoint')
        expected = dict(src, tag=mirror)
        if mirror in by_tag:
            if by_tag[mirror] != expected:
                raise ValueError('fallback identity mismatch')
        else:
            data['outbounds'].append(expected)
    balancer['selector'] = active + mirrors
    balancer['fallbackTag'] = mirrors[0]
    observer.update(subjectSelector=active + mirrors, probeInterval='30s')
    return data


def is_h3(native):
    stream=native.get('senderSettings',{}).get('streamSettings',{})
    if stream.get('protocolName') not in ('splithttp','xhttp') or not stream.get('securityType','').endswith('tls.Config'):return False
    security=stream.get('securitySettings',[])
    if len(security)!=1:return False
    tls=security[0]
    if tls.get('serverName')!=HOST or tls.get('nextProtocol')!=['h3'] or tls.get('allowInsecure'):return False
    transports=stream.get('transportSettings',[])
    matching=[item.get('settings',{}) for item in transports if item.get('protocolName') in ('splithttp','xhttp')]
    return len(matching)==1 and all(matching[0].get(k)==v for k,v in {'host':HOST,'path':PATH,'mode':'packet-up'}.items())


def atomic(path,value):
    fd,name=tempfile.mkstemp(dir=path.parent,prefix='.transport-')
    try:
        with os.fdopen(fd,'w') as out:os.fchmod(out.fileno(),0o600);json.dump(value,out);out.flush();os.fsync(out.fileno())
        os.replace(name,path)
        directory=os.open(path.parent,os.O_DIRECTORY)
        try:os.fsync(directory)
        finally:os.close(directory)
    finally:
        if os.path.exists(name):os.unlink(name)


class Restore:
    def __init__(self,binary='/usr/local/bin/xray',api='127.0.0.1:10855',state=None,service='xray-client.service'):
        host,separator,port=api.rpartition(':')
        if not separator or not port.isdigit() or not ipaddress.ip_address(host.strip('[]')).is_loopback:
            raise ValueError('client management API must be loopback-only')
        self.binary=binary;self.api=api;self.service=service
        self.root=Path(state or '~/.local/state/panai-freevpn-transports').expanduser()
        if self.root.is_symlink():raise ValueError('unsafe restore directory')
        self.root.mkdir(mode=0o700,parents=True,exist_ok=True)
        if self.root.stat().st_uid!=os.getuid() or self.root.stat().st_mode&0o077:raise ValueError('unsafe restore state ownership')

    def api_call(self,action,*args):
        p=subprocess.run([self.binary,'api',action,'--server='+self.api,*args],capture_output=True,text=True,timeout=7)
        if len(p.stdout)>1024*1024:raise RuntimeError('API result exceeds bound')
        return p

    def snapshot(self):
        p=self.api_call('lso')
        if p.returncode:
            transient=any(value in p.stderr for value in ('connection refused','code = Unavailable'))
            raise ApiReadFailure(transient)
        values=json.loads(p.stdout)['outbounds']
        if len({v.get('tag') for v in values})!=len(values):raise RuntimeError('outbound tags not unique')
        return {v['tag']:v for v in values}

    def pid(self):
        p=subprocess.run(['systemctl','show',self.service,'-p','MainPID','--value'],capture_output=True,text=True,timeout=5)
        if p.returncode or not p.stdout.strip().isdigit() or p.stdout.strip()=='0':raise RuntimeError('Xray service not running')
        return int(p.stdout.strip())

    def apply(self,targets):
        if not targets or not set(targets)<=set(TARGETS):raise ValueError('unapproved transport target')
        with (self.root/'lock').open('a+') as lock:
            os.chmod(lock.name,0o600);fcntl.flock(lock,fcntl.LOCK_EX)
            outcomes=[]
            for tag in targets:outcomes.append(self.apply_one(tag))
            return outcomes

    def apply_one(self,tag):
        pid=self.pid();before=self.snapshot()
        if tag not in before:raise RuntimeError('target missing; inspect prior operation before mutation')
        current=before[tag]
        profile(current,h3=True)  # Validate identity and account schema even if already H3.
        if is_h3(current):return {'node':tag,'phase':'already_active','pid':pid}
        journal=self.root/(tag+'.json')
        if journal.exists():
            prior=json.loads(journal.read_text())
            if prior.get('pid')==pid and prior.get('phase')!='active':raise RuntimeError('prior API outcome needs read-only reconciliation')
        old=profile(current);wanted=profile(current,h3=True)
        directory=self.root/(tag+'-'+str(pid)+'-'+str(time.time_ns()));directory.mkdir(mode=0o700)
        atomic(directory/'native-before.json',current)
        atomic(directory/'legacy.json',{'outbounds':[old]});atomic(directory/'desired.json',{'outbounds':[wanted]})
        for candidate in ('legacy.json','desired.json'):
            p=subprocess.run([self.binary,'run','-test','-c',str(directory/candidate)],capture_output=True,timeout=8)
            if p.returncode:raise RuntimeError('client candidate rejected before mutation')
        meta={'node':tag,'pid':pid,'phase':'removing','before_sha256':digest(current),'desired_sha256':digest(wanted),
              'backup':str(directory),'actor_uid':os.getuid()}
        if self.pid()!=pid:raise RuntimeError('client instance changed before mutation')
        atomic(journal,meta)
        self.api_call('rmo',tag)
        removed=self.snapshot()
        if self.pid()!=pid or tag in removed:raise RuntimeError('remove outcome not confirmed; no replay')
        if {k:v for k,v in before.items() if k!=tag}!=removed:raise RuntimeError('non-target client state changed')
        meta['phase']='adding';atomic(journal,meta)
        self.api_call('ado',str(directory/'desired.json'))
        after=self.snapshot()
        if self.pid()!=pid or tag not in after or not is_h3(after[tag]):raise RuntimeError('add outcome not confirmed; no replay')
        if after[tag]['proxySettings']!=current['proxySettings']:raise RuntimeError('account or encryption changed')
        if {k:v for k,v in after.items() if k!=tag}!=removed:raise RuntimeError('non-target outbounds changed')
        meta.update(phase='active',runtime_sha256=digest(after[tag]));atomic(journal,meta)
        return {'node':tag,'phase':'active','pid':pid,'identity_preserved':True,'non_target_unchanged':True}


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--binary',default='/usr/local/bin/xray');parser.add_argument('--api',default='127.0.0.1:10855')
    parser.add_argument('--state');parser.add_argument('--service',default='xray-client.service')
    parser.add_argument('--targets',nargs='+',choices=tuple(TARGETS),default=list(TARGETS))
    parser.add_argument('--watch',action='store_true');args=parser.parse_args()
    restore=Restore(args.binary,args.api,args.state,args.service)
    previous=None;blocked_pid=None;read_failures={}
    while True:
        try:
            pid=restore.pid()
            if blocked_pid is not None and blocked_pid!=pid:blocked_pid=None
            if blocked_pid==pid:
                # A policy/unknown-write failure is not automatically retried.
                if not args.watch:raise RuntimeError('transport restore is blocked')
            if blocked_pid is None:
                result=restore.apply(args.targets);summary=json.dumps(result,sort_keys=True)
                if summary!=previous:print(summary,flush=True);previous=summary
        except Exception as exc:
            try:blocked_pid=restore.pid()
            except Exception:blocked_pid=None
            if isinstance(exc,ApiReadFailure) and exc.transient and blocked_pid is not None:
                read_failures[blocked_pid]=read_failures.get(blocked_pid,0)+1
                if read_failures[blocked_pid]<2:blocked_pid=None
            message=json.dumps({'phase':'readback_required','error_type':type(exc).__name__})
            if message!=previous:print(message,flush=True);previous=message
            if not args.watch:return 1
        if not args.watch:return 0
        time.sleep(10)


if __name__=='__main__':raise SystemExit(main())
