# SPDX-License-Identifier: AGPL-3.0-or-later
"""Bounded, prevalidated maintenance for standalone forwarding nodes."""
import copy
import fcntl
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import uuid

import panai_safe
from panai_ha_effects import Executor, NODES, atomic_bytes


def require(ok):
    if not ok:
        raise ValueError('node policy verification failed')


def validate(intent):
    kind = intent.get('kind')
    require(type(intent.get('present')) is bool)
    if kind == 'user':
        require(set(intent) == {'kind','uid','alias','present'})
        uid, alias = intent['uid'], intent['alias']
        require(str(uuid.UUID(uid)) == uid and isinstance(alias,str)
                and re.fullmatch(r'[\w.-]{1,80}', alias)
                and not re.fullmatch(r'[a-fA-F0-9-]{36}', alias))
    elif kind == 'block':
        require(set(intent) == {'kind','ip','present','prior'})
        ip = ipaddress.ip_address(intent['ip'])
        require(str(ip) == intent['ip'] and not ip.is_loopback and not ip.is_unspecified
                and not ip.is_multicast and intent['ip'] not in NODES.values())
        require(isinstance(intent['prior'],list) and len(intent['prior']) <= 65535
                and all(str(ipaddress.ip_address(x)) == x for x in intent['prior']))
    else:
        raise ValueError('unknown node action')


def account_candidate(config, uid, alias, present):
    validate(dict(kind='user',uid=uid,alias=alias,present=present))
    new = copy.deepcopy(config)
    items = [ib for ib in new['inbounds'] if ib.get('tag') in ('vless-in','vless-h3','vless-vision')]
    require(sorted(i['tag'] for i in items) in (['vless-h3','vless-in'],['vless-h3','vless-in','vless-vision']))
    for ib in items:
        users = ib['settings']['clients']
        require(all((u['id'] == uid) == (u.get('email') == alias) for u in users))
        if present and not any(u['id'] == uid for u in users):
            users.append({'id':uid,'email':alias,**({'flow':'xtls-rprx-vision'} if ib['tag']=='vless-vision' else {})})
        if not present:
            ib['settings']['clients'] = [u for u in users if u['id'] != uid]
        require(ib['settings']['clients'])
    by_tag = {i['tag']:i['settings']['clients'] for i in items}
    require(by_tag['vless-in']==by_tag['vless-h3'])
    if 'vless-vision' in by_tag:
        require(by_tag['vless-vision']==[dict(c,flow='xtls-rprx-vision') for c in by_tag['vless-in']])
    return new


def block_candidate(live, ip, present, prior):
    validate(dict(kind='block',ip=ip,present=present,prior=prior))
    result = copy.deepcopy(live)
    name = 'block' + str(ipaddress.ip_address(ip).version)
    entries = [row['set'] for row in result['nftables'] if 'set' in row
               and row['set'].get('table') == 'panai_gate' and row['set'].get('family') == 'inet'
               and row['set'].get('name') == name]
    require(len(entries)==1)
    current = set(entries[0].get('elem',[]))
    require(current == {x for x in prior if ipaddress.ip_address(x).version == ipaddress.ip_address(ip).version})
    (current.add if present else current.discard)(ip)
    if current:
        entries[0]['elem'] = sorted(current,key=ipaddress.ip_address)
    else:
        entries[0].pop('elem',None)
    return result


def pin_module():
    path = Path('/usr/local/lib/panai-firewall-pin/pin-firewall.py')
    st = path.lstat()
    require(st.st_uid==0 and stat.S_ISREG(st.st_mode) and not st.st_mode & 0o022 and path.resolve()==path)
    spec=importlib.util.spec_from_file_location('firewall_pin',path)
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def execute(intent, *, check_only=False):
    validate(intent)
    require(os.getuid()==0)
    if not check_only:
        require(panai_safe.manual_only() and not os.path.lexists(panai_safe.MARKER))
    pin = pin_module()
    guard, _ = pin.guard()
    require(guard.ROOT.resolve()==guard.ROOT and guard.ROOT.stat().st_uid == 0
            and not guard.ROOT.stat().st_mode & 0o077)
    base = guard.ROOT/'baseline.json'
    fd=os.open(guard.ROOT, os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        original=guard.protected(base,private=True)
        before=json.loads(original)
        live=pin.ruleset()
        raw=guard.protected(guard.CONFIG)
        binary=guard.protected(Path(guard.XRAY))
        guard.validate(before,raw,live,binary)
        worker=Executor(before['node'])
        require(worker.verify_runtime_configuration())
        pending=guard.ROOT/'management-pending.json'
        require(not os.path.lexists(pending))
        next_base=dict(before)
        if intent['kind']=='user':
            new=account_candidate(json.loads(raw),intent['uid'],intent['alias'],intent['present'])
            if new==json.loads(raw):
                require(worker.inspect_user(dict(uuid=intent['uid'],alias=intent['alias'],present=intent['present'])))
                return
            inventory=guard.inventory(new)
            disabled=dict(before.get('disabled_clients',{}))
            if intent['present']:
                require(disabled.pop(intent['alias'],None)==intent['uid'])
            else:
                require(intent['alias'] not in disabled)
                disabled[intent['alias']]=intent['uid']
            next_base['disabled_clients']=disabled
            candidate=json.dumps(new,ensure_ascii=False,indent=2).encode()+b'\n'
            next_base.update(config_sha256=guard.digest(candidate),
                             inventory_sha256=guard.digest(guard.canonical(inventory)),
                             client_count=len(inventory[0]['clients']))
            guard.validate(next_base,candidate,live,binary)
            with tempfile.TemporaryDirectory(dir=guard.ROOT) as temp:
                test=Path(temp)/'candidate.json'
                test.write_bytes(candidate)
                guard.run([guard.XRAY,'run','-test','-config',str(test)])
            target=guard.CONFIG
            prior=raw
        else:
            new=block_candidate(live,intent['ip'],intent['present'],intent['prior'])
            owned = lambda rules: pin.strip(rules,pin.external(rules,guard)) if hasattr(pin,'strip') else rules
            target=pin.SNAPSHOT
            prior=guard.protected(target,private=True)
            require(json.loads(prior)==pin.loadable(owned(live)))
            if new==live:
                return
            snap=pin.loadable(owned(new))
            replay=pin.in_namespace([],snap)
            require(guard.firewall_digest(replay)==guard.firewall_digest(owned(new)))
            steps=[step for step in pin.BOOT_STEPS if Path(step[-1] if step[0].endswith('nft') else step[0]).exists()]
            require(guard.firewall_digest(pin.in_namespace(steps,snap))==guard.firewall_digest(owned(new)))
            candidate=json.dumps(snap,sort_keys=True).encode()
            next_base.update(firewall_sha256=guard.firewall_digest(new))
            guard.validate(next_base,raw,new,binary)
            verb='add' if intent['present'] else 'delete'
            addr=ipaddress.ip_address(intent['ip'])
            command=['nft',verb,'element','inet','panai_gate','block'+str(addr.version),'{',str(addr),'}']
            guard.run(['nft','-c',*command[1:]])
        if check_only:
            return
        require(guard.protected(base,private=True)==original and target.read_bytes()==prior)
        guard.validate(before,guard.protected(guard.CONFIG),pin.ruleset(),binary)
        require(not os.path.lexists(panai_safe.MARKER) and panai_safe.manual_only())
        saved=Path(tempfile.mkdtemp(prefix='management-',dir=guard.ROOT))
        for key,data in [('baseline.before',original),('target.before',prior)]:
            atomic_bytes(saved/key,data,0o600,0,0)
        atomic_bytes(pending,json.dumps(dict(backup=saved.name,kind=intent['kind'])).encode(),0o600,0,0)
        if intent['kind']=='user':
            payload=dict(uuid=intent['uid'],alias=intent['alias'],present=intent['present'])
            require(worker.user(payload))
            require(json.loads(target.read_bytes())==new)
        else:
            guard.run(command)
            require(guard.firewall_digest(pin.ruleset())==next_base['firewall_sha256'])
        st=target.stat()
        atomic_bytes(target,candidate,stat.S_IMODE(st.st_mode),st.st_uid,st.st_gid)
        guard.validate(next_base,guard.protected(guard.CONFIG),pin.ruleset(),binary)
        require(worker.verify_runtime_configuration() and target.read_bytes()==candidate)
        next_base['authorized_transition']='manual '+intent['kind']+' '+saved.name
        atomic_bytes(base,json.dumps(next_base,sort_keys=True).encode(),0o600,0,0)
        guard.run(['/usr/bin/python3','-IB',guard.__file__,'offline-check'])
        os.replace(pending,saved/'verified.json')
        os.fsync(fd)
    finally:
        os.close(fd)


def dispatch(node, cfg, intent, *, check_only):
    validate(intent)
    require(not panai_safe.off() and panai_safe.manual_only())
    require(node['address']==NODES[node['code']])
    if node.get('local'):
        execute(intent,check_only=check_only)
        return
    command=['ssh','-F','/dev/null','-i',cfg['node_ssh_key'],'-o','StrictHostKeyChecking=yes',
             '-o','BatchMode=yes','-o','IdentitiesOnly=yes','-o','ConnectTimeout=6',
             'root@'+node['address'],
             "/usr/bin/python3 -IB -c \"import sys;sys.path.insert(0,'/opt/panai-panel');import panai_guarded;panai_guarded.receive()\""]
    reply=subprocess.run(command,input=json.dumps([node['code'],check_only,intent]).encode(),capture_output=True,timeout=45)
    require(reply.returncode==0 and reply.stdout.strip()==b'OK')


def converge(nodes, cfg, intent):
    require(nodes and len({n['code'] for n in nodes}) == len(nodes))
    require(sum(bool(n.get('local')) for n in nodes) <= 1)
    for node in nodes:
        dispatch(node,cfg,intent,check_only=True)
    # No retries on an ambiguous result. Block follow-up operations until the
    # operator has verified every replica and the authoritative ledger.
    pending = panai_safe.MARKER.with_name('management-pending.json')
    with pending.open('x') as file:
        json.dump({'op':uuid.uuid4().hex,'kind':intent['kind'],'present':intent['present']}, file)
        file.flush()
        os.fsync(file.fileno())
    try:
        for node in nodes:
            dispatch(node,cfg,intent,check_only=False)
    except Exception:
        raise RuntimeError('节点操作结果未确认。请核对各副本后再恢复写入。') from None


def confirmed():
    panai_safe.MARKER.with_name('management-pending.json').unlink()


def receive():
    try:
        node, check_only, intent = json.loads(sys.stdin.buffer.read(2*1024*1024))
        require(type(check_only) is bool and node == pin_module().guard()[1]['node'])
        execute(intent,check_only=check_only)
    except Exception:
        raise SystemExit('node operation unconfirmed') from None
    print('OK')
