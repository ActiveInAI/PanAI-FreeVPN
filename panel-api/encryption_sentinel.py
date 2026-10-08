#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2021 PanAI
# 参数漂移哨兵(每日cron):检测全部配置节点的 reality/PQ 参数漂移。
#  reality公钥/sni/sid 与面板 config 不一致 → 自动同步面板(可从节点精确推导) + 飞书告警;
#  节点 decryption(PQ私钥) 相对基线变化 → 告警(client encryption 串须人工 xray vlessenc 重配+重生成订阅,server端推不出)。
#  首次运行建基线。DRY=1 只检测打印、不改config/不写基线/不发飞书。
import json,base64,subprocess,hashlib,os,time,urllib.request
from node_policy import all_nodes, is_local, node_code
from panai_ha_gate import acquire_writer_lease
_HA_LEASE = acquire_writer_lease()

D='/etc/panai-panel/'; KEY='/root/.ssh/id_ed25519'; DRY=os.environ.get('DRY')
cfg=json.load(open(D+'config.json')); nodes=all_nodes(cfg); byaddr={n['address']:n for n in nodes}
KEY=cfg.get('node_ssh_key',KEY)
BASE=D+'node-params-baseline.json'
baseline=json.load(open(BASE)) if os.path.exists(BASE) else {}

PROBE=b'''import json,subprocess
c=json.load(open('/usr/local/etc/xray/config.json'))
ib=[x for x in c['inbounds'] if x.get('tag')=='vless-in'][0]
rs=ib['streamSettings']['realitySettings']
o=subprocess.run(['/usr/local/bin/xray','x25519','-i',rs.get('privateKey','')],capture_output=True,text=True)
pub=''
for ln in (o.stdout+o.stderr).splitlines():
    if 'public' in ln.lower() or 'password' in ln.lower(): pub=ln.split(':')[-1].strip()
print(pub+'|'+(rs.get('serverNames',[''])[0])+'|'+','.join(rs.get('shortIds',[]))+'|'+ib['settings'].get('decryption',''))
'''
b=base64.b64encode(PROBE).decode()
def probe(node):
    ip=node['address']
    cmd='echo %s | base64 -d | python3'%b
    if is_local(node): o=subprocess.run(cmd,shell=True,capture_output=True,text=True,timeout=30)
    else: o=subprocess.run(['ssh','-i',KEY,'-o','StrictHostKeyChecking=no','-o','ConnectTimeout=12','-o','BatchMode=yes','root@'+ip,cmd],capture_output=True,text=True,timeout=40)
    return (o.stdout or '').strip()

alerts=[]; synced=[]; changed=False; newbase={}
for node in nodes:
    ip=node['address']; tag=node_code(node)
    parts=probe(node).split('|')
    if len(parts)<4:
        alerts.append('%s 探测失败'%tag)
        if ip in baseline: newbase[ip]=baseline[ip]
        continue
    pub,sni,sids,dec=parts[0],parts[1],parts[2],parts[3]
    dech=hashlib.sha256(dec.encode()).hexdigest()[:16]
    newbase[ip]={'pub':pub,'sni':sni,'sids':sids,'dech':dech}
    n=byaddr.get(ip)
    if not n: alerts.append('%s 面板无此节点'%tag); continue
    fix=[]
    if pub and n.get('pbk')!=pub: n['pbk']=pub; fix.append('pbk')
    if sni and n.get('sni')!=sni: n['sni']=sni; fix.append('sni')
    if sids and (n.get('sid') or '')!=sids.split(',')[0]: n['sid']=sids.split(',')[0]; fix.append('sid')
    if fix: synced.append('%s→%s'%(tag,'/'.join(fix))); changed=True
    if ip in baseline and baseline[ip].get('dech')!=dech:
        alerts.append('%s PQ密钥轮换(decryption变化):面板encryption须人工 xray vlessenc 重配+重生成订阅'%tag)

if not DRY:
    if changed:
        open(D+'config.json.tmp','w').write(json.dumps(cfg,ensure_ascii=False,indent=2)); os.chmod(D+'config.json.tmp',0o600); os.replace(D+'config.json.tmp',D+'config.json')
    open(BASE+'.tmp','w').write(json.dumps(newbase,ensure_ascii=False)); os.chmod(BASE+'.tmp',0o600); os.replace(BASE+'.tmp',BASE)
    if synced or alerts:
        try:
            f=cfg['alerts']['feishu']; bu=f.get('base','https://open.feishu.cn')
            tok=json.loads(urllib.request.urlopen(urllib.request.Request(bu+'/open-apis/auth/v3/tenant_access_token/internal',
                data=json.dumps({'app_id':f['app_id'],'app_secret':f['app_secret']}).encode(),
                headers={'Content-Type':'application/json'}),timeout=15).read())['tenant_access_token']
            m='🔐 VPN 参数哨兵 '+time.strftime('%Y-%m-%d %H:%M')+'\n'+('已自动同步面板: '+' ; '.join(synced)+'\n' if synced else '')+('⚠️需人工: '+' ; '.join(alerts) if alerts else '')
            body={'receive_id':f['chat_id'],'msg_type':'text','content':json.dumps({'text':m},ensure_ascii=False)}
            urllib.request.urlopen(urllib.request.Request(bu+'/open-apis/im/v1/messages?receive_id_type=chat_id',
                data=json.dumps(body,ensure_ascii=False).encode(),
                headers={'Authorization':'Bearer '+tok,'Content-Type':'application/json'},method='POST'),timeout=20)
        except Exception: pass
print('[%s]%s 参数哨兵: 基线%s | 自动同步%d | 告警%d'%(time.strftime('%Y-%m-%d %H:%M'),' [DRY]' if DRY else '','首建'if not baseline else'比对',len(synced),len(alerts)))
for s in synced: print('  自动同步面板:',s)
for a in alerts: print('  告警:',a)
if not synced and not alerts: print('  全部配置节点参数与面板完全一致,无漂移 ✓')
