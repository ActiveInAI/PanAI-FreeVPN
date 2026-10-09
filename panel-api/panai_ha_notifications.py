# SPDX-License-Identifier: AGPL-3.0-or-later
"""Durable alert intent; bounded Feishu dedup retry, no blind webhook replay.

Feishu's official message model documents UUID dedup for one hour:
https://larksuite.github.io/oapi-sdk-java/com/lark/oapi/service/im/v1/model/CreateMessageReqBody.Builder.html
Only one pending notice is attempted per collector round. API rejects and expired
or non-idempotent unknown outcomes remain latched; business writes can continue.
"""
import copy
import hashlib
import json
import time
import uuid
import urllib.error
import panai_ha_state as state

RECORD='ha-notifications.json'


def fingerprint(value):return hashlib.sha256(json.dumps(value,sort_keys=True,ensure_ascii=False).encode()).hexdigest()


def targets(alert,event):
    routes=alert._routes();out=[];rank=alert.SEV_RANK.get(event.get('severity','medium'),1)
    chats=set();p2p=alert._load(alert.P2P_CACHE,{})
    for index,route in enumerate(routes):
        if rank<alert.SEV_RANK.get(route.get('min_severity','low'),0):continue
        out.append({'kind':'route','index':index,'route_sha256':fingerprint(route)})
        if route.get('chat_id'):chats.add(route['chat_id'])
    for chat in event.get('chat_ids') or []:
        if chat not in chats:out.append({'kind':'chat','id':chat});chats.add(chat)
    for person in event.get('dm') or []:
        if p2p.get(person) not in chats:out.append({'kind':'dm','id':person})
    return out


def queue(alert,event):
    if alert._no_record_name(event.get('name')):return
    records=state.load(RECORD,{'notices':{}})
    if len(records['notices'])>=2000:raise state.StateBlocked('notification queue requires reconciliation')
    event['delivery_batch']=uuid.uuid4().hex
    for target in targets(alert,event):
        operation=uuid.uuid4().hex
        records['notices'][operation]={'operation_id':operation,'batch':event['delivery_batch'],
            'event':copy.deepcopy(event),'target':target,'phase':'prepared','attempts':0}
    state.save(RECORD,records)


def operational(config,text,kind='ops_check'):
    """Preserve the legacy operational job's single configured Feishu destination."""
    destination=(config.get('alerts') or {}).get('feishu') or {}
    if not (destination.get('app_id') and destination.get('app_secret') and destination.get('chat_id')):return
    records=state.load(RECORD,{'notices':{}})
    if len(records['notices'])>=2000:raise state.StateBlocked('notification queue requires reconciliation')
    operation=uuid.uuid4().hex;batch=uuid.uuid4().hex
    event={'type':kind,'uuid':'','name':'','key':fingerprint(text),'msg':text,'ts':int(time.time()),
           'label':'运维检查','severity':'medium','channels':[],'delivery_batch':batch}
    records['notices'][operation]={'operation_id':operation,'batch':batch,'event':event,
        'target':{'kind':'chat','id':destination['chat_id']},'phase':'prepared','attempts':0}
    state.save(RECORD,records)


def private_test(event,recipients):
    records=state.load(RECORD,{'notices':{}});batch=uuid.uuid4().hex
    event=dict(event,delivery_batch=batch,channels=[])
    for person in dict.fromkeys(recipients):
        if len(records['notices'])>=2000:raise state.StateBlocked('notification queue requires reconciliation')
        operation=uuid.uuid4().hex
        records['notices'][operation]={'operation_id':operation,'batch':batch,'event':copy.deepcopy(event),
            'target':{'kind':'dm','id':person},'phase':'prepared','attempts':0}
    if recipients:state.save(RECORD,records)
    return len(dict.fromkeys(recipients))


def resolve(alert,notice):
    target=notice['target'];event=notice['event'];at=[]
    if target['kind']=='route':
        routes=alert._routes();index=target['index']
        if index>=len(routes) or fingerprint(routes[index])!=target['route_sha256']:
            raise RuntimeError('notification route changed')
        route=routes[index];channel=route.get('channel')
        if channel=='wecom':return channel,route.get('webhook'),list(route.get('at') or [])
        if channel!='feishu':raise RuntimeError('notification channel unsupported')
        receiver=route.get('chat_id');kind='chat_id';at=list(route.get('at') or [])
    elif target['kind']=='chat':channel='feishu';receiver=target['id'];kind='chat_id'
    elif target['kind']=='dm':channel='feishu';receiver=target['id'];kind='open_id'
    else:raise RuntimeError('notification target unsupported')
    for person in event.get('at') or []:
        if person not in at:at.append(person)
    if event.get('severity')=='high' and alert._acfg().get('high_at_all') and 'all' not in at:at.append('all')
    if event.get('severity')!='high' or kind=='open_id':at=[]
    return channel,(kind,receiver),at


@state.atomic
def mark(operation,phase,error=None):
    records=state.load(RECORD,{'notices':{}});notice=records['notices'].get(operation)
    if notice is None:return
    notice['phase']=phase
    if error:notice['error_kind']=error
    state.save(RECORD,records)


@state.atomic
def begin(operation,now,idempotent):
    records=state.load(RECORD,{'notices':{}});notice=records['notices'].get(operation)
    if notice is None:return None
    if notice['phase']=='pending':
        first=notice.get('started_at',0)
        if not idempotent or notice['attempts']!=1 or not 0<=now-first<3300:
            notice['phase']='requires_reconciliation';state.save(RECORD,records);return None
    elif notice['phase']!='prepared':return None
    notice['phase']='pending';notice['attempts']+=1;notice.setdefault('started_at',now)
    state.save(RECORD,records);return copy.deepcopy(notice)


@state.atomic
def confirmed(operation,channel,response=None):
    records=state.load(RECORD,{'notices':{}});notice=records['notices'].get(operation)
    if notice is None:return
    log=state.load('alert-log.json',[])
    for event in log:
        if event.get('delivery_batch')==notice['batch']:
            if channel not in event.setdefault('channels',[]):event['channels'].append(channel)
    if notice['target']['kind']=='dm' and (response or {}).get('chat_id'):
        cache=state.load('feishu-p2p.json',{});cache[notice['target']['id']]=response['chat_id'];state.save('feishu-p2p.json',cache)
    del records['notices'][operation];state.save(RECORD,records);state.save('alert-log.json',log)


def deliver_pending(alert):
    if not state.enabled():return
    state.check_writer_role();records=state.load(RECORD,{'notices':{}})
    notice=next((item for item in records['notices'].values() if item['phase'] in ('prepared','pending')),None)
    if notice is None:return
    operation=notice['operation_id']
    if alert._no_record_name(notice['event'].get('name')):
        drop(operation);return
    try:channel,receiver,at=resolve(alert,notice)
    except RuntimeError:mark(operation,'requires_reconciliation','route_changed');return
    if channel=='feishu':
        config=alert._acfg().get('feishu') or {}
        if config.get('base','https://open.feishu.cn')!='https://open.feishu.cn':
            mark(operation,'requires_reconciliation','destination_changed');return
        token=alert._feishu_token(config)
        if not token:mark(operation,'requires_reconciliation','authentication_unverified');return
    current=begin(operation,int(time.time()),channel=='feishu')
    if current is None:return
    event=current['event']
    if channel=='wecom':
        # Unknown webhook outcome is never retried without provider idempotency.
        if alert._send_wecom(event,receiver,at):confirmed(operation,'wecom')
        return
    kind,recipient=receiver
    if not recipient:mark(operation,'requires_reconciliation','recipient_missing');return
    mentions=''.join(f'<at user_id="{person}"></at>' for person in at)
    text=(mentions+' ' if mentions else '')+alert._msg_text(event)
    payload={'receive_id':recipient,'msg_type':'text','uuid':operation,
             'content':json.dumps({'text':text},ensure_ascii=False)}
    try:
        result=alert._http_json('https://open.feishu.cn/open-apis/im/v1/messages?receive_id_type='+kind,
                               payload,headers={'Authorization':'Bearer '+token})
    except urllib.error.HTTPError as failure:
        if failure.code in (400,401,403,404):mark(operation,'requires_reconciliation','provider_rejected')
        return
    except (OSError,ValueError):return  # Original pending id remains; at most one bound UUID retry.
    if result.get('code')!=0:mark(operation,'requires_reconciliation','provider_rejected');return
    confirmed(operation,'feishu-dm' if kind=='open_id' else 'feishu',result.get('data') or {})


@state.atomic
def drop(operation):
    records=state.load(RECORD,{'notices':{}})
    records['notices'].pop(operation,None);state.save(RECORD,records)
