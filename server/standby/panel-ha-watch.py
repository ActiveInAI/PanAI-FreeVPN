#!/usr/bin/env python3
"""Observe primary health and invoke the verified automatic transaction once."""
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import time
import uuid
import urllib.request

ROOT=Path('/root/a1-standby')
ENGINE=Path('/usr/local/lib/panai-panel/panel-ha-transition.py')
WHOLE_ENGINE=Path('/usr/local/lib/panai-panel/panel-ha-whole-host.py')
WHOLE_POLICY=Path('/etc/panai-panel/whole-host-policy.json')


def notify(operation,message):
    cfg=json.loads(Path('/etc/panai-monitor.json').read_text())['feishu']
    base=cfg.get('base','https://open.feishu.cn')
    if base!='https://open.feishu.cn':raise RuntimeError('monitor notification destination changed')
    request=urllib.request.Request(base+'/open-apis/auth/v3/tenant_access_token/internal',
        data=json.dumps({'app_id':cfg['app_id'],'app_secret':cfg['app_secret']}).encode(),
        headers={'Content-Type':'application/json'})
    token=json.loads(urllib.request.urlopen(request,timeout=15).read())['tenant_access_token']
    body={'receive_id':cfg['chat_id'],'msg_type':'text','uuid':operation,
          'content':json.dumps({'text':message},ensure_ascii=False)}
    request=urllib.request.Request(base+'/open-apis/im/v1/messages?receive_id_type=chat_id',
        data=json.dumps(body).encode(),headers={'Content-Type':'application/json','Authorization':'Bearer '+token})
    response=json.loads(urllib.request.urlopen(request,timeout=20).read())
    if response.get('code')!=0:raise RuntimeError('notification not acknowledged')


def decision(state,healthy,active,now,grace=180):
    if state.get('phase') in ('attempt_pending','requires_reconciliation'):return 'reconcile'
    if active:return 'active'
    if healthy:return 'healthy'
    if not state.get('unavailable_since'):return 'observe'
    return 'takeover' if now-state['unavailable_since']>=grace else 'observe'


def primary_healthy():
    for _ in range(3):
        p=subprocess.run(['curl','--fail','--noproxy','*','--resolve','vpn.arch-gpt.com:443:93.179.112.188',
             '--connect-timeout','4','--max-time','8','-sS','https://vpn.arch-gpt.com/healthz'],capture_output=True,timeout=10)
        if p.returncode==0:
            try:
                if json.loads(p.stdout).get('version'):return True
            except ValueError:pass
    return False


def verify_completion(ha,operation,result):
    if not isinstance(result,dict) or result.get('phase')!='active' or result.get('operation_id')!=operation:
        raise RuntimeError('transition result unverified')
    active=json.loads(ha.protected(ROOT/'ACTIVE'))
    whole=result.get('source')=='LAX' and result.get('destination')=='IAD' and result.get('authority_epoch') is not None
    journal=json.loads(ha.protected(ROOT/'operations'/operation/('whole-host' if whole else 'transition')/'journal.json'))
    if not isinstance(active,dict) or not isinstance(journal,dict):
        raise RuntimeError('invalid durable completion evidence')
    expected=journal.get('snapshot_sha256')
    if not (isinstance(expected,str) and re.fullmatch('[0-9a-f]{64}',expected)
            and active.get('operation_id')==operation and active.get('phase')=='active'
            and active.get('snapshot_sha256')==expected
            and journal.get('operation_id')==operation and journal.get('phase')=='active'
            and ((whole and active.get('whole_host') is True
                  and type(result['authority_epoch']) is int and result['authority_epoch']>=2
                  and active.get('authority_epoch')==journal.get('authority_epoch')==result['authority_epoch']
                  and journal.get('source')=='LAX' and journal.get('destination')=='IAD')
                 or (not whole and journal.get('direction')=='takeover' and journal.get('mode')=='automatic'))
            and ha.api_healthy()):
        raise RuntimeError('durable role, transaction or actual API not verified')


def run_round(ha):
    fd=os.open(ROOT/'monitor.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    import fcntl
    with os.fdopen(fd,'a') as lock:
        info=os.fstat(lock.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or info.st_mode&0o077:
            raise RuntimeError('unsafe monitor lock')
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if os.path.lexists(ROOT/'MAINTENANCE'):return
        path=ROOT/'verified-monitor-state.json'
        state=json.loads(ha.protected(path)) if path.exists() else {}
        healthy=primary_healthy();action=decision(state,healthy,os.path.lexists(ROOT/'ACTIVE'),time.time())
        if action=='healthy':
            ha.atomic(path,{'phase':'healthy','checked_at':time.time()})
            print('primary API healthy; no transition');return
        if action=='active':print('standby role exists; no repeated takeover');return
        if action=='reconcile':print('prior transition outcome needs reconciliation; no replay');return
        if action=='observe':
            ha.atomic(path,dict(state,phase='observing',unavailable_since=state.get('unavailable_since') or time.time()))
            print('primary unavailable; startup grace retained');return
        whole=os.path.lexists(WHOLE_POLICY)
        if whole:
            policy=json.loads(ha.protected(WHOLE_POLICY))
            if policy.get('enabled') is not True:
                ha.atomic(path,dict(state,phase='observing',unavailable_since=state.get('unavailable_since') or time.time()))
                print('whole-host authority mode staged; takeover not armed');return
        operation=uuid.uuid4().hex
        ha.atomic(path,dict(state,phase='attempt_pending',operation_id=operation))
        try:
            command=['/usr/bin/python3',str(WHOLE_ENGINE),operation] if whole else ['/usr/bin/python3',str(ENGINE),'takeover',operation,'--mode','automatic']
            p=subprocess.run(command,capture_output=True,timeout=240)
            if p.returncode:raise RuntimeError('automatic transition incomplete/refused')
            result=json.loads(p.stdout)
            verify_completion(ha,operation,result)
            ha.atomic(path,{'phase':'active','operation_id':operation,'checked_at':time.time()})
            try:
                notify(operation,'【Arch-GPT VPN】已验证自动接管完成，面板写入端为 IAD；LAX 保持停写。'+
                       '\n操作号：'+operation+'\nVPN转发未重启；回切须执行已验证的人工事务。')
            except (OSError,ValueError,RuntimeError):
                raise SystemExit('takeover active; notification outcome needs reconciliation, no message replay')
            print('verified automatic takeover committed')
        except (OSError,ValueError,RuntimeError,subprocess.SubprocessError):
            ha.atomic(path,dict(state,phase='requires_reconciliation',operation_id=operation))
            notify(operation,'【Arch-GPT VPN】自动接管未得到完整验收，已阻止重放。'+
                   '\n操作号：'+operation+'\n请核对持久事务与停写标记；不要直接解包冷备或强行清标记。')
            raise SystemExit('transition not verified; manual reconciliation required')


def main():
    if os.getuid()!=0:raise SystemExit('root required')
    spec=importlib.util.spec_from_file_location('ha_watch_control',ENGINE.with_name('panel-ha-control.py'))
    ha=importlib.util.module_from_spec(spec);spec.loader.exec_module(ha)
    run_round(ha)

if __name__=='__main__':main()
