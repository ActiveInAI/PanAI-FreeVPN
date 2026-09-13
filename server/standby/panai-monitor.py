#!/usr/bin/env python3
# A2 监控 A1(仅美国 A1↔A2,不碰荷兰、不动 DNS、不开 A2→A1 反向 ssh)。
# A1 真挂(脚本内 3 次探测全失败)→自动 takeover 起面板+置 ACTIVE+飞书告警;
# A1 恢复但 ACTIVE 在→告警"双主风险,请人工 failback"(不自动压制,避免开反向通道)。判死极严格,宁晚切不误切。
import subprocess,json,urllib.request,os,time
A1='93.179.112.188'; CFG='/etc/panai-monitor.json'; ACTIVE='/root/a1-standby/ACTIVE'
f=json.load(open(CFG))['feishu']
def probe_once():
    panel=subprocess.run(['curl','-sk','-o','/dev/null','-w','%{http_code}','--max-time','6',
        'https://%s:8443/healthz'%A1],capture_output=True,text=True).stdout.strip()=='200'
    if panel: return True
    return subprocess.run('timeout 5 bash -c "echo >/dev/tcp/%s/443" 2>/dev/null'%A1,shell=True).returncode==0
def a1_alive():
    for _ in range(3):
        if probe_once(): return True
        time.sleep(8)
    return False
def feishu(m):
    base=f.get('base','https://open.feishu.cn')
    tok=json.loads(urllib.request.urlopen(urllib.request.Request(base+'/open-apis/auth/v3/tenant_access_token/internal',
        data=json.dumps({'app_id':f['app_id'],'app_secret':f['app_secret']}).encode(),
        headers={'Content-Type':'application/json'}),timeout=15).read())['tenant_access_token']
    body={'receive_id':f['chat_id'],'msg_type':'text','content':json.dumps({'text':m},ensure_ascii=False)}
    urllib.request.urlopen(urllib.request.Request(base+'/open-apis/im/v1/messages?receive_id_type=chat_id',
        data=json.dumps(body,ensure_ascii=False).encode(),
        headers={'Authorization':'Bearer '+tok,'Content-Type':'application/json'},method='POST'),timeout=20)
alive=a1_alive(); active=os.path.exists(ACTIVE)
if not alive and not active:
    r=subprocess.run(['bash','/root/a1-standby/takeover.sh'],capture_output=True,text=True,timeout=150)
    open(ACTIVE,'w').write(time.strftime('%Y-%m-%d %H:%M'))
    feishu('🔴 A1 无响应(探3次全失败),A2 已自动接管面板。\n管理面板改用 https://104.194.83.102:8443/(ops 密码不变)。\nVPN 客户端不受影响(订阅多节点)。\n⚠ A1 修复后**别直接启 A1 面板**,在 A1 跑 bash /root/a1-standby/failback.sh 回切。\n'+(r.stdout or '')[-180:])
elif alive and active:
    feishu('🟡 A1 已恢复,但 A2 仍在接管中(双主风险!)。\n请立即在 A1 跑: bash /root/a1-standby/failback.sh\n(=停 A2 面板+回灌 roster 到 A1+A1 复主;人工执行,不自动压制以免开反向通道)')
print('[%s] A1存活=%s A2接管中=%s'%(time.strftime('%Y-%m-%d %H:%M'),alive,active))
