#!/usr/bin/env python3
# A1 双主值守 —— 跑在 USA-IAD-A1(2026-09-17 从已退订的 A2 搬来)。
# A1 真挂(3 次探测全失败)→ takeover 起面板 + 置 ACTIVE + 飞书告警;
# A1 恢复但 ACTIVE 还在 → 告警"双主风险,请人工 failback"(不自动压制,避免开反向通道)。
# 判死极严格,宁晚切不误切。
#
# 2026-09-24 三处修正,起因是一次"宣告成功但从未服务"的接管把飞书刷了一整夜:
#   ① 身份写死成 A2、URL 写死成已退订的 104.194.83.102 —— 告警把人指向一个死 IP。
#   ② takeover.sh 的退出码被丢掉,面板起没起都照发"接管完成"。那次 8443 被
#      archgpt-web-443.conf 的 127.0.0.1:8443 proxy_protocol 监听占住,面板从未绑上,
#      而 ACTIVE 却已无条件写下 → 之后每 5 分钟一条"双主风险",清不掉。
#      现在:必须真探到 200 才算接管成功、才写 ACTIVE;失败就说失败。
#   ③ 双主告警无抑制。同一状态每 5 分钟重发 = 一天 288 条。现在按 SPLIT_EVERY 抑制,
#      状态恢复正常时清掉计时,保证下次真出事第一条不被吞。
import json
import os
import subprocess
import time
import urllib.request
import fcntl
import socket
import sys

# 路径与阈值都可由环境变量覆盖 —— 不是为了灵活,是为了这套值守终于能被测试。
# 在此之前它没有任何自动化判据:上一版把 ACTIVE 写早了、把死 IP 写进告警,
# 都是靠人在飞书里被刷了一夜才发现的。
MON_DIR = os.environ.get('STANDBY_DIR', '/root/a1-standby')
A1 = os.environ.get('STANDBY_A1', '93.179.112.188')
SELF_CODE = os.environ.get('STANDBY_SELF_CODE', 'USA-IAD-A1')
SELF_IP = os.environ.get('STANDBY_SELF_IP', '45.11.230.84')
CFG = os.environ.get('STANDBY_CFG', '/etc/panai-monitor.json')
TAKEOVER = os.environ.get('STANDBY_TAKEOVER', MON_DIR + '/takeover.sh')
ACTIVE = MON_DIR + '/ACTIVE'
SPLIT_STAMP = MON_DIR + '/last-split-alert'
TRY_STAMP = MON_DIR + '/last-takeover-try'
SPLIT_EVERY = int(os.environ.get('STANDBY_SPLIT_EVERY', 6 * 3600))
RETRY_EVERY = int(os.environ.get('STANDBY_RETRY_EVERY', 3600))
PROBE_GAP = float(os.environ.get('STANDBY_PROBE_GAP', 8))   # 三次探测之间的间隔
DOMAIN = os.environ.get('STANDBY_PANEL_DOMAIN', 'vpn.arch-gpt.com')
UNAVAILABLE = MON_DIR + '/unavailable-since'
STARTUP_GRACE = int(os.environ.get('STANDBY_STARTUP_GRACE', 180))

os.makedirs(MON_DIR, mode=0o700, exist_ok=True)
_lock = open(MON_DIR + '/operation.lock', 'a')
try:
    fcntl.flock(_lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
except BlockingIOError:
    print('another standby operation is running; no side effects')
    sys.exit(0)
if os.path.exists(MON_DIR + '/MAINTENANCE'):
    print('standby maintenance is active; no probe or takeover')
    sys.exit(0)

f = json.load(open(CFG))['feishu']


def probe_once():
    panel = subprocess.run(
        ['curl', '-sS', '--noproxy', '*', '--resolve', '%s:443:%s' % (DOMAIN, A1),
         '-o', '/dev/null', '-w', '%{http_code}', '--connect-timeout', '4', '--max-time', '8',
         'https://%s/healthz' % DOMAIN], capture_output=True, text=True)
    return panel.returncode == 0 and panel.stdout.strip() == '200'


def host_alive():
    """Host reachability prevents a false takeover; it never proves API readiness."""
    try:
        with socket.create_connection((A1, 443), timeout=3):
            return True
    except OSError:
        return False


def writer_stop_proof():
    """Observe the restricted channel. Unreviewed/missing proof denies takeover."""
    nonce = os.urandom(16).hex()
    try:
        result = subprocess.run(
            ['ssh', '-F', '/dev/null', '-i', '/root/.ssh/panai-panel-fence',
             '-o', 'IdentitiesOnly=yes', '-o', 'BatchMode=yes',
             '-o', 'StrictHostKeyChecking=yes', '-o', 'ConnectTimeout=6',
             'root@' + A1, 'status ' + nonce], capture_output=True, text=True, timeout=10)
        if result.returncode:
            return False
        proof = json.loads(result.stdout)
        return (proof.get('operation_id') == nonce
                and proof.get('fence_operation_id') == nonce
                and proof.get('fence_phase') == 'writers_stopped'
                and proof.get('writer_policy_verified') is True
                and proof.get('safe_to_takeover') is True)
    except Exception:
        return False


def a1_alive():
    for _ in range(3):
        if probe_once():
            return True
        time.sleep(PROBE_GAP)
    return False


def standby_panel_ok():
    """接管后本机面板是不是真的在服务。

    这是上一版最关键的缺口:takeover.sh 里 `nginx -t && systemctl reload nginx`
    成功不等于 8443 绑上了 —— 同端口上另有一个更具体的 127.0.0.1 监听时,
    通配监听根本不会生效,而脚本照样 echo "接管完成"。只有真探一次才算数。
    """
    result = subprocess.run(
        ['curl', '-sS', '--noproxy', '*', '--resolve', '%s:443:%s' % (DOMAIN, SELF_IP),
         '-o', '/dev/null', '-w', '%{http_code}', '--connect-timeout', '4', '--max-time', '8',
         'https://%s/healthz' % DOMAIN],
        capture_output=True, text=True)
    out = result.stdout.strip()
    local_ok = False
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open('http://127.0.0.1:9009/panel/info/', timeout=3) as response:
            local_ok = response.status == 200 and bool(json.loads(response.read(65536)).get('version'))
    except Exception:
        pass
    return result.returncode == 0 and out == '200' and local_ok, (out or '000') if local_ok else 'local_api_unavailable'


def feishu(m):
    base = f.get('base', 'https://open.feishu.cn')
    tok = json.loads(urllib.request.urlopen(urllib.request.Request(
        base + '/open-apis/auth/v3/tenant_access_token/internal',
        data=json.dumps({'app_id': f['app_id'], 'app_secret': f['app_secret']}).encode(),
        headers={'Content-Type': 'application/json'}), timeout=15).read())['tenant_access_token']
    body = {'receive_id': f['chat_id'], 'msg_type': 'text',
            'content': json.dumps({'text': m}, ensure_ascii=False)}
    urllib.request.urlopen(urllib.request.Request(
        base + '/open-apis/im/v1/messages?receive_id_type=chat_id',
        data=json.dumps(body, ensure_ascii=False).encode(),
        headers={'Authorization': 'Bearer ' + tok, 'Content-Type': 'application/json'},
        method='POST'), timeout=20)


def aged(path, seconds):
    """距上次打点是否已超过 seconds。文件不存在 = 从未打点 = 该发。"""
    try:
        return (time.time() - os.path.getmtime(path)) >= seconds
    except OSError:
        return True


def stamp(path):
    with open(path, 'w') as fh:
        fh.write(time.strftime('%Y-%m-%d %H:%M:%S'))


def unstamp(path):
    try:
        os.remove(path)
    except OSError:
        pass


alive = a1_alive()
active = os.path.exists(ACTIVE)

if not alive and not active:
    if host_alive():
        unstamp(UNAVAILABLE)
        print('primary host reachable, API not ready; no automatic takeover')
        sys.exit(0)
    if not os.path.exists(UNAVAILABLE):
        stamp(UNAVAILABLE)
    if not aged(UNAVAILABLE, STARTUP_GRACE):
        print('primary unavailable; startup grace retained, no takeover')
        sys.exit(0)
    if not writer_stop_proof():
        print('primary writer-stop proof unavailable; no automatic takeover')
        sys.exit(0)
elif alive:
    unstamp(UNAVAILABLE)

if not alive and not active:
    if not aged(TRY_STAMP, RETRY_EVERY):
        print('[%s] A1 仍不可达,但上次接管尝试不足 %d 分钟,本轮不重试'
              % (time.strftime('%Y-%m-%d %H:%M'), RETRY_EVERY // 60))
    else:
        stamp(TRY_STAMP)
        r = subprocess.run(['bash', TAKEOVER],
                           capture_output=True, text=True, timeout=150)
        ok, code = standby_panel_ok()
        if r.returncode == 0 and ok:
            # 只有真的探到 200 才置 ACTIVE。写早了就会留下一个清不掉的标记。
            with open(ACTIVE, 'w') as fh:
                fh.write(time.strftime('%Y-%m-%d %H:%M'))
            unstamp(SPLIT_STAMP)
            feishu('🔴 A1 无响应(探3次全失败),%s 已自动接管面板。\n'
                   '管理面板改用 https://%s:8443/(ops 密码不变)。\n'
                   'VPN 客户端不受影响(订阅多节点)。\n'
                   '⚠ A1 修复后**别直接启 A1 面板**,在 A1 跑 bash /root/a1-standby/failback.sh 回切。\n'
                   % (SELF_CODE, SELF_IP) + (r.stdout or '')[-180:])
        else:
            # 接管没成 —— 绝不置 ACTIVE、绝不给一个打不开的地址。
            feishu('🔴 A1 无响应,但 %s 接管**失败**,当前无可用管理面板。\n'
                   '接管脚本退出码=%s,本机 8443/healthz=%s\n'
                   '需人工介入:先看 %s 上 8443 是否被别的 server 块占住'
                   '(archgpt-web-443.conf 有 127.0.0.1:8443 proxy_protocol)。\n'
                   'VPN 客户端不受影响(订阅多节点),仅面板不可用。\n'
                   % (SELF_CODE, r.returncode, code, SELF_CODE)
                   + (r.stdout or '')[-180:] + (r.stderr or '')[-180:])
elif alive and active:
    if aged(SPLIT_STAMP, SPLIT_EVERY):
        stamp(SPLIT_STAMP)
        feishu('🟡 A1 已恢复,但 %s 仍在接管中(双主风险!)。\n'
               '请立即在 A1 跑: bash /root/a1-standby/failback.sh\n'
               '(=停 %s 面板+按需回灌 roster+A1 复主;人工执行,不自动压制以免开反向通道)\n'
               '本提醒每 %d 小时最多一条。' % (SELF_CODE, SELF_CODE, SPLIT_EVERY // 3600))
else:
    # 状态正常:清掉抑制计时,保证下次真出事第一条立刻发得出去。
    unstamp(SPLIT_STAMP)
    unstamp(TRY_STAMP)

print('[%s] A1存活=%s %s接管中=%s' % (time.strftime('%Y-%m-%d %H:%M'), alive, SELF_CODE, active))
