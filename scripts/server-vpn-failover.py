#!/usr/bin/env python3
import concurrent.futures
import json
import os
from pathlib import Path
import subprocess

NODES = [('USA-IAD-A1', 30858), ('USA-LAX-A1', 30828),
         ('NLD-AMS-A1', 30818), ('NZL-AKL-A1', 30848)]
STATE = Path('/var/lib/panai-vpn-repair/server-failover.json')


def select_node(healthy, current, primary_streak):
    """立即避开已失败出口；主节点连续两次健康后回归，避免来回抖动。"""
    primary = NODES[0][0]
    if current in healthy and current != primary and primary_streak < 2:
        return current
    return next((name for name, port in NODES if name in healthy), None)


def probe(item):
    name, port = item
    try:
        r = subprocess.run(['curl', '--silent', '--noproxy', '', '--socks5-hostname',
                            f'127.0.0.1:{port}', '--connect-timeout', '4', '--max-time', '8',
                            '-o', '/dev/null', '-w', '%{http_code}',
                            'https://www.google.com/generate_204'],
                           capture_output=True, text=True, timeout=12)
        return name, r.returncode == 0 and r.stdout == '204'
    except subprocess.TimeoutExpired:
        return name, False


def main():
    if STATE.exists():
        state = json.loads(STATE.read_text())
    else:
        state = {'selected': 'USA-IAD-A1', 'primary_streak': 0}
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        probes = dict(pool.map(probe, NODES))
    healthy = {name for name, ok in probes.items() if ok}
    streak = state.get('primary_streak', 0) + 1 if probes[NODES[0][0]] else 0
    selected = select_node(healthy, state.get('selected'), streak)
    args = ['/usr/local/bin/xray', 'api', 'bo', '-s=127.0.0.1:10855', '-b=server-auto']
    args += [selected] if selected else ['-r']
    r = subprocess.run(args, capture_output=True, text=True, timeout=10)
    if r.returncode:
        raise SystemExit('运行时出口设置失败 rc=' + str(r.returncode))
    actual = subprocess.run(['/usr/local/bin/xray', 'api', 'bi', '-s=127.0.0.1:10855', 'server-auto'],
                            capture_output=True, text=True, timeout=10)
    override = actual.stdout.split('- Selecting Override:', 1)[-1].split('- Selects:', 1)[0]
    if selected and (actual.returncode or selected not in override):
        raise SystemExit('运行时出口验证失败')
    STATE.parent.mkdir(parents=True, exist_ok=True)
    temp = STATE.with_suffix('.tmp')
    temp.write_text(json.dumps({'selected': selected, 'primary_streak': min(streak, 2), 'probes': probes}))
    temp.chmod(0o600)
    os.replace(temp, STATE)
    print('egress=' + str(selected) + ' healthy=' + ','.join(sorted(healthy)), flush=True)


if __name__ == '__main__':
    main()
