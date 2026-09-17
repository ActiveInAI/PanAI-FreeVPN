#!/usr/bin/env python3
"""Verify closed location routes, subscription filtering and live VPN exits.

Uses only the designated server test account. No subscription/credentials are
printed, saved, or placed in curl's command line. No switching or service writes.
"""
import concurrent.futures
import json
import re
import shlex
import subprocess
import sys

NODES = [('A1', '93.179.112.188', 10828), ('NZL', '194.5.147.41', 10848), ('IAD', '45.11.230.84', 10858),
         ('NL', '185.239.69.219', 10818), ('NZ', '194.5.147.41', 10848)]
DOMAIN = 'sub.ko.tw.cn'
TEST_ACCOUNT = '服务器专用-006'


def test_subscription():
    code = ("import json; r=json.load(open('/etc/panai-panel/roster.json')); "
            "s=[v.get('subid') for v in r.values() if v.get('name')=="+repr(TEST_ACCOUNT)+
            "]; assert len(s)==1 and s[0]; print(s[0])")
    r = subprocess.run(['ssh', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10',
                        'root@'+NODES[0][1], 'python3 -c '+shlex.quote(code)],
                       capture_output=True, text=True, timeout=25)
    value = r.stdout.strip()
    if r.returncode or not re.fullmatch(r'[A-Za-z0-9_-]{8,128}', value):
        raise RuntimeError('designated test subscription lookup failed; no requests sent')
    return value


def check(node, subscription):
    name, ip, port = node
    failures = []
    for ua in ('Mozilla/5.0', 'v2rayNG/1.8.5'):
        cases = [('location-page', '/loc/'+'0'*32, '404'),
                 ('location-report', '/loc/report', '404'),
                 ('location-auto', '/loc/auto', '404'),
                 ('subscription', '/'+subscription, '404' if ua.startswith('Mozilla') else '200')]
        for label, path, expected in cases:
            r = subprocess.run(['curl', '--config', '-', '--noproxy', '*', '--interface', 'enP7s7',
                                '--resolve', f'{DOMAIN}:2096:{ip}', '--max-time', '15',
                                '-s', '-o', '/dev/null', '-w', '%{http_code}', '-A', ua],
                               input=f'url = "https://{DOMAIN}:2096{path}"\n',
                               capture_output=True, text=True, timeout=20)
            if r.returncode or r.stdout != expected:
                failures.append(label+(' browser' if ua.startswith('Mozilla') else ' vpn'))
    r = subprocess.run(['curl', '--proxy', f'socks5h://127.0.0.1:{port}', '--noproxy', '',
                        '--max-time', '20', '-s', 'https://api.ipify.org'],
                       capture_output=True, text=True, timeout=25)
    if r.returncode or r.stdout.strip() != ip:
        failures.append('actual VPN egress')
    return {'node': name, 'checks': 9, 'failures': failures, 'ok': not failures}


def main():
    try:
        subscription = test_subscription()
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(lambda node: check(node, subscription), NODES))
        for result in results:
            print(json.dumps(result, sort_keys=True))
        return 0 if all(r['ok'] for r in results) else 1
    except Exception:
        print('Verification failed or timed out; no automatic retry. No secrets logged.', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
