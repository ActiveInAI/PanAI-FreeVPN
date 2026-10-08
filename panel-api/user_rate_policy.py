#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""One-account packet cap, independent of public-IP based panel throttles."""
import copy
import fcntl
import json
import os
from pathlib import Path
import stat
import subprocess

MARK = 0x504E0003
TAG = 'panai-private-rate-003'
TABLE = 'panai_user_rate_003'
RATE = 2 * 1024 * 1024


def build_config(config, alias):
    if not isinstance(alias, str) or not alias or any(c in alias for c in '\n\r\x00'):
        raise RuntimeError('invalid account routing identity')
    result = copy.deepcopy(config)
    outbounds = result.get('outbounds', [])
    if not outbounds or outbounds[0].get('tag') != 'direct' or outbounds[0].get('protocol') != 'freedom':
        raise RuntimeError('unexpected default outbound; preserve routing')
    direct = outbounds[0]
    if direct.get('streamSettings', {}).get('sockopt', {}).get('mark'):
        raise RuntimeError('default outbound already uses a routing mark')
    rules = result.setdefault('routing', {}).setdefault('rules', [])
    if any(x.get('tag') == TAG for x in outbounds) or any(x.get('outboundTag') == TAG for x in rules):
        raise RuntimeError('account rate routing already exists; reconcile, do not replay')
    if any(x.get('balancerTag') or x.get('outboundTag') == 'direct' for x in rules):
        raise RuntimeError('explicit direct or balanced route requires separate review')
    safe={x.get('tag') for x in outbounds if x.get('protocol')=='blackhole'}|{'api','metrics'}
    if any(x.get('protocol')!='blackhole' and x.get('tag')!='direct' for x in outbounds):
        raise RuntimeError('another forwarding outbound requires separate review')
    if any(x.get('outboundTag') not in safe for x in rules):
        raise RuntimeError('unreviewed forwarding route precedes account cap')
    clone = copy.deepcopy(direct);clone['tag'] = TAG
    clone.setdefault('streamSettings', {}).setdefault('sockopt', {})['mark'] = MARK
    outbounds.append(clone)
    # Existing API, private-network and protocol restrictions retain their priority.
    rules.append({'type':'field', 'user':[alias], 'outboundTag':TAG, 'ruleTag':TAG})
    return result, clone


def nft_rules():
    # No counters/log statements: token bucket state remains in kernel memory only.
    return f'''table inet {TABLE} {{
 chain account_out {{
  type filter hook output priority mangle; policy accept;
  meta mark {MARK} ct mark set meta mark
  ct mark {MARK} limit rate over 2 mbytes/second burst 256 kbytes drop
 }}
 chain account_in {{
  type filter hook prerouting priority mangle; policy accept;
  ct mark {MARK} limit rate over 2 mbytes/second burst 256 kbytes drop
 }}
}}
'''


def verify_table(value):
    objects = value.get('nftables', [])
    rules = [x['rule'] for x in objects if 'rule' in x]
    chains = [x['chain'] for x in objects if 'chain' in x]
    if (len(rules) != 3 or {x.get('name') for x in chains} != {'account_in','account_out'}
            or any(x.get('table') != TABLE or x.get('family')!='inet' for x in rules + chains)):
        raise RuntimeError('unexpected account limiter structure')
    for chain in chains:
        hook='output' if chain['name']=='account_out' else 'prerouting'
        if chain.get('hook')!=hook or chain.get('prio')!=-150 or chain.get('type')!='filter' or chain.get('policy')!='accept':
            raise RuntimeError('account limiter hook not verified')
    limits = [e['limit'] for x in rules for e in x.get('expr', []) if 'limit' in e]
    units={'bytes':1,'kbytes':1024,'mbytes':1024**2,'gbytes':1024**3}
    if len(limits) != 2 or any(x.get('rate',0)*units.get(x.get('rate_unit','bytes'),0) != RATE
            or x.get('burst',0)*units.get(x.get('burst_unit','bytes'),0)!=256*1024
            or x.get('per') != 'second' or x.get('inv') is not True for x in limits):
        raise RuntimeError('account limiter rate not verified')
    match_meta={'match':{'op':'==','left':{'meta':{'key':'mark'}},'right':MARK}}
    match_ct={'match':{'op':'==','left':{'ct':{'key':'mark'}},'right':MARK}}
    setter={'mangle':{'key':{'ct':{'key':'mark'}},'value':{'meta':{'key':'mark'}}}}
    outbound=[x['expr'] for x in rules if x.get('chain')=='account_out']
    inbound=[x['expr'] for x in rules if x.get('chain')=='account_in']
    if len(outbound)!=2 or len(inbound)!=1 or outbound[0]!=[match_meta,setter]:
        raise RuntimeError('account connmark propagation not verified')
    for expr in [outbound[1],inbound[0]]:
        if len(expr)!=3 or expr[0]!=match_ct or set(expr[1])!={'limit'} or expr[2]!={'drop':None}:
            raise RuntimeError('account drop semantics not verified')
    if any('counter' in e or 'log' in e for x in rules for e in x.get('expr', [])):
        raise RuntimeError('account limiter must not collect records')


def restore():
    if os.getuid() != 0:raise RuntimeError('root required')
    policy = Path('/etc/panai-panel/user-rate-policy.nft')
    info = policy.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077
            or policy.read_text() != nft_rules()):raise RuntimeError('unsafe rate policy')
    fd = os.open('/run/lock/panai-private-rate-003.lock', os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX|fcntl.LOCK_NB)
        p = subprocess.run(['nft','-j','list','tables'],capture_output=True,text=True,timeout=8)
        if p.returncode:raise RuntimeError('cannot observe nftables')
        exists = any(x.get('table',{}).get('name') == TABLE and x['table'].get('family') == 'inet'
                     for x in json.loads(p.stdout)['nftables'])
        if not exists:
            p = subprocess.run(['nft','-c','-f',str(policy)],capture_output=True,timeout=8)
            if p.returncode:raise RuntimeError('rate policy validation failed')
            p = subprocess.run(['nft','-f',str(policy)],capture_output=True,timeout=8)
            if p.returncode:raise RuntimeError('rate policy application not confirmed; reconcile')
        p = subprocess.run(['nft','-j','list','table','inet',TABLE],capture_output=True,text=True,timeout=8)
        if p.returncode:raise RuntimeError('rate table readback failed')
        verify_table(json.loads(p.stdout))


if __name__ == '__main__':
    try:restore()
    except Exception:raise SystemExit('account rate policy verification failed')
