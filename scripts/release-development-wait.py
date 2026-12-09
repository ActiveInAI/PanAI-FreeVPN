#!/usr/bin/env python3
"""Release one development account on the three configured VPN nodes together."""
import argparse
import concurrent.futures
import json
import shlex
import subprocess
import sys
import time
from pathlib import Path


NODES = ('USA-LAX-A1', 'NZL-AKL-A1', 'USA-IAD-A1')
CONTROLLER = '/usr/local/lib/panai-development/development_exit_controller.py'
SSH_OPTIONS = ['-n', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes', '-o', 'ConnectTimeout=8']


def query(node, config, account, epochs):
    remote = ['python3', '-I', '-B', CONTROLLER, 'fleet-release', '--account', str(account)]
    if epochs:
        remote += ['--previous', str(epochs[0]), '--effective', str(epochs[1])]
    if node == 'NZL-AKL-A1':
        remote = ['ssh', *SSH_OPTIONS, '-i', '/root/.ssh/panai-panel-nodes',
                  'root@194.5.147.41', shlex.join(remote)]
    host = 'vpnrepair-lax' if node == 'USA-LAX-A1' else 'vpnrepair-iad'
    result = subprocess.run(['ssh', *SSH_OPTIONS, '-F', str(config), host, shlex.join(remote)],
                            capture_output=True, timeout=25, check=True)
    state = json.loads(result.stdout)
    if state['node'] != node:
        raise RuntimeError('Node identity mismatch')
    return state


def all_nodes(config, account, epochs=None):
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as executor:
        futures = {node: executor.submit(query, node, config, account, epochs) for node in NODES}
        return [future.result() for future in futures.values()]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('account', type=int, choices=(*range(1, 4), *range(101, 258)))
    parser.add_argument('--ssh-config', type=Path, default=Path.home() /
                        'work/tasks/20261026-vpn-repair/scratch/ssh-wg-management.conf')
    parser.add_argument('--resume', type=int, nargs=2, metavar=('PREVIOUS', 'EFFECTIVE'))
    parser.add_argument('--status', action='store_true')
    args = parser.parse_args()
    states = all_nodes(args.ssh_config, args.account)
    if args.status:
        print(json.dumps(states))
        return
    if args.resume:
        previous, effective = args.resume
        if any(s['record'] != [previous, effective] and s['record'][1] != previous for s in states):
            raise SystemExit('Stored epochs differ from the requested operation.')
    else:
        first = states[0]
        if not all(s['runtime_match'] and all(s[k] == first[k] for k in ('record', 'anchor', 'paused', 'boundary'))
                   for s in states):
            raise SystemExit('Nodes disagree. Read all three states before changing them.')
        if first['record'][1] > time.time():
            raise SystemExit('A fleet release is scheduled already.')
        if not first['paused']:
            print('All three nodes are open.')
            return
        previous = first['anchor']
        effective = int(time.time()) + 35
        if effective >= first['boundary']:
            print('All nodes will open automatically at epoch', first['boundary'])
            return
    print('Release epochs (use --resume with the same pair if interrupted):', previous, effective, flush=True)
    acknowledgements = all_nodes(args.ssh_config, args.account, (previous, effective))
    if not all(s['record'] == [previous, effective] for s in acknowledgements):
        raise RuntimeError('Incomplete fleet acknowledgement')
    time.sleep(max(0, effective + 1 - time.time()))
    verified = all_nodes(args.ssh_config, args.account)
    if not all(s['anchor'] == effective and s['runtime_match'] for s in verified):
        raise RuntimeError('Release was recorded but runtime verification did not pass')
    print('Verified the released schedule and actual routing on all three nodes.')


if __name__ == '__main__':
    try:
        main()
    except (subprocess.SubprocessError, ValueError, RuntimeError, OSError, KeyError) as exc:
        sys.exit('Fleet operation incomplete: ' + type(exc).__name__ + '. Use --status to reconcile.')
