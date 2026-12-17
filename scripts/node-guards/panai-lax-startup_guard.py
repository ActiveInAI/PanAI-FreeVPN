"""Root-owned, immutable-baseline startup guard for the detached LAX forwarder."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile

ROOT = Path('/var/lib/panai-lax-local')
CONFIG = Path('/usr/local/etc/xray/config.json')
XRAY = '/usr/local/bin/xray'
# fail2ban creates, fills and removes its own table at run time (the sshd ban
# list). It is not forwarding policy and cannot be pinned; everything else on
# this host, including the ufw tables, is.
FOREIGN_TABLES = {('inet', 'f2b-table')}


def digest(value):
    return hashlib.sha256(value).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()


def protected(path, private=False):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & (0o077 if private else 0o022) or path.resolve() != path:
        raise RuntimeError('Untrusted local baseline or configuration file')
    return path.read_bytes()


def database_rule(row):
    if not isinstance(row, dict) or len(row) != 1:
        return False
    kind, data = next(iter(row.items()))
    return isinstance(data, dict) and data.get('family') == 'inet' and (
        data.get('name') if kind == 'table' else data.get('table')) == 'panai_db'


def foreign(row):
    if not isinstance(row, dict) or len(row) != 1:
        return False
    kind, body = next(iter(row.items()))
    if not isinstance(body, dict):
        return False
    return database_rule(row) or (body.get('family'), body.get('name') if kind == 'table' else body.get('table')) in FOREIGN_TABLES


def firewall_digest(value):
    # Membership of kernel-updated ("dynamic") sets is per-address accounting
    # state that changes with every new peer. It is runtime data, not firewall
    # policy, so only the set definition is pinned. Static sets and all rules
    # remain fully covered.
    def volatile(body):
        flags = body.get('flags') or ()
        return 'dynamic' in ((flags,) if isinstance(flags, str) else flags)

    def clean(item):
        if isinstance(item, dict):
            for kind in ('set', 'map', 'meter'):
                body = item.get(kind)
                if isinstance(body, dict) and volatile(body):
                    item = dict(item, **{kind: {key: val for key, val in body.items() if key != 'elem'}})
            return {key: clean(val) for key, val in item.items() if key not in ('handle', 'packets', 'bytes', 'expires', 'metainfo')}
        if isinstance(item, list):
            return [clean(row) for row in item if not isinstance(row, dict) or 'metainfo' not in row]
        return item
    if isinstance(value, dict) and isinstance(value.get('nftables'), list):
        db = [row for row in value['nftables'] if database_rule(row)]
        if db:
            expected = protected(ROOT / 'replication-firewall.sha256', private=True).decode().strip()
            if digest(canonical(clean(db))) != expected:
                raise RuntimeError('Replication firewall drift')
        value = dict(value, nftables=[row for row in value['nftables'] if not foreign(row)])
    return digest(canonical(clean(value)))


def run(command, timeout=15):
    result = subprocess.run(command, capture_output=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError('Local startup validation command failed')
    return result.stdout


def inventory(config):
    values = []
    for inbound in config.get('inbounds', []):
        if inbound.get('protocol') != 'vless':
            continue
        clients = inbound.get('settings', {}).get('clients', [])
        if not clients:
            raise RuntimeError('Forwarding account inventory absent')
        values.append({'tag': inbound['tag'], 'clients': sorted(clients, key=canonical)})
    entries = {row['tag']:row['clients'] for row in values}
    if len(entries)!=len(values) or set(entries)-{'vless-vision'} != {'vless-in','vless-h3'}:
        raise RuntimeError('Unexpected forwarding transports')
    clients = entries['vless-in']
    if clients != entries['vless-h3'] or any(c.get('flow') for c in clients):
        raise RuntimeError('Forwarding transport inventories differ')
    if 'vless-vision' in entries and entries['vless-vision'] != sorted(
            [dict(c, flow='xtls-rprx-vision') for c in clients], key=canonical):
        raise RuntimeError('Vision inventory differs')
    return values


def validate(baseline, config_bytes, nft_value, binary_bytes):
    if baseline.get('schema') != 1 or baseline.get('node') != 'USA-LAX-A1' or baseline.get('mode') != 'standalone-forwarder':
        raise RuntimeError('Local authority mode mismatch')
    if digest(config_bytes) != baseline['config_sha256']:
        raise RuntimeError('Forwarding configuration drift')
    if digest(binary_bytes) != baseline['xray_binary_sha256']:
        raise RuntimeError('Forwarding executable drift')
    if digest(canonical(inventory(json.loads(config_bytes)))) != baseline['inventory_sha256']:
        raise RuntimeError('Forwarding account inventory drift')
    if Path('/sys/class/net/wg-db').exists() and not any(database_rule(r) for r in nft_value['nftables']):
        raise RuntimeError('Active replication interface lacks firewall')
    if firewall_digest(nft_value) != baseline['firewall_sha256']:
        raise RuntimeError('Forwarding firewall drift')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('action', choices=('offline-check', 'prepare', 'verify'))
    args = parser.parse_args()
    if os.geteuid() != 0:
        raise RuntimeError('Local administrative startup identity required')
    if run(['hostname']).decode().strip() != 'ideal-machine-1.localdomain':
        raise RuntimeError('LAX host identity mismatch')
    info = ROOT.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
        raise RuntimeError('Local baseline directory is not protected')
    baseline = json.loads(protected(ROOT / 'baseline.json', private=True))
    config_bytes = protected(CONFIG)
    config = json.loads(config_bytes)
    nft = json.loads(run(['nft', '-j', '-s', 'list', 'ruleset']))
    validate(baseline, config_bytes, nft, protected(Path(XRAY)))
    if args.action == 'offline-check':
        # systemd credentials exist only while the service starts; preflight uses
        # the exact canonical source declared by LoadCredential instead.
        for inbound in config['inbounds']:
            for cert in inbound.get('streamSettings', {}).get('tlsSettings', {}).get('certificates', []):
                if cert.get('certificateFile'):
                    cert['certificateFile'] = '/etc/panai-cert/fullchain.pem'
                if cert.get('keyFile'):
                    cert['keyFile'] = '/etc/panai-cert/privkey.pem'
        with tempfile.TemporaryDirectory(prefix='lax-local-check-') as directory:
            path = Path(directory) / 'config.json'
            path.write_bytes(canonical(config))
            path.chmod(0o600)
            run([XRAY, 'run', '-test', '-c', str(path)])
    else:
        run([XRAY, 'run', '-test', '-c', str(CONFIG)])
    if args.action == 'verify':
        pid = int(run(['systemctl', 'show', 'xray', '-p', 'MainPID', '--value']).strip())
        if pid <= 0:
            raise RuntimeError('Forwarding process absent')
        for item in inventory(json.loads(config_bytes)):
            expected = {client.get('email', client['id']): client['id'].lower() for client in item['clients']}
            value = json.loads(run([XRAY, 'api', 'inbounduser', '--server=127.0.0.1:10085', '-tag=' + item['tag']]))
            observed = {}
            for user in value.get('users', []):
                if not user:
                    continue
                if item['tag']=='vless-vision' and user.get('account',{}).get('flow')!='xtls-rprx-vision':
                    raise RuntimeError('Vision flow not active')
                name = user.get('email')
                if name in observed:
                    raise RuntimeError('Duplicate runtime identity')
                observed[name] = user.get('account', {}).get('id', '').lower()
            if observed != expected:
                raise RuntimeError('Runtime account inventory differs from local baseline')
    print(json.dumps({'node': 'USA-LAX-A1', 'mode': 'standalone-forwarder', 'phase': args.action + '-verified', 'client_count': baseline['client_count'], 'authority_network_request': False}))


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        raise SystemExit('LAX local startup refused: ' + type(error).__name__ + ': ' + str(error))
