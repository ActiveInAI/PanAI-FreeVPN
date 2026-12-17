"""Canonical HTTP/3 transport with one shared, fenced account inventory."""
import copy
import json
import os
import stat
from pathlib import Path

MAIN_TAG = 'vless-in'
H3_TAG = 'vless-h3'
VISION_TAG = 'vless-vision'
VISION_FLOW = 'xtls-rprx-vision'
H3_PORT = 25443
H3_RUNTIME = Path('/etc/panai-panel/h3-runtime.json')
H3_NATIVE = 'native-bbr-v1'
H3_CREDENTIALS = Path('/run/credentials/xray.service')
H3_HOST = 'sub.vpn-origin.example'
H3_PATH = '/panai-xhttp/'
H3_DESCRIPTOR = {'type': 'xhttp-h3', 'server_name': H3_HOST, 'path': H3_PATH}
H3_CHAINS = {'h3_node_in': ('input', -6), 'h3_block_in': ('input', -5),
             'h3_throttle_in': ('input', -4), 'h3_throttle_out': ('output', 6),
             'h3_acct_in': ('input', 5), 'h3_acct_out': ('output', 5)}


def descriptor(node):
    value = node.get('transport')
    if value is None:
        return None
    if value != H3_DESCRIPTOR:
        raise ValueError('unrecognized node transport; no insecure fallback')
    return value


def delivery_paths(nodes):
    """Expand only authorized nodes with an explicitly verified REALITY port."""
    primary = list(nodes)
    fallback = []
    for node in primary:
        if 'reality_fallback_port' not in node:
            continue
        port = node['reality_fallback_port']
        if (type(port) is not int or not 1 <= port <= 65535 or descriptor(node) is None
                or not all(node.get(k) for k in ('code', 'sni', 'pbk', 'sid', 'encryption'))):
            raise ValueError('invalid REALITY fallback')
        tcp = dict(node, port=port, code='tcp-' + node['code'])
        del tcp['transport'], tcp['reality_fallback_port']
        fallback.append(tcp)
    paths = primary + fallback
    if len({node['code'] for node in paths}) != len(paths):
        raise ValueError('duplicate transport tag')
    return paths


def client_stream(node):
    if descriptor(node) is None:
        return None
    return {'network': 'xhttp', 'security': 'tls',
            'tlsSettings': {'serverName': H3_HOST, 'alpn': ['h3']},
            'xhttpSettings': {'host': H3_HOST, 'path': H3_PATH, 'mode': 'packet-up'}}

def frontend_mode():
    """Only a root-owned, non-writable deployment record may select native TLS."""
    try:
        fd = os.open(H3_RUNTIME, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return 'nginx'
    with os.fdopen(fd, 'rb') as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022 or info.st_size > 4096:
            raise ValueError('untrusted H3 runtime deployment record')
        value = json.load(source)
    if value != {'mode': H3_NATIVE}:
        raise ValueError('unrecognized H3 runtime deployment record')
    return H3_NATIVE


def server_inbound(main, mode=None):
    if main.get('tag') != MAIN_TAG or main.get('protocol') != 'vless':
        raise ValueError('canonical VLESS inbound required')
    if any(c.get('flow') for c in main['settings'].get('clients', [])):
        raise ValueError('transport-specific account flow needs explicit migration')
    value = copy.deepcopy(main)
    value.update(tag=H3_TAG, listen='127.0.0.1', port=H3_PORT)
    selected = frontend_mode() if mode is None else mode
    if selected == 'nginx':
        value['streamSettings'] = {'network': 'xhttp', 'security': 'none',
            'xhttpSettings': {'host': H3_HOST, 'path': H3_PATH, 'mode': 'packet-up'},
            'sockopt': {'trustedXForwardedFor': ['127.0.0.1']}}
    elif selected == H3_NATIVE:
        value.update(listen='0.0.0.0', port=443)
        value['streamSettings'] = {
            'network': 'xhttp', 'security': 'tls',
            'tlsSettings': {'alpn': ['h3'], 'minVersion': '1.3', 'maxVersion': '1.3',
                'rejectUnknownSni': True,
                'certificates': [{'certificateFile': str(H3_CREDENTIALS / 'panai-h3-cert'),
                                  'keyFile': str(H3_CREDENTIALS / 'panai-h3-key')}]},
            'xhttpSettings': {'host': H3_HOST, 'path': H3_PATH, 'mode': 'packet-up'},
            'finalmask': {'quicParams': {'congestion': 'bbr', 'bbrProfile': 'standard'}}}
    else:
        raise ValueError('unrecognized H3 frontend selection')
    return value


def managed_inbounds(config):
    items = [ib for ib in config.get('inbounds', []) if ib.get('tag') in (MAIN_TAG, H3_TAG, VISION_TAG)]
    tags = [ib['tag'] for ib in items]
    if tags.count(MAIN_TAG) != 1 or tags.count(H3_TAG) > 1 or tags.count(VISION_TAG) > tags.count(H3_TAG):
        raise ValueError('managed inbound identity not unique')
    main = next(ib for ib in items if ib['tag'] == MAIN_TAG)
    for ib in items:
        if ib['tag'] == VISION_TAG:
            stream = ib.get('streamSettings', {})
            expected = [dict(c, flow=VISION_FLOW) for c in main['settings']['clients']]
            if (ib.get('protocol') != 'vless' or ib.get('port') != 10443 or ib.get('listen') != '0.0.0.0'
                    or stream.get('network') != 'raw' or stream.get('security') != 'reality'
                    or stream.get('realitySettings') != main['streamSettings']['realitySettings']
                    or any(stream.get(k,{}).get('acceptProxyProtocol') for k in ('rawSettings','tcpSettings','sockopt'))
                    or ib['settings'] != dict(main['settings'], clients=expected)):
                raise ValueError('Vision endpoint or account inventory mismatch')
        if ib['tag'] == H3_TAG:
            expected = server_inbound(main)
            for key in ('listen', 'port', 'protocol', 'streamSettings'):
                if ib.get(key) != expected[key]:
                    raise ValueError('H3 endpoint differs from the root-owned authenticated deployment')
            if ib['settings'].get('decryption') != main['settings'].get('decryption'):
                raise ValueError('H3 authentication key differs from primary')
    return items


def nginx_frontend():
    if frontend_mode() == H3_NATIVE:
        return '# PanAI authenticated Xray native H3 owns UDP 443.\n'
    return f'''# PanAI canonical HTTP/3 frontend. Existing TCP/REALITY remains separate.
server {{
    listen 443 quic reuseport;
    server_name {H3_HOST};
    ssl_certificate /etc/panai-cert/fullchain.pem;
    ssl_certificate_key /etc/panai-cert/privkey.pem;
    ssl_protocols TLSv1.3;
    http3 on;
    access_log off;
    error_log /var/log/nginx/panai-h3-error.log crit;
    client_max_body_size 2m;
    location ^~ {H3_PATH} {{
        proxy_pass http://127.0.0.1:{H3_PORT};
        proxy_http_version 1.1;
        proxy_set_header Host {H3_HOST};
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header Forwarded "";
        proxy_set_header Connection "";
        proxy_buffering off;
        proxy_request_buffering off;
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
    }}
    location / {{ return 404; }}
}}
'''


def h3_rules(soft='1 mbytes/second', hard='10 kbytes/second'):
    def match(protocol, field, value):
        return {'match': {'op': '==', 'left': {'payload': {'protocol': protocol, 'field': field}}, 'right': value}}
    result={name:[] for name in H3_CHAINS}
    for version,protocol in ((4,'ip'),(6,'ip6')):
        for name,group in (('h3_node_in','node'),('h3_block_in','block')):
            result[name].append([match('udp','dport',443),match(protocol,'saddr','@'+group+str(version)),{'drop':None}])
        for chain,port,field,direction in (('h3_throttle_in','dport','saddr','up'),('h3_throttle_out','sport','daddr','dn')):
            for prefix,group,limit in (('thr','throttle',soft),('slw','slow',hard)):
                rate,unit=limit.split();unit,period=unit.split('/')
                meter={'meter':{'key':{'payload':{'protocol':protocol,'field':field}},
                    'stmt':{'limit':{'rate':int(rate),'burst':0,'per':period,'inv':True,'rate_unit':unit,'burst_unit':'bytes'}},
                    'size':65535,'name':'h3_'+prefix+'_'+direction+str(version)}}
                result[chain].append([match('udp',port,443),match(protocol,field,'@'+group+str(version)),meter,{'drop':None}])
        for chain,port,field,group in (('h3_acct_in','dport','saddr','up'),('h3_acct_out','sport','daddr','down')):
            result[chain].append([match('udp',port,443),{'set':{'op':'update','elem':{'payload':{'protocol':protocol,'field':field}},'set':'@'+group+str(version)}}])
    return result


def h3_rules_match(value, soft='1 mbytes/second', hard='10 kbytes/second'):
    chains={};rules={}
    for row in value.get('nftables',[]):
        if 'chain' in row:chains[row['chain']['name']]=row['chain']
        if 'rule' in row:rules.setdefault(row['rule']['chain'],[]).append(row['rule']['expr'])
    normalize=lambda v:json.dumps(v,sort_keys=True,separators=(',',':'))
    for name,(hook,priority) in H3_CHAINS.items():
        c=chains.get(name,{})
        if (c.get('type'),c.get('hook'),c.get('prio'),c.get('policy'),c.get('comment'))!=('filter',hook,priority,'accept','panai-h3-v1'):
            return False
    return all(sorted(map(normalize,rules.get(name,[])))==sorted(map(normalize,rows))
               for name,rows in h3_rules(soft,hard).items())


def h3_policy_commands(value, soft='1 mbytes/second', hard='10 kbytes/second'):
    present={row['chain']['name']:row['chain'] for row in value.get('nftables',[]) if 'chain' in row}
    lines=[]
    for name in H3_CHAINS:
        if name in present:
            if present[name].get('comment')!='panai-h3-v1':
                raise RuntimeError('foreign chain at H3 policy name; no overwrite')
            lines.append('delete chain inet panai_gate '+name)
    for name,(hook,priority) in H3_CHAINS.items():
        lines.append(f'add chain inet panai_gate {name} {{ type filter hook {hook} priority {priority}; policy accept; comment "panai-h3-v1"; }}')
    for version,protocol in ((4,'ip'),(6,'ip6')):
        for name,group in (('h3_node_in','node'),('h3_block_in','block')):
            lines.append(f'add rule inet panai_gate {name} udp dport 443 {protocol} saddr @{group}{version} drop')
        for chain,port,field,direction in (('h3_throttle_in','dport','saddr','up'),('h3_throttle_out','sport','daddr','dn')):
            for prefix,group,limit in (('thr','throttle',soft),('slw','slow',hard)):
                lines.append(f'add rule inet panai_gate {chain} udp {port} 443 {protocol} {field} @{group}{version} meter h3_{prefix}_{direction}{version} size 65535 {{ {protocol} {field} limit rate over {limit} }} drop')
        for chain,port,field,group in (('h3_acct_in','dport','saddr','up'),('h3_acct_out','sport','daddr','down')):
            lines.append(f'add rule inet panai_gate {chain} udp {port} 443 update @{group}{version} {{ {protocol} {field} }}')
    return '\n'.join(lines)+'\n'
