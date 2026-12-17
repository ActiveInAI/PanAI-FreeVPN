"""Unprivileged tray observations; no raw account IDs are persisted or displayed."""
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import stat
import subprocess
import uuid


def connection_status(service_active, mode, tun_active, socks_open, http_open,
                      selected_node, observed_node):
    """Keep local readiness and verification of the public exit distinct."""
    if service_active is None:
        return "warn", "正在检测"
    if not service_active:
        return "bad", "Xray 服务未运行"
    if mode in ("tun", "privacy") and not tun_active:
        return "warn", "TUN 路由未运行"
    if not socks_open or not http_open:
        return "warn", "本机代理端口不完整"
    if not observed_node:
        return "warn", "出口待确认"
    if selected_node and observed_node != selected_node:
        return "warn", "实测出口与选路不一致"
    return "ok", "出口已验证"


def balancer_route(output, outbound_to_node):
    """Read exact outbound tags from the Xray balancer report."""
    section = None
    tags = {}
    sections = {"- selecting override:": "override", "- selects:": "selected"}
    for line in output.splitlines():
        line = line.strip()
        if line.startswith("-"):
            section = sections.get(line.lower())
            continue
        fields = line.split()
        if section and len(fields) == 2 and fields[0].isdigit():
            if section in tags:
                return None, None
            tags[section] = fields[1]
    selected = tags.get("selected", "")
    if selected.startswith("tcp-") and selected[4:] in outbound_to_node:
        tags["selected"] = selected[4:]
    if any(tag not in outbound_to_node for tag in tags.values()):
        return None, None
    return (outbound_to_node.get(tags.get("override")),
            outbound_to_node.get(tags.get("selected")))


def probe_node_exit(node, runner=subprocess.run):
    try:
        port=int(node['socks']);expected=ipaddress.ip_address(node['ip'])
        if not 1<=port<=65535:return None
    except (KeyError,TypeError,ValueError):return None
    for url in ('https://api.ipify.org','https://checkip.amazonaws.com'):
        try:
            result=runner(['curl','-fsS','--noproxy','','--connect-timeout','3','--max-time','6',
                           '--socks5-hostname','127.0.0.1:'+str(port),'-4',url],
                          capture_output=True,text=True,timeout=8)
            if result.returncode==0:
                try:return ipaddress.ip_address(result.stdout.strip())==expected
                except ValueError:continue
        except (OSError,subprocess.TimeoutExpired):continue
    return False


def runtime_identity_fp(nodes, runner=subprocess.run, binary='/usr/local/bin/xray'):
    try:
        result=runner([binary,'api','lso','--server=127.0.0.1:10855'],capture_output=True,text=True,timeout=7)
        if result.returncode or len(result.stdout)>1024*1024:return None
        wanted={node.get('outbound',code) for code,node in nodes.items()}
        identities={}
        for outbound in json.loads(result.stdout)['outbounds']:
            tag=outbound.get('tag')
            if tag not in wanted:continue
            value=outbound['proxySettings']['vnext']['user']['account']['id']
            normalized=str(uuid.UUID(value))
            identities[tag]=hashlib.sha256(normalized.encode()).hexdigest()
        values=set(identities.values())
        if set(identities)!=wanted or len(values)!=1:return None
        return values.pop()
    except (KeyError,TypeError,ValueError,OSError,subprocess.TimeoutExpired):return None


def identity_name(fingerprint, private_path=None, public_path=Path('/etc/xray-client/identity.json')):
    if not fingerprint:return None
    private_path=Path(private_path or '~/.local/state/panai-freevpn-transports/identity.json').expanduser()
    for path,owner,mask,short_allowed in ((private_path,os.getuid(),0o077,False),(public_path,0,0o022,True)):
        try:
            path=Path(path);info=path.lstat()
            if not stat.S_ISREG(info.st_mode) or path.is_symlink() or info.st_uid!=owner or info.st_mode&mask:continue
            value=json.loads(path.read_text());stored=value.get('uuid_fp')
            matches=stored==fingerprint or (short_allowed and isinstance(stored,str) and len(stored)==12 and stored==fingerprint[:12])
            name=value.get('name')
            if matches and isinstance(name,str) and 0<len(name)<=128 and not any(ord(c)<32 for c in name):
                try:uuid.UUID(name)
                except ValueError:return name
        except (OSError,ValueError,TypeError):continue
    return None
