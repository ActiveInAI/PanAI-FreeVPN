# SPDX-License-Identifier: AGPL-3.0-or-later
"""Pure canonical subscription rendering for publishers and node recovery."""
import base64
from urllib.parse import quote
from node_policy import nodes_for_subscription
from panai_xray_sub import xray_config_for


def vless_link_for(uid,name,node,marker=''):
    base=node.get('code') or node.get('label') or 'node'
    tag=f'{base}·{marker}' if marker else base
    query=(f"encryption={quote(node['encryption'],safe='')}&security=reality&sni={node['sni']}"
           f"&fp={node.get('fp','chrome')}&pbk={node['pbk']}&sid={node['sid']}&type=tcp")
    return f"vless://{uid}@{node['address']}:{node['port']}?{query}#{quote(tag)}-{quote(name)}"


def ordered(config,meta):
    nodes=[node for node in nodes_for_subscription(config,meta) if node.get('encryption')]
    roles=config.get('roles',{});order=roles.get(meta.get('role')) or roles.get(config.get('default_role','business'))
    if not order:return nodes
    by_code={node.get('code'):node for node in nodes}
    return [by_code[code] for code in order if code in by_code]+[node for node in nodes if node.get('code') not in order]


def render(uid,meta,config):
    name=meta.get('name',uid[:8]);nodes=ordered(config,meta)
    links=base64.b64encode('\n'.join(vless_link_for(uid,name,node) for node in nodes).encode()).decode()
    return links,xray_config_for(uid,name,nodes) or ''
