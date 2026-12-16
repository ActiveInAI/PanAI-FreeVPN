# SPDX-License-Identifier: AGPL-3.0-or-later
"""Replicate business settings while preserving host-local paths and identities."""
import copy
import json
from pathlib import Path
import panai_ha_state as state

BUSINESS=('nodes','panel_hidden_groups','panel_statistics_excluded_names','no_traffic_record_groups','masked_subscription_accounts',
          'no_record_names','no_location_record_groups','node_quota_policies','network_watch','roles',
          'default_role','never_auto_disable_groups','quota_policy','traffic_alert_gb','alerts','sub_base',
          'version','admin_key','admins')
RECORD='panel-shared-config.json'


def business(config):
    result={key:copy.deepcopy(config[key]) for key in BUSINESS if key in config}
    if 'nodes' in result:
        result['nodes']=[{key:value for key,value in node.items() if key!='local'} for node in result['nodes']]
    return result


def merge(local,shared):
    if not isinstance(shared,dict) or not set(shared).issubset(BUSINESS):
        raise state.StateBlocked('shared business configuration invalid')
    result=copy.deepcopy(local);result.update(copy.deepcopy(shared))
    host_nodes=local.get('nodes') or []
    local_nodes=[node for node in host_nodes if node.get('local')]
    if len(local_nodes)!=1:raise state.StateBlocked('host-local node identity not unique')
    node=local_nodes[0]
    if node.get('code') not in ('USA-LAX-A1','USA-IAD-A1'):
        raise state.StateBlocked('host-local writer identity invalid')
    nodes=result.get('nodes')
    if not isinstance(nodes,list) or not nodes:raise state.StateBlocked('shared node inventory missing')
    matches=[item for item in nodes if item.get('code')==node.get('code') and item.get('address')==node.get('address')]
    if len(matches)!=1:raise state.StateBlocked('shared node inventory changed local host identity')
    if len({item.get('code') for item in nodes})!=len(nodes):raise state.StateBlocked('shared node codes are not unique')
    for item in nodes:item['local']=item is matches[0]
    return result


def load(path='/etc/panai-panel/config.json'):
    local=json.loads(Path(path).read_bytes())
    if not state.enabled():return local
    shared=state.load(RECORD,None)
    if shared is None:raise state.StateBlocked('confirmed shared business configuration missing')
    return merge(local,shared)


def save(config):
    if not state.enabled():raise state.StateBlocked('shared configuration transaction not enabled')
    state.save(RECORD,business(config))
