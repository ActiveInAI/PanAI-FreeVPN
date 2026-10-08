#!/usr/bin/env python3
"""Read-only reviewed access plan; credential actions require explicit approval."""
import argparse
import hashlib
import json
from pathlib import Path

TARGETS = ('93.179.112.188', '185.239.69.219', '194.5.147.41', '45.11.230.84')
KEY = '/root/.ssh/panai-panel-nodes'
SOURCE = '45.11.230.84'


def plan():
    return {'source': SOURCE, 'targets': list(TARGETS), 'private_key': KEY,
            'private_key_export': False, 'account': 'root',
            'authorized_key_options': 'from="45.11.230.84",restrict',
            'configuration_fields': ['node_ssh_key', 'sub_ssh_key'],
            'recovery': 'remove only newly tagged key and restore two IAD fields',
            'device_or_xray_restart': False, 'explicit_permission_required': True}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--plan', action='store_true', required=True)
    parser.parse_args()
    value = plan()
    value['plan_sha256'] = hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()
    print(json.dumps(value))


if __name__ == '__main__':
    main()
