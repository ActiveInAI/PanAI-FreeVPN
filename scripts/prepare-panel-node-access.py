#!/usr/bin/env python3
"""Read-only reviewed access plan; credential actions require explicit approval."""
import argparse
import hashlib
import json
from pathlib import Path

TARGETS = ('192.0.2.231', '192.0.2.233', '192.0.2.232')
KEY = '/root/.ssh/panai-panel-nodes'
SOURCE = '192.0.2.232'


def plan():
    return {'source': SOURCE, 'targets': list(TARGETS), 'private_key': KEY,
            'private_key_export': False, 'account': 'root',
            'authorized_key_options': 'from="192.0.2.232",restrict',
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
