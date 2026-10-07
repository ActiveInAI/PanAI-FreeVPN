#!/usr/bin/env python3
"""Selectively remove private-group activity from an immutable panel archive."""
import argparse
import copy
import gzip
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import tarfile
import tempfile

RECORDS = {'conn-history.json', 'sub-audit.json', 'sub-binding.json', 'loc-fix.json',
           'loc-attempts.json', 'loc-invites.json', 'monthly-usage.json',
           'userstats-snapshot.json', 'node-user-traffic.json', 'subid-history.json',
           'alert-state.json', 'alert-log.json', 'feishu-p2p.json'}


def private_name(name, groups):
    return any(str(name or '').startswith(group) for group in groups)


def clean_record(value, identities, groups):
    if isinstance(value, dict):
        if value.get('uuid') in identities or value.get('user_uuid') in identities or private_name(value.get('name'), groups):
            return None
        return {key: new for key, child in value.items()
                if key not in identities and not any(uid in key.split(':') for uid in identities)
                and (new := clean_record(child, identities, groups)) is not None}
    if isinstance(value, list):
        return [new for child in value if (new := clean_record(child, identities, groups)) is not None]
    return value


def sanitize(path, policy_path, replacements=None):
    settings = json.loads(Path(policy_path).read_text())
    groups = settings['groups']
    identities = set(settings['aliases'])
    replacements = replacements or {}
    path = Path(path)
    original_stat = path.stat()
    fd, temporary = tempfile.mkstemp(prefix='.privacy-clean-', suffix='.partial', dir=path.parent)
    os.close(fd)
    changed = members = 0
    pending = []
    roster_seen = False
    manifest = hashlib.sha256()
    try:
        with gzip.open(path, 'rb') as raw, tarfile.open(fileobj=raw, mode='r|') as source, tarfile.open(temporary, 'w:gz', compresslevel=6) as target:
            def emit(info, data):
                nonlocal changed
                old = data
                name = PurePosixPath(info.name)
                basename = name.name
                if 'etc/panai-panel' in str(name):
                    if basename in RECORDS or basename.startswith('purged-'):
                        value = json.loads(data)
                        cleaned = clean_record(value, identities, groups)
                        if cleaned != value:
                            data = json.dumps(cleaned, ensure_ascii=False).encode()
                    elif basename == 'roster.json':
                        value = json.loads(data)
                        for uid, meta in value.items():
                            if private_name(meta.get('name'), groups):
                                for field in ('current_usage_GB', 'last_online'):
                                    meta.pop(field, None)
                        data = json.dumps(value, ensure_ascii=False).encode()
                    elif basename == 'config.json':
                        value = json.loads(data)
                        for key in ('panel_hidden_groups', 'no_traffic_record_groups', 'no_location_record_groups'):
                            value[key] = groups
                        value['xray_access_log'] = '/var/log/xray/access.public.log'
                        value['nginx_access_log'] = '/var/log/nginx/access.public.log'
                        data = json.dumps(value, ensure_ascii=False).encode()
                if str(name).startswith('opt/panai-panel/') and basename in replacements:
                    data = replacements[basename]
                if data != old:
                    changed += 1
                    info = copy.copy(info)
                    info.size = len(data)
                target.addfile(info, io.BytesIO(data))
                manifest.update(info.name.encode() + b'\0' + hashlib.sha256(data).digest())

            for info in source:
                members += 1
                if not info.isfile():
                    target.addfile(info)
                    continue
                name = str(PurePosixPath(info.name))
                selected = 'etc/panai-panel/' in name or (name.startswith('opt/panai-panel/') and PurePosixPath(name).name in replacements)
                if selected:
                    if info.size > 64 * 1024 * 1024:
                        raise RuntimeError('record member exceeds bounded size')
                    data = source.extractfile(info).read()
                    if name.endswith('etc/panai-panel/roster.json'):
                        roster = json.loads(data)
                        for uid, meta in roster.items():
                            if private_name(meta.get('name'), groups):
                                identities.add(uid)
                                identities.add(meta['name'])
                                if meta.get('subid'):
                                    identities.add(meta['subid'])
                        roster_seen = True
                        for old_info, old_data in pending:
                            emit(old_info, old_data)
                        pending.clear()
                    if not roster_seen and PurePosixPath(name).name in RECORDS:
                        pending.append((info, data))
                        if sum(len(x[1]) for x in pending) > 128 * 1024 * 1024:
                            raise RuntimeError('pending record buffer exceeds bound')
                    else:
                        emit(info, data)
                else:
                    # Non-target application/credential payloads are copied byte-for-byte.
                    stream = source.extractfile(info)
                    target.addfile(info, stream)
            for info, data in pending:
                emit(info, data)
            while raw.read(1024 * 1024):
                pass  # Validate input gzip trailer CRC.
        # Complete read validates output archive/gzip stream before atomic replacement.
        checked = 0
        with gzip.open(temporary, 'rb') as raw, tarfile.open(fileobj=raw, mode='r|') as archive:
            for info in archive:
                checked += 1
                if info.isfile():
                    stream = archive.extractfile(info)
                    while stream.read(1024 * 1024):
                        pass
            while raw.read(1024 * 1024):
                pass
        if checked != members:
            raise RuntimeError('archive member count changed')
        current_stat = path.stat()
        if (current_stat.st_ino, current_stat.st_size, current_stat.st_mtime_ns) != (original_stat.st_ino, original_stat.st_size, original_stat.st_mtime_ns):
            raise RuntimeError('source archive changed during sanitation')
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)
        return {'members_verified': members, 'activity_members_changed': changed,
                'output_bytes': path.stat().st_size, 'record_manifest': manifest.hexdigest()}
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('archive')
    parser.add_argument('--policy', required=True)
    parser.add_argument('--replacement-dir')
    options = parser.parse_args()
    replacements = {}
    if options.replacement_dir:
        for name in ('panai_conn.py', 'panai-panel-api.py', 'panai_admin.py', 'panai_alert.py', 'panai_geo.py', 'monthly_quota.py'):
            replacements[name] = (Path(options.replacement_dir) / name).read_bytes()
    print(json.dumps(sanitize(options.archive, options.policy, replacements)))
