# SPDX-License-Identifier: AGPL-3.0-or-later
"""Materialize a private deployment directory from a committed source archive."""
import argparse
import hashlib
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = dict(lax='192.0.2.231', iad='192.0.2.232', akl='192.0.2.233',
                legacy='192.0.2.234', domain='vpn-origin.example')


def inventory(path):
    st = path.lstat()
    if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077
            or path.resolve() != path or path.is_relative_to(ROOT)):
        raise ValueError('owner-only external inventory required')
    data = json.loads(path.read_bytes())
    if set(data) != set(EXAMPLES) or len(set(data.values())) != len(data):
        raise ValueError('invalid inventory keys or duplicate endpoints')
    for k, v in data.items():
        if not isinstance(v, str):
            raise ValueError('invalid inventory format')
        if k == 'domain':
            if not re.fullmatch(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}', v):
                raise ValueError('invalid inventory domain')
        elif not re.fullmatch(r'(?:[0-9]{1,3}\.){3}[0-9]{1,3}', v) or not ipaddress.IPv4Address(v).is_global:
            raise ValueError('invalid endpoint')
    return data


def render(raw, data):
    for key, placeholder in EXAMPLES.items():
        raw = raw.replace(placeholder.encode(), data[key].encode())
    return raw


def materialize(source, output, revision, data):
    if output.exists() or output.resolve()!=output or output.is_relative_to(ROOT):
        raise ValueError('new external destination required')
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        tree = Path(tmp)/'release'
        tree.mkdir(mode=0o700)
        hashes = {}
        with tarfile.open(fileobj=io.BytesIO(source)) as archive:
            for item in archive:
                if item.isdir():
                    continue
                if not item.isfile() or '..' in Path(item.name).parts or Path(item.name).is_absolute():
                    raise ValueError('invalid source entry')
                path = tree/item.name
                path.parent.mkdir(parents=True, exist_ok=True)
                raw = archive.extractfile(item).read()
                if item.name not in ('scripts/render_private_release.py','scripts/scan-secrets.sh'):
                    raw = render(raw, data)
                path.write_bytes(raw)
                path.chmod(0o700 if item.mode & 0o111 else 0o600)
                hashes[item.name] = hashlib.sha256(raw).hexdigest()
        receipt=tree/'.private-release.json'
        receipt.write_text(json.dumps({'revision':revision,'files':hashes}, sort_keys=True))
        receipt.chmod(0o600)
        tree.rename(output)
    return len(hashes)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('inventory', type=Path)
    parser.add_argument('destination', type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    config = inventory(args.inventory.absolute())
    revision = subprocess.check_output(['git','rev-parse','HEAD'], cwd=ROOT, text=True).strip()
    source = subprocess.check_output(['git','archive',revision], cwd=ROOT)
    count = materialize(source, args.destination.absolute(), revision, config)
    print('Private release', revision[:12], 'files', count)
