#!/usr/bin/env python3
"""S4: configure the verified public internal CA using the native app updater."""
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import ssl
import subprocess
import tempfile
import time

FINGERPRINT = '3981a7943d7c5347fed0e874d1bd26fc83348dd35634a835f07ba06c64507545'
CERT_NAME = 'archgpt-internal-root-2026.crt'
ENV = {'name': 'NODE_EXTRA_CA_CERTS', 'value': '/app/data/' + CERT_NAME}

def run(args, timeout=8):
    p = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    if p.returncode:
        raise RuntimeError(args[0] + ' failed; inspect state, no replay')
    return p.stdout

def verify_tls():
    code = "require('https').get('https://status.in.arch-gpt.com/',r=>{console.log(JSON.stringify({TLS:true,status:r.statusCode}));r.resume();}).on('error',e=>console.log(JSON.stringify({TLS:false,error:e.code})));"
    result = json.loads(run(['docker', 'exec', 'ix-uptime-kuma-uptime-kuma-1', 'node', '-e', code]))
    if not result.get('TLS') or result.get('status') != 302:
        raise RuntimeError('default Node HTTPS validation failed')
    return result

def main():
    assert os.getuid() == 0
    before = json.loads(run(['midclt', 'call', 'app.config', 'uptime-kuma']))
    part = copy.deepcopy(before['uptime_kuma'])
    existing = [v for v in part.get('additional_envs', []) if v.get('name') == ENV['name']]
    if existing:
        assert existing == [ENV], 'existing CA configuration differs; no overwrite'
        print(json.dumps({'already_configured': True, 'Node_TLS': verify_tls(), 'configuration_writes': 0}))
        return
    blocks = re.findall(r'-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----', Path('/etc/ssl/certs/ca-certificates.crt').read_text())
    matches = [c for c in blocks if hashlib.sha256(ssl.PEM_cert_to_DER_cert(c)).hexdigest() == FINGERPRINT]
    assert len(matches) == 1
    anchor = Path('/mnt/.ix-apps/app_mounts/uptime-kuma/data') / CERT_NAME
    cert = (matches[0] + '\n').encode()
    assert not anchor.is_symlink()
    if anchor.exists():
        assert anchor.read_bytes() == cert
    backup = Path(tempfile.mkdtemp(prefix='archgpt-kuma-ca-', dir='/root'))
    backup.chmod(0o700)
    saved = backup / 'config.before.json'
    saved.write_text(json.dumps(before)); saved.chmod(0o600)
    anchor.write_bytes(cert); anchor.chmod(0o644)
    part.setdefault('additional_envs', []).append(ENV)
    job = json.loads(run(['midclt', 'call', 'app.update', 'uptime-kuma', json.dumps({'values': {'uptime_kuma': part}})]))
    assert isinstance(job, int), 'update outcome unknown; no replay'
    print(json.dumps({'job_id': job, 'backup': str(backup)}), flush=True)
    deadline = time.monotonic() + 75
    state = None
    while time.monotonic() < deadline:
        rows = json.loads(run(['midclt', 'call', 'core.get_jobs', json.dumps([['id', '=', job]])], 4))
        assert len(rows) == 1
        state = rows[0]['state']
        if state in ('SUCCESS', 'FAILED', 'ABORTED'):
            break
        time.sleep(1)
    assert state == 'SUCCESS', 'job not successful before deadline; inspect recorded job, never replay'
    after = json.loads(run(['midclt', 'call', 'app.config', 'uptime-kuma']))
    assert after['uptime_kuma'] == part
    for field in ('network', 'storage', 'resources'):
        assert after[field] == before[field]
    print(json.dumps({'deployed': True, 'Node_TLS': verify_tls(), 'backup': str(backup)}))

if __name__ == '__main__':
    main()
