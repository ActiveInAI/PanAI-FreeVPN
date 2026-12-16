#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Move issuance of the arch-gpt.com site certificates onto this web entry node.

The site certificates were issued on the primary entry (LAX) and copied here;
this node proxied every ACME challenge to LAX. With LAX offline nothing can be
renewed. DNS now points only at this node, so it can validate and issue itself.

  status     Certificates in use, their expiry and where challenges go. Read-only.
  prepare    Point each site's port-80 challenge location at the local webroot.
             Originals are backed up; nginx -t must pass or everything is restored.
             Does NOT reload nginx.
  selftest   After a reload: prove every name serves a challenge file from here.
  dry-run    Let's Encrypt staging validation for every lineage. Issues nothing.
  issue      Issue for real and install into the paths nginx already reads.
  install-hook  Install the renewal deploy hook (so renewals install themselves).

Prints names, dates and booleans only; never key material.
"""
import argparse
import datetime
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import urllib.request
from pathlib import Path

sys.dont_write_bytecode = True
CONF = Path('/etc/nginx/conf.d')
WEBROOT = Path('/var/www/archgpt-acme')
CHALLENGE = WEBROOT / '.well-known' / 'acme-challenge'
HERE_IP = '192.0.2.232'
OLD_PRIMARY = '192.0.2.231'
HOOK = Path('/etc/letsencrypt/renewal-hooks/deploy/archgpt-site-cert-install')
# certbot lineage name -> directory nginx reads (flat fullchain.pem / privkey.pem)
LINEAGES = {
    'arch-gpt.com': '/etc/nginx/archgpt-cert',
    'app.arch-gpt.com': '/etc/nginx/archgpt-app-cert',
    'account.arch-gpt.com': '/etc/nginx/archgpt-account-cert',
    'bim.arch-gpt.com': '/etc/nginx/archgpt-bim',
    'simulator.arch-gpt.com': '/etc/nginx/archgpt-simulator-cert',
    'erp.arch-gpt.com': '/etc/nginx/archgpt-erp-cert',
    'cad.arch-gpt.com': '/etc/nginx/archgpt-cad-cert',
}
# certbot lineage name -> directory whose `current` symlink points at releases/<name>/{fullchain,privkey}.pem
# test.arch-gpt.com is deliberately absent: the owner ruled on 2026-11-18 that it must not be touched.
RELEASES = {
    'agile.arch-gpt.com': '/etc/nginx/archgpt-agile-cert',
}
# The other web entry. It forwards every challenge to this node and serves the same
# names from PEER_ROOT/<lineage>/{fullchain,privkey}.pem, which the renewal hook fills.
PEERS = [['USA-LAX-A1', '192.0.2.231', '/root/.ssh/panai-panel-nodes']]
PEER_ROOT = '/etc/nginx/archgpt-site-cert'
PEER_REMOTE = r'''set -eu
umask 077
d=''' + PEER_ROOT + r'''/@NAME@
mkdir -p "$d"
chmod 700 ''' + PEER_ROOT + r''' "$d"
cat > "$d/.bundle.new"
python3 -I -B - "$d" <<'PY'
import os, subprocess, sys
d = sys.argv[1]
blob = open(os.path.join(d, '.bundle.new'), 'rb').read()
os.unlink(os.path.join(d, '.bundle.new'))
key, full = blob.split(b'\n==SPLIT==\n')
names = ('privkey.pem', 'fullchain.pem')
old = {n: open(os.path.join(d, n), 'rb').read() for n in names if os.path.exists(os.path.join(d, n))}


def put(n, data):
    temp = os.path.join(d, '.' + n + '.new')
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(data); stream.flush(); os.fsync(stream.fileno())
    os.replace(temp, os.path.join(d, n))


put('privkey.pem', key)
put('fullchain.pem', full)
if subprocess.run(['nginx', '-t'], capture_output=True).returncode:
    if len(old) == 2:
        for n in names:
            put(n, old[n])
    sys.exit('nginx -t rejected the certificate; previous pair restored')
subprocess.run(['systemctl', 'reload', 'nginx'], check=True)
print('installed')
PY
'''
SELECTED = None                # --only: restrict every action to these lineages
LOCAL_BLOCK = ('location ^~ /.well-known/acme-challenge/ { root %s; default_type text/plain; '
               'limit_except GET { deny all; } }' % WEBROOT)
PROXY_BLOCK = re.compile(r'location\s+(?:\^~\s+)?/\.well-known/acme-challenge/\s*\{[^{}]*proxy_pass\s+http://'
                         + re.escape(OLD_PRIMARY) + r'\s*;[^{}]*\}', re.S)
HOOK_TEXT = '''#!/usr/bin/env python3
"""Install a renewed arch-gpt.com site certificate where nginx reads it, then reload nginx.

Afterwards the same pair is handed to the other web entry. A failure there is
reported with a non-zero exit; this node already serves the new certificate.
"""
import hashlib, os, re, subprocess, sys
FLAT = %s
RELEASES = %s
PEERS = %s
REMOTE = %s
lineage = os.environ.get('RENEWED_LINEAGE', '').rstrip('/')
name = os.path.basename(lineage)
if name not in FLAT and name not in RELEASES:
    sys.exit(0)


def write(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(data); stream.flush(); os.fsync(stream.fileno())


def point(link, destination):
    temp = link + '.new'
    if os.path.lexists(temp):
        os.unlink(temp)
    os.symlink(destination, temp)
    os.replace(temp, link)


pair = {n: open(os.path.join(lineage, n), 'rb').read() for n in ('fullchain.pem', 'privkey.pem')}
if name in FLAT:
    for n, data in pair.items():
        temp = os.path.join(FLAT[name], '.' + n + '.new')
        write(temp, data)
        os.replace(temp, os.path.join(FLAT[name], n))
    subprocess.run(['nginx', '-t'], check=True, capture_output=True)
else:
    link = os.path.join(RELEASES[name], 'current')
    previous = os.readlink(link)
    release = os.path.join(RELEASES[name], 'releases', 'acme-' + hashlib.sha256(pair['fullchain.pem']).hexdigest()[:24])
    os.makedirs(release, exist_ok=True)
    os.chmod(release, 0o700)
    for n, data in pair.items():
        write(os.path.join(release, n), data)
    point(link, release)
    if subprocess.run(['nginx', '-t'], capture_output=True).returncode:
        point(link, previous)
        sys.exit('nginx -t rejected the new certificate; previous release restored')
subprocess.run(['systemctl', 'reload', 'nginx'], check=True)

key, full = pair['privkey.pem'], pair['fullchain.pem']
public = subprocess.run(['openssl', 'pkey', '-pubout'], input=key, capture_output=True).stdout
if PEERS and (not re.fullmatch('[a-z0-9.-]+', name) or not public
              or public != subprocess.run(['openssl', 'x509', '-noout', '-pubkey'], input=full, capture_output=True).stdout):
    sys.exit('site certificate hook: pair failed validation; not handed to the other web entry')
failed = []
for code, address, identity in PEERS:
    done = subprocess.run(['ssh', '-i', identity, '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10', 'root@' + address,
                           REMOTE.replace('@NAME@', name)], input=key + b'\\n==SPLIT==\\n' + full, capture_output=True, timeout=90)
    ok = done.returncode == 0 and b'installed' in done.stdout
    print('site certificate hook: ' + name + ' on ' + code + (' installed' if ok else ' FAILED'), flush=True)
    if not ok:
        failed.append(code)
if failed:
    sys.exit('site certificate hook: not installed on ' + ', '.join(failed))
'''


def die(message):
    raise SystemExit('REFUSED: ' + message)


def run(command, check=True, timeout=180):
    done = subprocess.run(command, capture_output=True, timeout=timeout)
    if check and done.returncode:
        die('command failed: %s :: %s' % (' '.join(command[:3]), done.stderr.decode(errors='replace').strip()[-300:]))
    return done


def names_of(directory):
    out = run(['openssl', 'x509', '-in', str(Path(directory) / 'fullchain.pem'), '-noout', '-ext', 'subjectAltName']).stdout.decode()
    return sorted(re.findall(r'DNS:([A-Za-z0-9.-]+)', out))


def expiry_of(path):
    out = run(['openssl', 'x509', '-in', str(path), '-noout', '-enddate'], check=False).stdout.decode()
    return out.strip().split('=', 1)[-1] if out else 'unreadable'


def resolves_here(name):
    try:
        found = sorted({item[4][0] for item in socket.getaddrinfo(name, 80, socket.AF_INET, socket.SOCK_STREAM)})
    except OSError:
        return False, []
    return found == [HERE_IP], found


def in_use(lineage):
    """Directory holding the certificate nginx currently serves for this lineage."""
    return Path(LINEAGES[lineage]) if lineage in LINEAGES else Path(RELEASES[lineage]) / 'current'


def plan():
    lineages = {}
    for lineage in list(LINEAGES) + list(RELEASES):
        if SELECTED and lineage not in SELECTED:
            continue
        directory = in_use(lineage)
        if not (directory / 'fullchain.pem').is_file():
            die('certificate directory missing: %s' % directory)
        lineages[lineage] = names_of(directory)
        if lineage not in lineages[lineage]:
            die('lineage name not among certificate names: ' + lineage)
    return lineages


def status(args):
    for lineage, names in plan().items():
        ok = all(resolves_here(n)[0] for n in names)
        live = Path('/etc/letsencrypt/live') / lineage / 'fullchain.pem'
        print('%-24s in use until %s | issued here: %-5s | all names resolve only here: %s | names %d' % (
            lineage, expiry_of(in_use(lineage) / 'fullchain.pem'), live.exists(), ok, len(names)))
    proxied = [p.name for p in sorted(CONF.glob('*.conf')) if PROXY_BLOCK.search(p.read_text())]
    print('port-80 configs still proxying challenges to the offline primary:', proxied)
    print('renewal hook installed:', HOOK.exists(), '| certbot timer:', run(['systemctl', 'is-enabled', 'certbot.timer'], check=False).stdout.decode().strip())


def prepare(args):
    wanted = {n for names in plan().values() for n in names}
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    backup = Path('/root/archgpt-cert-migration-' + stamp)
    changed = []
    for path in sorted(CONF.glob('*.conf')):
        text = path.read_text()
        if not PROXY_BLOCK.search(text):
            continue
        served = set(' '.join(re.findall(r'server_name\s+([^;]+);', text)).split())
        if not served & wanted:
            continue                      # e.g. the node certificate's own challenge config: handled separately
        new, count = PROXY_BLOCK.subn(LOCAL_BLOCK, text)
        if count != 1:
            die('unexpected number of challenge blocks in ' + path.name)
        backup.mkdir(mode=0o700, exist_ok=True)
        shutil.copy2(path, backup / path.name)
        path.write_text(new)
        changed.append(path.name)
    if not changed:
        print('nothing to change')
        return
    test = run(['nginx', '-t'], check=False)
    if test.returncode:
        for name in changed:
            shutil.copy2(backup / name, CONF / name)
        die('nginx -t failed; originals restored :: ' + test.stderr.decode(errors='replace').strip()[-300:])
    CHALLENGE.mkdir(mode=0o755, parents=True, exist_ok=True)
    print('backup dir:', backup)
    print('changed (%d): %s' % (len(changed), ', '.join(changed)))
    print('nginx -t passed; reload nginx to apply')


def selftest(args):
    token = 'selftest-' + secrets.token_hex(12)
    body = secrets.token_hex(16)
    probe = CHALLENGE / token
    probe.write_text(body)
    os.chmod(probe, 0o644)
    failures = []
    try:
        for lineage, names in plan().items():
            for name in names:
                request = urllib.request.Request('http://127.0.0.1/.well-known/acme-challenge/' + token, headers={'Host': name})
                try:
                    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=8) as reply:
                        good = reply.status == 200 and reply.read().decode() == body
                except Exception as error:
                    good = False
                here, found = resolves_here(name)
                if not (good and here):
                    failures.append('%s (served=%s, resolves=%s)' % (name, good, found))
    finally:
        probe.unlink()
    total = sum(len(n) for n in plan().values())
    print('names tested: %d | serving challenges from this node and resolving only here: %d' % (total, total - len(failures)))
    if failures:
        die('not ready: ' + '; '.join(failures))


def certbot(lineage, names, dry):
    command = ['certbot', 'certonly', '--non-interactive', '--webroot', '-w', str(WEBROOT), '--cert-name', lineage,
               '--key-type', 'ecdsa', '--keep-until-expiring']
    if dry:
        command.append('--dry-run')
    for name in [lineage] + [n for n in names if n != lineage]:
        command += ['-d', name]
    return run(command, check=False, timeout=300)


def dry_run(args):
    bad = []
    for lineage, names in plan().items():
        done = certbot(lineage, names, True)
        text = (done.stdout + done.stderr).decode(errors='replace')
        ok = done.returncode == 0 and 'The dry run was successful' in text
        print('%-24s staging validation of %d name(s): %s' % (lineage, len(names), 'PASSED' if ok else 'FAILED'))
        if not ok:
            bad.append(lineage)
            print('   ' + ' | '.join(line.strip() for line in text.splitlines() if 'rror' in line or 'nvalid' in line or 'ailed' in line)[:400])
    if bad:
        die('staging validation failed for: ' + ', '.join(bad))


def issue(args):
    if not HOOK.exists():
        die('install the renewal hook first')
    for lineage, names in plan().items():
        target = in_use(lineage)
        before = expiry_of(target / 'fullchain.pem')
        done = certbot(lineage, names, False)
        if done.returncode:
            print('%-24s ISSUE FAILED: %s' % (lineage, (done.stdout + done.stderr).decode(errors='replace').strip()[-300:]))
            continue
        live = Path('/etc/letsencrypt/live') / lineage
        if sorted(re.findall(r'DNS:([A-Za-z0-9.-]+)', run(['openssl', 'x509', '-in', str(live / 'fullchain.pem'), '-noout', '-ext', 'subjectAltName']).stdout.decode())) != names:
            print('%-24s issued certificate names differ; NOT installed' % lineage)
            continue
        key = run(['openssl', 'pkey', '-in', str(live / 'privkey.pem'), '-pubout']).stdout
        cert = run(['openssl', 'x509', '-in', str(live / 'fullchain.pem'), '-noout', '-pubkey']).stdout
        if key != cert:
            print('%-24s key does not match certificate; NOT installed' % lineage)
            continue
        hook = subprocess.run([str(HOOK)], env=dict(os.environ, RENEWED_LINEAGE=str(live)), capture_output=True, timeout=60)
        print('%-24s was until %s | now until %s | installed and nginx reloaded: %s' % (
            lineage, before, expiry_of(target / 'fullchain.pem'), hook.returncode == 0))


def install_hook(args):
    HOOK.parent.mkdir(parents=True, exist_ok=True)
    HOOK.write_text(HOOK_TEXT % (json.dumps(LINEAGES, indent=4), json.dumps(RELEASES, indent=4), json.dumps(PEERS), repr(PEER_REMOTE)))
    os.chmod(HOOK, 0o755)
    compile(HOOK.read_text(), str(HOOK), 'exec')
    print('renewal hook installed:', HOOK)


def main():
    if os.geteuid() != 0:
        die('root required')
    if run(['hostname']).stdout.decode().strip() != 'usa-iad-a1.vpn-origin.example':
        die('this tool is for the IAD web entry')
    parser = argparse.ArgumentParser()
    parser.add_argument('action', choices=('status', 'prepare', 'selftest', 'dry-run', 'issue', 'install-hook'))
    parser.add_argument('--only', nargs='+', choices=sorted(list(LINEAGES) + list(RELEASES)), help='restrict to these lineages')
    args = parser.parse_args()
    global SELECTED
    SELECTED = args.only
    {'status': status, 'prepare': prepare, 'selftest': selftest, 'dry-run': dry_run, 'issue': issue,
     'install-hook': install_hook}[args.action](args)


if __name__ == '__main__':
    main()
