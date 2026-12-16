"""Point the node-certificate (sub.vpn-origin.example) challenge location away from the offline primary. argv: local | via-iad"""
import datetime, re, shutil, subprocess, sys
from pathlib import Path
mode = sys.argv[1]
path = Path('/etc/nginx/conf.d/panai-acme.conf')
text = path.read_text()
block = re.compile(r'location\s+/\.well-known/acme-challenge/\s*\{[^{}]*proxy_pass\s+http://93\.179\.112\.188\s*;[^{}]*\}', re.S)
if len(block.findall(text)) != 1:
    raise SystemExit('REFUSED: challenge block not in the expected form')
if mode == 'local':
    new = block.sub('location ^~ /.well-known/acme-challenge/ { root /var/www/archgpt-acme; default_type text/plain; limit_except GET { deny all; } }', text)
elif mode == 'via-iad':
    new = block.sub(lambda m: m.group(0).replace('http://192.0.2.231', 'http://192.0.2.232'), text)
else:
    raise SystemExit('REFUSED: unknown mode')
backup = Path('/root/archgpt-cert-migration-nodecert-' + datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ'))
backup.mkdir(mode=0o700)
shutil.copy2(path, backup / path.name)
path.write_text(new)
test = subprocess.run(['nginx', '-t'], capture_output=True)
if test.returncode:
    shutil.copy2(backup / path.name, path)
    raise SystemExit('REFUSED: nginx -t failed, original restored: ' + test.stderr.decode()[-200:])
print('changed', path.name, 'mode', mode, '| backup', backup, '| nginx -t passed; reload to apply')
