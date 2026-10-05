#!/usr/bin/env python3
import pathlib,subprocess,json,sys,os,tempfile,hashlib,ssl,time
names={'kb-rerank','kb-embed','kb-answer2','kb-answer'}
assert os.getuid()==0 and sys.argv[1] in names
name=sys.argv[1];anchor=pathlib.Path('/usr/local/share/ca-certificates/archgpt-internal-root-2026.crt');cert=anchor.read_bytes()
assert hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.decode())).hexdigest()=='3981a7943d7c5347fed0e874d1bd26fc83348dd35634a835f07ba06c64507545'
def run(a,limit=12,input=None):
 p=subprocess.run(a,input=input,capture_output=True,timeout=limit)
 if p.returncode:raise RuntimeError(a[0]+' exit='+str(p.returncode))
 return p.stdout.decode()
fmt='{"id":{{json .Id}},"pid":{{json .State.Pid}},"started":{{json .State.StartedAt}}}'
deadline=time.monotonic()+20
while True:
 probe=subprocess.run(['docker','inspect','--format',fmt,name],capture_output=True,text=True,timeout=3)
 if probe.returncode==0 and int(json.loads(probe.stdout).get('pid',0))>0:break
 if time.monotonic()>=deadline:raise SystemExit('Container not ready before CA hook deadline')
 time.sleep(.5)
before=json.loads(probe.stdout);backup=pathlib.Path(tempfile.mkdtemp(prefix='archgpt-container-ca-'+name+'-',dir='/root'));backup.chmod(0o700)
code=r'''
import pathlib,ssl,hashlib,json,subprocess,sys,base64
cert=base64.b64decode(sys.argv[1]);assert hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.decode())).hexdigest()=='3981a7943d7c5347fed0e874d1bd26fc83348dd35634a835f07ba06c64507545'
backup=pathlib.Path('/tmp/archgpt-ca-before');backup.mkdir(mode=0o700,exist_ok=True)
anchor=pathlib.Path('/usr/local/share/ca-certificates/archgpt-internal-root-2026.crt');previous=anchor.read_bytes() if anchor.exists() else None
if previous is not None:assert previous==cert
paths={pathlib.Path(ssl.get_default_verify_paths().cafile).resolve()}
try:
 import certifi;paths.add(pathlib.Path(certifi.where()).resolve())
except ImportError:pass
snap={str(p):p.read_bytes() for p in paths if p.is_file()}
for i,(path,data) in enumerate(snap.items()):p=backup/('bundle-'+str(i)+'.pem');p.write_bytes(data);p.chmod(0o600)
(backup/'manifest.json').write_text(json.dumps({'paths':list(snap),'anchor_previously_present':previous is not None}));(backup/'manifest.json').chmod(0o600)
anchor.write_bytes(cert);anchor.chmod(0o644)
p=subprocess.run(['update-ca-certificates'],capture_output=True,timeout=15);assert p.returncode==0
# Certifi's separate PEM file is a trust-data resource; keep every vendor root.
for path in paths:
 if path.is_file():
  current=path.read_bytes()
  if cert.strip() not in current:path.write_bytes(current.rstrip()+b'\n'+cert)
print(json.dumps({'trust_resource_paths':list(map(str,paths)),'container_backup':str(backup)}))
'''
import base64
try:
 result=json.loads(run(['docker','exec','-u','0',name,'python3','-c',code,base64.b64encode(cert).decode()],25))
 run(['docker','cp',name+':/tmp/archgpt-ca-before/.',str(backup)])
 after=json.loads(run(['docker','inspect','--format',fmt,name]));assert before==after
 print(json.dumps({'container':name,'CA_installed':True,'PID_and_start_time_unchanged':True,'backup':str(backup),'trust_resources':result}))
except Exception as e:
 print(json.dumps({'container':name,'error_class':type(e).__name__,'backup':str(backup),'no_retry':True}));raise SystemExit(1)
