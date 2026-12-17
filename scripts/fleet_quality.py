"""Measure each approved path from the management machine using an ephemeral Xray."""
import concurrent.futures
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import socket
import statistics
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
import xray_transport_restore as transport
from fleet_worker import replace

WINDOW = 30
TARGETS = ('https://www.gstatic.com/generate_204', 'https://www.cloudflare.com/cdn-cgi/trace')
UPLOAD = """
import json,os,sys,tempfile
from pathlib import Path
raw=sys.stdin.buffer.read(65537)
if len(raw)>65536:sys.exit(1)
data=json.loads(raw)
if set(data)!={'at','rows','preferred'} or len(data['rows'])!=6:sys.exit(1)
fd,name=tempfile.mkstemp(dir='/var/lib',prefix='.panai-quality-')
with os.fdopen(fd,'wb') as f:
 f.write(raw)
 f.flush()
 os.fsync(f.fileno())
os.replace(name,'/var/lib/panai-panel-quality.json')
"""


def require(value):
    if not value:
        raise ValueError('incomplete quality evidence')


def outbound_pairs():
    restore = transport.Restore()
    live = restore.snapshot()
    for code in transport.TARGETS:
        current = live[code]
        if transport.is_h3(current):
            receipt = json.loads((restore.root/(code+'.json')).read_bytes())
            path = Path(receipt['backup'])/'native-before.json'
            require(path.resolve().is_relative_to(restore.root.resolve()) and not path.is_symlink())
            native = json.loads(path.read_bytes())
            require(transport.digest(native) == receipt['before_sha256'])
            require(current['proxySettings'] == native['proxySettings'])
        else:
            native = current
        for kind in ('h3','tcp'):
            entry = transport.profile(native, h3=kind == 'h3')
            entry['tag'] = code + '-' + kind
            yield code, kind, entry


def measure(port, address):
    values = []
    verified = False
    for index, url in enumerate(TARGETS):
        try:
            result = subprocess.run(['curl','-q','-4fsS','--max-time','7','--max-filesize','8192',
                '--noproxy','','--socks5-hostname','127.0.0.1:'+str(port),
                '-w','\\n%{http_code} %{time_starttransfer}',url],capture_output=True,timeout=10)
            body, _, end = result.stdout.decode().rpartition('\n')
            status, duration = end.split()
            if result.returncode or status != ('204','200')[index]:
                continue
            if index == 1:
                ip = next(row[3:] for row in body.splitlines() if row.startswith('ip='))
                if ipaddress.ip_address(ip) != ipaddress.ip_address(address):
                    return {'ok':False,'ms':None,'targets':0}
                verified = True
            values.append(round(float(duration)*1000))
        except (ValueError,StopIteration,subprocess.TimeoutExpired):
            continue
    return {'ok':verified and len(values)==2,'ms':round(statistics.mean(values)) if values else None,
            'targets':len(values)}


def sample():
    sockets, checks = [], {}
    data = {'log':{'access':'none','error':'none','loglevel':'none'},'inbounds':[],
            'outbounds':[],'routing':{'rules':[]}}
    process = None
    fd = os.memfd_create('panai-quality')
    try:
        for code,kind,entry in outbound_pairs():
            tag = entry['tag']
            reserve = socket.socket()
            sockets.append(reserve)
            reserve.bind(('127.0.0.1',0))
            port = reserve.getsockname()[1]
            checks[(code,kind)] = port
            data['inbounds'].append(dict(tag=tag,protocol='socks',listen='127.0.0.1',port=port,
                                          settings={'auth':'noauth'}))
            data['outbounds'].append(entry)
            data['routing']['rules'].append(dict(type='field',inboundTag=[tag],outboundTag=tag))
        with os.fdopen(fd,'wb',closefd=False) as stream:
            stream.write(json.dumps(data).encode())
        os.lseek(fd,0,os.SEEK_SET)
        for sock in sockets:
            sock.close()
        process = subprocess.Popen(['/usr/local/bin/xray','run','-c','stdin:'],
                                   stdin=fd,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        time.sleep(0.7)
        require(process.poll() is None)
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            futures = {key:pool.submit(measure,port,transport.TARGETS[key[0]]) for key,port in checks.items()}
            rows = {key:task.result() for key,task in futures.items()}
        require(process.poll() is None)
        return rows
    finally:
        for sock in sockets:
            sock.close()
        os.close(fd)
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=4)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=4)


def summarize(history, previous, samples, now):
    rows = []
    for (code,kind), sample_row in samples.items():
        key = code+'-'+kind
        series = [row for row in history.get(key,[]) if 0 <= now-row['at'] <= 3600]
        series.append(dict(sample_row,at=now))
        history[key] = series = series[-WINDOW:]
        delays = [row['ms'] for row in series if row['ok']]
        success = len(delays)/len(series)
        median = round(statistics.median(delays)) if delays else None
        jitter = round(statistics.mean(abs(a-b) for a,b in zip(delays,delays[1:]))) if len(delays)>1 else None
        score = None
        if sample_row['ok']:
            score = round(1000*success - median - (jitter or 0)/2)
        rows.append(dict(sample_row,code=code,transport=kind,median=median,jitter=jitter,
                         success=round(success*100,1),samples=len(series),score=score))
    good = [r for r in rows if r['score'] is not None]
    best = max(good,key=lambda r:r['score'],default=None)
    current = next((r for r in good if r['code']+'-'+r['transport']==previous),None)
    if current and current['score'] + 80 >= best['score']:
        best = current
    preferred = best['code']+'-'+best['transport'] if best else None
    return {'at':now,'rows':rows,'preferred':preferred}


def main(ssh_config):
    os.umask(0o077)
    root = Path.home()/'.local/state/panai-fleet'
    require(root.resolve()==root and root.stat().st_uid==os.getuid() and not root.stat().st_mode & 0o077)
    with (root/'quality.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        store = root/'quality-history.json'
        data = json.loads(store.read_bytes()) if store.exists() else {}
        history = data.get('history',{})
        result = summarize(history,data.get('preferred'),sample(),int(time.time()))
        replace(store,json.dumps(dict(history=history,preferred=result['preferred'])).encode(),0o600)
        raw = json.dumps(result).encode()
        replace(root/'quality.json',raw,0o600)
        import shlex
        for alias in ('iad','lax'):
            subprocess.run(['ssh','-T','-F',ssh_config,'-o','BatchMode=yes','-o','StrictHostKeyChecking=yes',
                            '-o','UpdateHostKeys=no','-o','ConnectTimeout=8','vpnrepair-'+alias,
                            'python3 -IB -c '+shlex.quote(UPLOAD)],input=raw,capture_output=True,timeout=25,check=True)


if __name__ == '__main__':
    try:
        main(sys.argv[1])
    except Exception as error:
        raise SystemExit('quality unavailable: '+type(error).__name__) from None
