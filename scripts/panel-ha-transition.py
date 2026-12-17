#!/usr/bin/env python3
"""Single-writer handover coordinator; backend owns authenticated host actions."""
import importlib.util
import json
import os
from pathlib import Path
import re

spec=importlib.util.spec_from_file_location('transition_control',Path(__file__).with_name('panel-ha-control.py'))
ha=importlib.util.module_from_spec(spec);spec.loader.exec_module(ha)

class Transition:
    def __init__(self,root,backend):
        self.root=Path(root);self.backend=backend

    def write(self,path,value):ha.atomic(path,value)

    def execute(self,operation,direction,mode='planned'):
        if not re.fullmatch('[0-9a-f]{32}',operation):raise RuntimeError('invalid operation')
        if direction not in ('takeover','failback','recover') or mode not in ('planned','automatic'):
            raise RuntimeError('invalid transition')
        if direction=='failback' and mode=='automatic':raise RuntimeError('failback requires explicit planned operation')
        if direction=='recover' and mode!='automatic':raise RuntimeError('recovery requires watch')
        directory=self.root/'operations'/operation/'transition';directory.mkdir(parents=True,mode=0o700,exist_ok=True)
        journal=directory/'journal.json'
        with self.backend.operation_lock():
            if journal.exists():raise RuntimeError('existing transition requires reconciliation; no replay')
            self.backend.preflight(direction,mode)
            value={'operation_id':operation,'direction':direction,'mode':mode,'phase':'prepared','actor_uid':os.getuid()}
            self.write(journal,value)
            self.backend.reserve_role(operation,direction)
            self.write(journal,dict(value,phase='source_stop_pending'))
            proof=self.backend.stop_source(operation,allow_healthy=mode=='planned')
            self.verify_proof(proof,operation)
            self.backend.stop_destination(operation)
            snapshot=self.backend.source_snapshot(operation)
            expected=snapshot['snapshot_sha256']
            raw=self.backend.source_export(operation,expected)
            ha.verify_snapshot(raw,operation,expected)
            self.verify_proof(self.backend.source_proof(operation),operation)
            self.write(journal,dict(value,phase='import_pending',snapshot_sha256=expected))
            self.backend.receive(raw,operation,expected)
            self.verify_proof(self.backend.source_proof(operation),operation)
            self.backend.verify_import(operation,expected)
            self.write(journal,dict(value,phase='activation_pending',snapshot_sha256=expected))
            self.backend.authorize_destination(operation,direction)
            self.backend.start_destination(operation)
            if not self.backend.destination_healthy(operation):
                raise RuntimeError('destination health not verified; pending role retained')
            self.verify_proof(self.backend.source_proof(operation),operation)
            self.backend.commit_role(operation,direction)
            self.write(journal,dict(value,phase='active',snapshot_sha256=expected))
            return {'operation_id':operation,'direction':direction,'phase':'active','source_remains_fenced':True}

    @staticmethod
    def verify_proof(proof,operation):
        if not (proof.get('operation_id')==operation and proof.get('fence_operation_id')==operation
                and proof.get('fence_phase')=='writers_stopped'
                and proof.get('writer_policy_verified') is True and proof.get('safe_to_takeover') is True):
            raise RuntimeError('current source writer stop proof missing')

import fcntl
import shlex
import subprocess
import time
import urllib.request
from contextlib import contextmanager

class NativeBackend:
    def __init__(self):
        self.control=ha.Controller();self.root=self.control.root
        self.cfg=json.loads((self.control.data/'config.json').read_text())
        local=[n['address'] for n in self.cfg['nodes'] if n.get('local')]
        if len(local)!=1 or local[0] not in ('192.0.2.231','192.0.2.232'):
            raise RuntimeError('canonical HA host identity not verified')
        self.address=local[0];self.peer='192.0.2.232' if self.address=='192.0.2.231' else '192.0.2.231'
        self.key=self.cfg.get('node_ssh_key','/root/.ssh/id_ed25519');self.expected=None

    @contextmanager
    def operation_lock(self):
        fd=os.open(self.root/'transition.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'a') as handle:
            fcntl.flock(handle,fcntl.LOCK_EX|fcntl.LOCK_NB);yield

    @contextmanager
    def controller_lock(self):
        fd=os.open(self.root/'operation.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'a') as handle:
            if os.fstat(handle.fileno()).st_uid!=os.getuid():raise RuntimeError('unsafe controller lock')
            fcntl.flock(handle,fcntl.LOCK_EX|fcntl.LOCK_NB);yield

    def remote(self,action,operation,expected=None,raw=False):
        helper='/usr/local/lib/panai-panel/panel-ha-control.py'
        if action in ('inspect','planned-fence','retire-active'):
            command='/usr/bin/python3 '+helper+' --'+action+' '+operation
        else:
            original=action+' '+operation+(' '+expected if expected else '')
            command='env SSH_ORIGINAL_COMMAND='+shlex.quote(original)+' /usr/bin/python3 '+helper
        result=subprocess.run(['ssh','-F','/dev/null','-i',self.key,'-o','IdentitiesOnly=yes',
                   '-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','ConnectTimeout=6',
                   'root@'+self.peer,command],capture_output=True,timeout=70)
        if result.returncode:raise RuntimeError('peer transaction rejected or outcome unknown; no replay')
        return result.stdout if raw else json.loads(result.stdout)

    def inspect_local(self):
        self.control.verified_policy()
        business={k:self.cfg.get(k) for k in ['nodes','panel_hidden_groups','no_traffic_record_groups','no_record_names',
                   'no_location_record_groups','masked_subscription_accounts','node_quota_policies','network_watch','roles',
                   'default_role','never_auto_disable_groups','quota_policy','traffic_alert_gb',
                   'alerts','sub_base','version','admin_key','admins']}
        business['nodes']=[{k:v for k,v in n.items() if k!='local'} for n in business['nodes']]
        return ha.digest(json.dumps(business,sort_keys=True).encode())

    def preflight(self,direction,mode):
        if direction=='failback' and mode=='automatic':raise RuntimeError('automatic failback is not permitted')
        if (direction=='takeover')!=(self.address=='192.0.2.232'):raise RuntimeError('wrong destination role')
        if self.control.state()!=ha.STOPPED:raise RuntimeError('destination is not stopped')
        peer=self.remote('inspect','0'*32)
        if direction=='recover' and (mode!='automatic' or not recovery_ready(self,peer)):
            raise RuntimeError('standby recovery preconditions missing')
        if peer['local_nodes']!=[self.peer]:raise RuntimeError('peer canonical role not verified')
        if mode=='automatic' and peer.get('local_api_healthy') is True:
            raise RuntimeError('healthy primary cannot be automatically fenced')
        if peer['business_sha256']!=self.inspect_local():raise RuntimeError('business configuration differs')
        probe=r'''
import pathlib,json,subprocess,tempfile,os
cfg=json.loads(pathlib.Path('/usr/local/etc/xray/config.json').read_text())
assert {'HandlerService','StatsService'}.issubset(cfg.get('api',{}).get('services',[]))
helper=pathlib.Path('/usr/local/bin/panai-node-user');info=helper.stat()
assert info.st_uid==0 and not info.st_mode&0o022 and os.access(helper,os.X_OK)
for args in [['/usr/local/bin/xray','run','-test','-config','/usr/local/etc/xray/config.json'],['/usr/local/bin/xray','api','statsquery','-s=127.0.0.1:10085','-pattern=__panai_ha_readiness_nonexistent__'],['/usr/local/bin/xray','api','inboundusercount','-s=127.0.0.1:10085','-tag=vless-in']]:
 p=subprocess.run(args,capture_output=True,timeout=8);assert p.returncode==0
fd,name=tempfile.mkstemp(prefix='.panai-ha-readiness-',dir='/var/www/sub')
try:
 with os.fdopen(fd,'wb') as out:out.write(b'HA readiness');out.flush();os.fsync(out.fileno())
 p=pathlib.Path(name);assert p.read_bytes()==b'HA readiness'
finally:
 if pathlib.Path(name).exists():pathlib.Path(name).unlink()
print(json.dumps({'runtime_management_and_subscription_io':True}))
'''
        for node in self.cfg['nodes']:
            if node.get('local'):
                result=subprocess.run(['/usr/bin/python3','-'],input=probe.encode(),capture_output=True,timeout=25)
            else:
                result=subprocess.run(['ssh','-F','/dev/null','-i',self.key,'-o','IdentitiesOnly=yes',
                   '-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','ConnectTimeout=5',
                   'root@'+node['address'],'python3 -'],input=probe.encode(),capture_output=True,timeout=30)
            if result.returncode:raise RuntimeError('node management readiness failed')
            if json.loads(result.stdout).get('runtime_management_and_subscription_io') is not True:
                raise RuntimeError('runtime capability receipt invalid')
        active=self.root/'ACTIVE'
        if direction=='takeover' and os.path.lexists(active):raise RuntimeError('prior active role exists')

    def reserve_role(self,operation,direction):
        self.direction=direction
        if direction=='takeover':
            ha.atomic(self.root/'ACTIVE',{'operation_id':operation,'phase':'handover_pending','actor_uid':os.getuid()})

    def stop_source(self,operation,allow_healthy=False):
        if self.direction == 'recover':
            if allow_healthy or not recovery_ready(self,self.remote('inspect','0'*32)):
                raise RuntimeError('source recovered or no longer eligible')
        return self.remote('planned-fence' if allow_healthy else 'fence',operation)

    def stop_destination(self,operation):
        with self.controller_lock():return self._stop_destination(operation)

    def _stop_destination(self,operation):
        marker=self.control.marker()
        if marker:
            if marker.get('phase')!='writers_stopped' or self.control.state()!=ha.STOPPED:
                raise RuntimeError('old destination transaction not safely stopped')
            directory=self.root/'operations'/operation;directory.mkdir(parents=True,mode=0o700,exist_ok=True)
            if (directory/'old-fence.json').exists():raise RuntimeError('destination rebind already attempted')
            ha.atomic(directory/'old-fence.json',marker)
            with self.control.exclusive(time.monotonic()+5):
                if self.control.marker()!=marker or self.control.state()!=ha.STOPPED:
                    raise RuntimeError('destination state changed while waiting')
                ha.atomic(self.control.fence,{'operation_id':operation,'phase':'writers_stopped',
                    'policy_sha256':self.control.verified_policy(),'actor_uid':os.getuid()})
        else:self.control.stop(operation)

    def source_proof(self,operation):return self.remote('status',operation)
    def source_snapshot(self,operation):return self.remote('snapshot',operation)
    def source_export(self,operation,expected):
        self.expected=expected
        return self.remote('export',operation,expected,raw=True)

    def receive(self,raw,operation,expected):
        spec=importlib.util.spec_from_file_location('native_receiver',Path(__file__).with_name('panel-ha-receiver.py'))
        receiver=importlib.util.module_from_spec(spec);spec.loader.exec_module(receiver)
        instance=receiver.Receiver(self.control,self.source_proof)
        instance.prepare(raw,operation,expected);instance.apply(operation)

    def verify_import(self,operation,expected):
        directory=self.root/'operations'/operation/'receive'
        journal=json.loads(ha.protected(directory/'journal.json'))
        if journal.get('phase')!='imported' or journal['snapshot_sha256']!=expected:
            raise RuntimeError('import journal does not match snapshot')
        value=ha.verify_snapshot(ha.protected(directory/'bundle.json'),operation,expected)
        for name,data in value['records'].items():
            if json.loads(ha.state_record(self.control.data/name))!=data:raise RuntimeError('imported data changed')
        if any(os.path.lexists(self.control.data/name) for name in value['absent_files']):
            raise RuntimeError('stale state remains')

    def authorize_destination(self,operation,direction):
        with self.controller_lock():
            with self.control.exclusive(time.monotonic()+5):
                return self._authorize_destination(operation,direction)

    def _authorize_destination(self,operation,direction):
        proof=self.source_proof(operation);Transition.verify_proof(proof,operation)
        if proof.get('snapshot_sha256')!=self.expected:raise RuntimeError('source snapshot proof mismatch')
        if not self.control.status(operation)['safe_to_takeover']:raise RuntimeError('destination stop proof missing')
        self.verify_import(operation,self.expected)
        if direction in ('failback','recover'):self.remote('retire-active',operation)
        else:ha.atomic(self.root/'ACTIVE',{'operation_id':operation,'phase':'activation_pending','snapshot_sha256':self.expected})
        directory=self.root/'operations'/operation
        archived=directory/'fence-before-activation.json'
        if archived.exists():raise RuntimeError('activation outcome needs reconciliation')
        ha.durable_move(self.control.fence,archived)

    def start_destination(self,operation):
        result=subprocess.run(['systemctl','start','--no-block','panai-panel-api'],capture_output=True,timeout=10)
        if result.returncode:raise RuntimeError('start outcome requires reconciliation')

    def destination_healthy(self,operation):
        deadline=time.monotonic()+100
        while time.monotonic()<deadline:
            if ha.api_healthy():
                role=Path('/etc/panai-panel/vpn-domain-role.conf').read_text()
                if '$vpn_api_is_peer { default 0; }' in role:
                    result=subprocess.run(['curl','--fail','--noproxy','*','--resolve',
                         'vpn.arch-gpt.com:443:'+self.address,'--connect-timeout','4','--max-time','8',
                         '-sS','https://vpn.arch-gpt.com/healthz'],
                         capture_output=True,timeout=10)
                    if result.returncode==0:
                        try:
                            if json.loads(result.stdout).get('version'):return True
                        except ValueError:pass
            time.sleep(1)
        return False

    def commit_role(self,operation,direction):
        if direction=='takeover':
            ha.atomic(self.root/'ACTIVE',{'operation_id':operation,'phase':'active','snapshot_sha256':self.expected})


def primary_available(peer):
    """Only the pinned IAD health endpoint. A network failure is never a stop proof."""
    try:
        response = subprocess.run(['curl', '--fail', '--noproxy', '*', '--resolve',
            'vpn.arch-gpt.com:443:' + peer, '--connect-timeout', '4', '--max-time', '7',
            '-sS', 'https://vpn.arch-gpt.com/healthz'], capture_output=True, timeout=9)
        return response.returncode == 0 and bool(json.loads(response.stdout).get('version'))
    except (OSError, ValueError, AttributeError, subprocess.SubprocessError):
        return False


def recovery_ready(backend, peer):
    marker = backend.control.marker()
    return bool(backend.address == '192.0.2.231' and backend.peer == '192.0.2.232'
        and marker and marker.get('phase') == 'writers_stopped'
        and backend.control.state() == ha.STOPPED
        and backend.control.status(marker['operation_id']).get('safe_to_takeover') is True
        and not any(os.path.lexists(path) for path in (
            backend.root/'MAINTENANCE', backend.root/'ACTIVE',
            backend.control.data/'whole-host-policy.json', backend.control.data/'management-pending.json'))
        and peer.get('local_nodes') == [backend.peer]
        and peer.get('active_source') is True and peer.get('ready_for_recovery') is True
        and peer.get('local_api_healthy') is False
        and peer.get('business_sha256') == backend.inspect_local())


def watch_round(backend, now=None, execute=None):
    """One serialized observation. Only LAX may recover a failed preferred IAD API."""
    import uuid
    root = backend.root
    now = int(time.time()) if now is None else now
    path = root/'recovery-watch.json'
    fd = os.open(root/'recovery-watch.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'a') as lock:
        import stat
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise RuntimeError('unsafe watch lock')
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        state = json.loads(ha.protected(path)) if os.path.lexists(path) else {}
        if state.get('phase') in ('attempt_pending', 'requires_reconciliation'):
            return 'requires_reconciliation'
        def save(phase, **fields):
            ha.atomic(path, dict(phase=phase, checked_at=now, **fields))
            return phase
        if os.path.lexists(root/'MAINTENANCE'):
            return save('maintenance')
        if backend.address != '192.0.2.231':
            raise RuntimeError('watch is restricted to the LAX standby')
        if not backend.control.marker():
            return 'inactive'
        if primary_available(backend.peer):
            return save('healthy')
        try:
            peer = backend.remote('inspect', '0'*32)
            if peer.get('local_api_healthy') is True:
                return save('peer_healthy')
            if not recovery_ready(backend, peer):
                return save('unconfirmed')
        except (OSError, RuntimeError, KeyError, ValueError, subprocess.SubprocessError):
            return save('unconfirmed')
        continuous = state.get('phase') == 'observing' and 0 < now - state['checked_at'] <= 90
        since = state['since'] if continuous else now
        strikes = state['strikes'] + 1 if continuous else 1
        if now - since < 180 or strikes < 4:
            return save('observing', since=since, strikes=strikes)
        operation = uuid.uuid4().hex
        save('attempt_pending', operation=operation)
        try:
            run = execute or Transition(root, backend).execute
            result = run(operation, 'recover', 'automatic')
            receipt = json.loads(ha.protected(root/'operations'/operation/'transition'/'journal.json'))
            proof = backend.source_proof(operation)
            Transition.verify_proof(proof, operation)
            if not (result.get('operation_id') == receipt['operation_id'] == operation
                    and result.get('phase') == receipt['phase'] == 'active'
                    and result.get('source_remains_fenced') is True and not backend.control.marker()
                    and receipt['direction'] == 'recover' and receipt['mode'] == 'automatic'
                    and re.fullmatch('[0-9a-f]{64}', receipt['snapshot_sha256'])
                    and proof['snapshot_sha256'] == receipt['snapshot_sha256'] and ha.api_healthy()):
                raise RuntimeError('missing recovery proof')
        except Exception:
            return save('requires_reconciliation', operation=operation)
        return save('active', operation=operation, snapshot_sha256=receipt['snapshot_sha256'])


def main():
    import argparse, sys
    if sys.argv[1:] == ['--watch-once']:
        if os.getuid()!=0:raise SystemExit('root required')
        phase = watch_round(NativeBackend())
        print(json.dumps({'phase': phase}))
        if phase in ('requires_reconciliation','unconfirmed'):raise SystemExit(1)
        return
    parser=argparse.ArgumentParser();parser.add_argument('direction',choices=['takeover','failback'])
    parser.add_argument('operation');parser.add_argument('--mode',choices=['planned','automatic'],default='planned')
    parser.add_argument('--check',action='store_true');args=parser.parse_args()
    if os.getuid()!=0:raise SystemExit('root required')
    backend=NativeBackend()
    if args.check:
        backend.preflight(args.direction,args.mode)
        print(json.dumps({'preflight':True,'direction':args.direction,'no_service_mutation':True}));return
    print(json.dumps(Transition(backend.root,backend).execute(args.operation,args.direction,args.mode)))

if __name__=='__main__':
    try:main()
    except (OSError,ValueError,KeyError,RuntimeError,subprocess.SubprocessError):
        raise SystemExit('HA transition incomplete/refused; inspect protected transaction state; do not replay')
