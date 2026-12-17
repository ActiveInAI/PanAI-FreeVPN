#!/usr/bin/env python3
"""Restricted HA transaction: durable fence, stop proof, and bounded snapshot."""
import fcntl
import ast
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import socket
import stat
import subprocess
import sys
import tempfile
import time
import urllib.request

ROOT = Path('/root/a1-standby')
DATA = Path('/etc/panai-panel')
POLICY = DATA / 'ha-writer-policy.json'
LEASE = Path('/run/lock/panai-panel-writers.lock')
WRITERS = ('panai-panel-api.py', 'monthly_quota.py', 'consistency_check.py',
           'panai_node_quota.py', 'panai_expiry.py', 'encryption_sentinel.py',
           'regenerate_subscriptions.py', 'geo-update.py', 'gen_dashboard.py', 'backup_a1.py')
STATE_FILES = ('roster.json', 'monthly-usage.json', 'userstats-snapshot.json',
               'node-params-baseline.json', 'node-user-traffic.json', 'node-observed-traffic.json',
               'conn-history.json',
               'conn-offsets.json', 'sub-audit.json', 'sub-binding.json', 'subid-history.json',
               'account-throttle.json', 'ip-blocklist.json', 'ip-throttle.json',
               'ip-traffic.json', 'ip-traffic-last.json', 'ip-traffic-daily.json',
               'ip-traffic-total.json', 'expiry-state.json', 'alert-settings.json',
               'alert-state.json', 'alert-log.json', 'feishu-p2p.json',
               'loc-attempts.json', 'loc-fix.json', 'loc-invites.json', 'geo-cache.json',
               'ha-effects.json', 'panel-shared-config.json', 'ha-notifications.json',
               'ha-node-status.json', 'panel-report-readers.json')
STOPPED = {'MainPID': 0, 'API_listening': False, 'writer_processes': 0,
           'service_cgroup_processes': 0, 'unit_stopped': True}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def run(args, timeout=10, data=None):
    result = subprocess.run(args, input=data, capture_output=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError('HA command failed; reconcile transaction before another action')
    return result.stdout


def protected(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise RuntimeError('unsafe HA state file')
    return path.read_bytes()


def state_record(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022:
        raise RuntimeError('unsafe continuity state file')
    if info.st_size > 64 * 1024 * 1024:
        raise RuntimeError('continuity state exceeds bounded size')
    with path.open('rb') as stream:
        raw = stream.read(64 * 1024 * 1024 + 1)
    after = path.lstat()
    if len(raw) > 64 * 1024 * 1024 or (info.st_ino,info.st_size,info.st_mtime_ns) != (after.st_ino,after.st_size,after.st_mtime_ns):
        raise RuntimeError('continuity state changed or exceeds bound')
    return raw


def atomic(path, value):
    descriptor, name = tempfile.mkstemp(prefix='.ha-', dir=path.parent)
    try:
        with os.fdopen(descriptor, 'wb') as out:
            out.write(json.dumps(value, sort_keys=True, ensure_ascii=False).encode())
            out.flush();os.fsync(out.fileno())
        os.replace(name, path)
        parent = os.open(path.parent, os.O_DIRECTORY)
        try:os.fsync(parent)
        finally:os.close(parent)
    finally:
        if os.path.exists(name):os.unlink(name)


def durable_move(source,target):
    if target.exists() or target.is_symlink():raise RuntimeError('archive target already exists')
    protected(source)
    os.replace(source,target)
    for directory in {source.parent,target.parent}:
        descriptor=os.open(directory,os.O_DIRECTORY)
        try:os.fsync(descriptor)
        finally:os.close(descriptor)


def service_state(cgroup_root=Path('/sys/fs/cgroup')):
    raw = run(['systemctl','show','panai-panel-api','-p','LoadState','-p','ActiveState',
               '-p','SubState','-p','ControlGroup','-p','MainPID']).decode()
    values = dict(line.split('=',1) for line in raw.splitlines() if '=' in line)
    if values.get('LoadState') != 'loaded' or not all(k in values for k in ('ActiveState','SubState','ControlGroup','MainPID')):
        raise RuntimeError('service state unavailable')
    stopped = values['ActiveState'] in ('inactive','failed') and values['SubState'] in ('dead','failed')
    main = int(values['MainPID']);name = values['ControlGroup']
    processes = set()
    if name:
        if not name.startswith('/') or '..' in Path(name).parts:raise RuntimeError('invalid service cgroup')
        group = cgroup_root / name.lstrip('/')
        if not group.is_dir():raise RuntimeError('service cgroup unavailable')
        for path in [group/'cgroup.procs',*group.rglob('*/cgroup.procs')]:
            processes.update(path.read_text().split())
    elif main or not stopped:raise RuntimeError('active service cgroup unavailable')
    return main,len(processes),stopped


def writer_state():
    main, processes, stopped = service_state()
    try:
        with socket.create_connection(('127.0.0.1', 9009), timeout=1):listening = True
    except ConnectionRefusedError:listening = False
    except OSError:raise RuntimeError('local API socket state unknown')
    live = 0
    for path in Path('/proc').glob('[0-9]*/cmdline'):
        try:parts = path.read_bytes().split(b'\0')
        except FileNotFoundError:continue
        except PermissionError:raise RuntimeError('process inventory unavailable')
        try:cwd = (path.parent / 'cwd').resolve(strict=True)
        except FileNotFoundError:continue
        except PermissionError:raise RuntimeError('process inventory unavailable')
        arguments = [part.decode(errors='replace') for part in parts if part]
        if '-c' in arguments and Path(arguments[0]).name in ('sh', 'bash', 'dash'):
            try:arguments += shlex.split(arguments[arguments.index('-c') + 1])
            except (ValueError, IndexError):raise RuntimeError('writer wrapper cannot be parsed')
        paths = {str((cwd / part).resolve()) for part in arguments
                 if part and Path(part).name in WRITERS}
        modules = {name[:-3] for name in WRITERS if name.endswith('.py')}
        module_call = any(part == '-m' and i + 1 < len(arguments) and arguments[i + 1] in modules
                          for i, part in enumerate(arguments))
        if module_call or any('/opt/panai-panel/' + name in paths for name in WRITERS):live += 1
    return {'MainPID': main, 'API_listening': listening, 'writer_processes': live,
            'service_cgroup_processes': processes,'unit_stopped':stopped}


def scheduler_fingerprint():
    locations = ('/etc/crontab','/etc/cron.d','/etc/cron.hourly','/etc/cron.daily',
                 '/etc/cron.weekly','/etc/cron.monthly','/var/spool/cron',
                 '/etc/systemd/system','/usr/lib/systemd/system','/lib/systemd/system',
                 '/etc/systemd/user','/run/systemd/system','/run/systemd/generator')
    manifest = {}
    for location in locations:
        base = Path(location)
        if not base.exists():manifest[location]=None;continue
        files = [base] if base.is_file() else sorted(base.rglob('*'))
        for path in files:
            if path.is_file():manifest[str(path)] = digest(path.read_bytes())
            elif path.is_symlink():manifest[str(path)] = 'link:' + os.readlink(path)
    return digest(json.dumps(manifest,sort_keys=True).encode())


def runtime_sources(base):
    base=Path(base)
    sources=set(base.glob('*.py'));pending=list(sources)
    while pending:
        path=pending.pop()
        if path.is_symlink() or not path.resolve().is_relative_to(base.resolve()):
            raise RuntimeError('runtime dependency escapes reviewed source tree')
        try:tree=ast.parse(path.read_text())
        except (OSError,ValueError,SyntaxError):raise RuntimeError('runtime source cannot be reviewed')
        names=[]
        for node in ast.walk(tree):
            if isinstance(node,ast.Import):names.extend(alias.name for alias in node.names)
            elif isinstance(node,ast.ImportFrom) and node.module:names.append(node.module)
            elif isinstance(node,ast.Constant) and isinstance(node.value,str) and node.value.startswith(str(base)+'/') and node.value.endswith('.py'):
                candidate=Path(node.value)
                if candidate.is_file() and candidate not in sources:sources.add(candidate);pending.append(candidate)
        for name in names:
            parts=name.split('.')
            for count in range(1,len(parts)+1):
                prefix=base.joinpath(*parts[:count])
                for candidate in (prefix.with_suffix('.py'),prefix/'__init__.py'):
                    if candidate.is_file() and candidate not in sources:sources.add(candidate);pending.append(candidate)
    return sources


def api_healthy():
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open('http://127.0.0.1:9009/panel/info/', timeout=8) as response:
            return response.status == 200 and bool(json.loads(response.read(65536)).get('version'))
    except (OSError, ValueError):return False


class Controller:
    def __init__(self, root=ROOT, data=DATA, policy=POLICY, lease=LEASE,
                 runner=run, state=writer_state, sources_root=Path('/opt/panai-panel'), healthy=api_healthy,
                 scheduler=scheduler_fingerprint):
        self.root, self.data, self.policy, self.lease = map(Path, (root, data, policy, lease))
        self.runner, self.state = runner, state
        self.healthy = healthy
        self.scheduler = scheduler
        self.sources_root = Path(sources_root)
        self.fence = self.root / 'PRIMARY_FENCED'

    def verified_policy(self):
        value = json.loads(protected(self.policy))
        if value.get('schema') != 1 or value.get('approved') is not True:
            raise RuntimeError('HA writer inventory not approved')
        if digest(self.runner(['crontab', '-l'])) != value['crontab_sha256']:
            raise RuntimeError('scheduler changed; new review required')
        if self.scheduler() != value['scheduler_sha256']:
            raise RuntimeError('system or user scheduler changed; new review required')
        if digest((self.data / 'config.json').read_bytes()) != value['config_sha256']:
            raise RuntimeError('configuration changed; new review required')
        sources = value['sources']
        required = {str(self.sources_root / name) for name in (*WRITERS, 'panai_ha_gate.py')}
        required.update(str(path) for path in runtime_sources(self.sources_root))
        if not required.issubset(sources):raise RuntimeError('incomplete writer inventory')
        for name, expected in sources.items():
            path = Path(name)
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022:
                raise RuntimeError('unsafe writer source')
            if digest(path.read_bytes()) != expected:raise RuntimeError('writer source changed')
        return digest(protected(self.policy))

    def marker(self):
        return json.loads(protected(self.fence)) if os.path.lexists(self.fence) else None

    def status(self, operation):
        marker = self.marker()
        try:policy_hash = self.verified_policy()
        except (OSError, ValueError, KeyError, RuntimeError):policy_hash = None
        state = self.state()
        safe = bool(marker and marker.get('operation_id') == operation
                    and marker.get('phase') == 'writers_stopped'
                    and marker.get('policy_sha256') == policy_hash and policy_hash
                    and state == STOPPED)
        return {'operation_id': operation,
                'fence_operation_id': marker.get('operation_id') if marker else None,
                'fence_phase': marker.get('phase') if marker else None,
                'writer_policy_verified': bool(policy_hash), 'safe_to_takeover': safe,
                'policy_sha256':policy_hash,'snapshot_sha256':marker.get('snapshot_sha256') if marker else None,
                'fence_present': bool(marker), 'state': state}

    def exclusive(self, deadline):
        descriptor = os.open(self.lease, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        handle = os.fdopen(descriptor, 'a')
        info = os.fstat(handle.fileno())
        if info.st_uid != os.getuid() or info.st_mode & 0o077:
            handle.close();raise RuntimeError('unsafe writer lease')
        while True:
            try:fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB);return handle
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    handle.close();raise RuntimeError('writers still running; fence retained')
                time.sleep(.1)

    def stop(self, operation, allow_healthy=False):
        policy_hash = self.verified_policy()
        marker = self.marker()
        if marker:
            proof = self.status(operation)
            if proof['safe_to_takeover']:return proof
            raise RuntimeError('existing fence needs reconciliation; no repeated stop')
        if self.healthy() and not allow_healthy:
            raise RuntimeError('primary API is healthy; external failure cannot authorize fencing')
        atomic(self.fence, {'operation_id': operation, 'phase': 'stop_pending',
                            'policy_sha256': policy_hash,'actor_uid':os.getuid(),
                            'started_at':time.time()})
        # Marker precedes stopping: scheduled/manual gated writers cannot start.
        self.runner(['systemctl', 'stop', 'panai-panel-api'], timeout=30)
        deadline = time.monotonic() + 20
        with self.exclusive(deadline):
            while self.state() != STOPPED:
                if time.monotonic() >= deadline:raise RuntimeError('residual writer; fence retained')
                time.sleep(.1)
            if self.verified_policy() != policy_hash:raise RuntimeError('policy drift; fence retained')
            atomic(self.fence, dict(self.marker(), phase='writers_stopped', completed_at=time.time()))
        return self.status(operation)

    def snapshot(self, operation):
        with self.exclusive(time.monotonic() + 5):
            if not self.status(operation)['safe_to_takeover']:
                raise RuntimeError('snapshot requires matching verified stop proof')
            directory = self.root / 'operations' / operation
            directory.mkdir(parents=True, mode=0o700, exist_ok=True)
            snapshot = directory / 'snapshot.json'
            if not snapshot.exists():
                marker = self.marker()
                atomic(self.fence, dict(marker, phase='snapshot_pending'))
                records, manifest, total = {}, {}, 0
                for name in STATE_FILES:
                    path = self.data / name
                    if not path.exists():continue
                    raw = state_record(path);total += len(raw)
                    if len(raw) > 64 * 1024 * 1024 or total > 128 * 1024 * 1024:
                        raise RuntimeError('snapshot exceeds bounded size')
                    records[name] = json.loads(raw)
                    manifest[name] = digest(json.dumps(records[name], sort_keys=True,
                                                       ensure_ascii=False).encode())
                if not set(STATE_FILES[:4]).issubset(records):
                    raise RuntimeError('mandatory continuity state missing')
                if not all(isinstance(records[name],dict) for name in STATE_FILES[:4]):
                    raise RuntimeError('mandatory continuity state has wrong structure')
                if self.verified_policy() != marker['policy_sha256']:
                    raise RuntimeError('snapshot policy drift; fence retained')
                atomic(snapshot, {'schema': 1, 'operation_id': operation,
                                  'policy_sha256': self.verified_policy(),
                                  'absent_files':sorted(set(STATE_FILES)-set(records)),
                                  'manifest': manifest, 'records': records})
                atomic(self.fence, dict(marker, snapshot_sha256=digest(protected(snapshot))))
            raw = protected(snapshot)
            if digest(raw) != self.marker().get('snapshot_sha256'):
                raise RuntimeError('snapshot changed; transaction requires reconciliation')
            return {'operation_id': operation, 'snapshot_sha256': digest(raw),
                    'files': len(json.loads(raw)['records'])}

    def export(self, operation, expected):
        with self.exclusive(time.monotonic() + 5):
            if not self.status(operation)['safe_to_takeover']:
                raise RuntimeError('export requires current matching stop proof')
            path = self.root / 'operations' / operation / 'snapshot.json'
            if path.lstat().st_size > 256 * 1024 * 1024:
                raise RuntimeError('snapshot exceeds bounded size')
            raw = protected(path)
            if digest(raw) != expected or expected != self.marker().get('snapshot_sha256'):
                raise RuntimeError('snapshot identity does not match transaction')
            verify_snapshot(raw, operation, expected)
            return raw


def verify_snapshot(raw, operation, expected):
    if len(raw) > 256 * 1024 * 1024 or digest(raw) != expected:
        raise RuntimeError('snapshot digest mismatch')
    value = json.loads(raw)
    if value.get('schema') != 1 or value.get('operation_id') != operation:
        raise RuntimeError('snapshot transaction mismatch')
    records, manifest = value['records'], value['manifest']
    if (not isinstance(records, dict) or set(manifest) != set(records)
            or not set(STATE_FILES[:4]).issubset(records)
            or not set(records).issubset(STATE_FILES)):
        raise RuntimeError('snapshot state inventory mismatch')
    if not all(isinstance(records[name],dict) for name in STATE_FILES[:4]):
        raise RuntimeError('snapshot mandatory state has wrong structure')
    if set(value.get('absent_files',[])) != set(STATE_FILES)-set(records):
        raise RuntimeError('snapshot absence inventory mismatch')
    for name, record in records.items():
        if digest(json.dumps(record, sort_keys=True, ensure_ascii=False).encode()) != manifest[name]:
            raise RuntimeError('snapshot member digest mismatch')
    return value


def main():
    if os.getuid() != 0:raise SystemExit(2)
    local_action = (sys.argv[1] if len(sys.argv)==3 and re.fullmatch('[0-9a-f]{32}',sys.argv[2])
                    and not os.environ.get('SSH_ORIGINAL_COMMAND') else None)
    if local_action == '--inspect':
        control=Controller();policy=control.verified_policy()
        cfg=json.loads((DATA/'config.json').read_text())
        business={k:cfg.get(k) for k in ['nodes','panel_hidden_groups','no_traffic_record_groups','no_record_names',
                     'no_location_record_groups','masked_subscription_accounts','node_quota_policies','network_watch','roles',
                     'default_role','never_auto_disable_groups','quota_policy','traffic_alert_gb',
                     'alerts','sub_base','version','admin_key','admins']}
        business['nodes']=[{k:v for k,v in node.items() if k!='local'} for node in business['nodes']]
        active = json.loads(protected(ROOT/'ACTIVE')) if os.path.lexists(ROOT/'ACTIVE') else {}
        print(json.dumps({'policy_sha256':policy,'state':control.state(),
                          'active_source': active.get('phase') == 'active' and not control.marker(),
                          'ready_for_recovery': not any(os.path.lexists(p) for p in
                              (ROOT/'MAINTENANCE', DATA/'management-pending.json', DATA/'whole-host-policy.json')),
                          'local_api_healthy':api_healthy(),
                          'business_sha256':digest(json.dumps(business,sort_keys=True).encode()),
                          'local_nodes':[n['address'] for n in cfg['nodes'] if n.get('local')]}))
        return
    if local_action == '--retire-active':
        control=Controller();operation=sys.argv[2]
        descriptor=os.open(ROOT/'operation.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
        with os.fdopen(descriptor,'a') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            with control.exclusive(time.monotonic()+5):
                if not control.status(operation)['safe_to_takeover']:raise RuntimeError('standby stop proof required')
                active=ROOT/'ACTIVE'
                if os.path.lexists(active):
                    target=ROOT/'operations'/operation/'ACTIVE.retired';target.parent.mkdir(parents=True,mode=0o700,exist_ok=True)
                    durable_move(active,target)
        print(json.dumps({'operation_id':operation,'ACTIVE_retired':True}))
        return
    planned = (len(sys.argv)==3 and sys.argv[1]=='--planned-fence'
               and not os.environ.get('SSH_ORIGINAL_COMMAND')
               and re.fullmatch('[0-9a-f]{32}',sys.argv[2]))
    match = re.fullmatch(r'(status|fence|snapshot|export) ([0-9a-f]{32})(?: ([0-9a-f]{64}))?',
                         os.environ.get('SSH_ORIGINAL_COMMAND', ''))
    if not match and not planned:raise SystemExit(2)
    action, operation, expected = ('fence',sys.argv[2],None) if planned else match.groups()
    if (action == 'export') != bool(expected):raise SystemExit(2)
    ROOT.mkdir(mode=0o700, exist_ok=True)
    descriptor = os.open(ROOT / 'operation.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, 'a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        control = Controller()
        if planned:
            print(json.dumps(control.stop(operation,allow_healthy=True)))
            return
        if action == 'export':
            sys.stdout.buffer.write(control.export(operation, expected))
            return
        result = {'status': control.status, 'fence': control.stop,
                  'snapshot': control.snapshot}[action](operation)
        print(json.dumps(result))


if __name__ == '__main__':
    try:main()
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError):
        print('HA transaction refused or incomplete; reconcile protected state', file=sys.stderr)
        raise SystemExit(1)
