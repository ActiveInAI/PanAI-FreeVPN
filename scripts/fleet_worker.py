"""Single-host Xray update transaction. Run over the verified management SSH channel."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time


BINARY = Path('/usr/local/bin/xray')
CONFIG = Path('/usr/local/etc/xray/config.json')
NODES = {'akl': 'NZL-AKL-A1', 'lax': 'USA-LAX-A1', 'iad': 'USA-IAD-A1'}


def require(value):
    if not value:
        raise RuntimeError('validation failed')


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def command(*args, timeout=30):
    return subprocess.run(args, capture_output=True, timeout=timeout, check=True).stdout.strip()


def replace(path, data, mode):
    fd, tmp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            os.fchmod(fd, mode)
            stream.write(data)
            stream.flush()
            os.fsync(fd)
        os.replace(tmp, path)
        directory = os.open(path.parent, os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        Path(tmp).unlink(missing_ok=True)


class Node:
    def __init__(self, alias):
        self.alias = alias
        self.code = NODES[alias]
        self.root = Path('/var/lib/panai-' + alias + '-local')
        self.guard = Path('/usr/local/lib/panai-' + alias + '/startup_guard.py')
        self.base = self.root / 'baseline.json'
        self.pending = self.root / 'fleet-pending'
        require(os.getuid() == 0 and os.uname().machine == 'x86_64')
        for path in (self.root, self.base, self.guard, CONFIG, BINARY):
            require(path.resolve() == path and path.stat().st_uid == 0 and not path.stat().st_mode & 0o022)
        require(json.loads(self.base.read_bytes())['node'] == self.code)

    def inspect(self):
        baseline = json.loads(self.base.read_bytes())
        require(digest(CONFIG) == baseline['config_sha256'])
        require(digest(BINARY) == baseline['xray_binary_sha256'])
        command('/usr/bin/python3', '-IB', str(self.guard), 'offline-check')
        for service in ('xray', 'panai-development-exit'):
            command('systemctl', 'is-active', '--quiet', service)
        pid = int(command('systemctl', 'show', 'xray', '-p', 'MainPID', '--value'))
        require(pid > 0 and digest(Path('/proc') / str(pid) / 'exe') == digest(BINARY))
        ports = {}
        for ib in json.loads(CONFIG.read_bytes())['inbounds']:
            if ib.get('protocol') != 'vless':
                continue
            tag = ib['tag']
            count = json.loads(command(str(BINARY), 'api', 'inboundusercount',
                                       '-s=127.0.0.1:10085', '-tag=' + tag))['count']
            require(int(count) == len(ib['settings']['clients']))
            ports[tag] = int(count)
        require({'vless-in', 'vless-h3'} <= ports.keys())
        version = command(str(BINARY), 'version').split()[1].decode()
        require(re.fullmatch(r'\d+\.\d+\.\d+', version))
        return dict(node=self.code, version=version, users=ports, config=digest(CONFIG),
                    binary=digest(BINARY), guard=digest(self.guard), pending=self.pending.exists())

    def restart(self):
        command('systemctl', 'restart', 'xray', timeout=90)
        for _ in range(15):
            if subprocess.run(['systemctl', 'is-active', '--quiet', 'panai-development-exit'], timeout=4).returncode == 0:
                break
            time.sleep(1)
        return self.inspect()

    def rollback(self, folder):
        if not self.pending.exists():
            return {'phase': 'idle'}
        require(self.pending.read_text() == folder.name)
        before = json.loads((folder / 'before').read_bytes())
        require(digest(CONFIG) == before['config'] and digest(folder / 'old') == before['binary'])
        original = (folder / 'baseline').read_bytes()
        require(json.loads(original)['xray_binary_sha256'] == before['binary'])
        current = json.loads(self.base.read_bytes())
        current['xray_binary_sha256'] = before['binary']
        require(current == json.loads(original))
        replace(BINARY, (folder / 'old').read_bytes(), 0o755)
        replace(self.base, original, 0o600)
        restored = self.restart()
        require(restored['users'] == before['users'] and restored['binary'] == before['binary'])
        replace(folder / 'phase', b'rolled_back', 0o600)
        self.pending.unlink()
        return {'phase': 'rolled_back'}

    def start(self, folder, request):
        before = self.inspect()
        require(not before['pending'] and before == request['before'])
        candidate = folder / 'candidate'
        require(candidate.is_file() and not candidate.is_symlink() and digest(candidate) == request['sha'])
        require(shutil.disk_usage(self.root).free > 256 * 1024**2)
        replace(folder / 'old', BINARY.read_bytes(), 0o700)
        replace(folder / 'baseline', self.base.read_bytes(), 0o600)
        replace(folder / 'before', json.dumps(before).encode(), 0o600)
        replace(folder / 'worker.py', request['worker'].encode(), 0o600)
        require(digest(folder / 'old') == before['binary'])
        # A lost management connection leaves a bounded, independent rollback.
        command('systemd-run', '--unit=panai-revert-' + folder.name, '--on-active=240s',
                '--timer-property=AccuracySec=1s', '/usr/bin/python3', '-IB', str(folder / 'worker.py'),
                self.alias, 'rollback', folder.name)
        replace(self.pending, folder.name.encode(), 0o600)
        try:
            baseline = json.loads((folder / 'baseline').read_bytes())
            baseline['xray_binary_sha256'] = request['sha']
            replace(BINARY, candidate.read_bytes(), 0o755)
            require(digest(BINARY) == request['sha'])
            replace(self.base, json.dumps(baseline, sort_keys=True).encode(), 0o600)
            command('/usr/bin/python3', '-IB', str(self.guard), 'offline-check')
            after = self.restart()
            require(after['version'] == request['version'] and after['users'] == before['users'])
            require(after['config'] == before['config'])
            replace(folder / 'after', json.dumps(after).encode(), 0o600)
            return {'phase': 'testing'}
        except Exception:
            return self.rollback(folder)

    def execute(self, action, operation, request):
        require(re.fullmatch('[0-9a-f]{32}', operation))
        folder = self.root / operation
        if action == 'inspect':
            return self.inspect()
        if action == 'prepare':
            require(not self.pending.exists() and request['before'] == self.inspect())
            folder.mkdir(mode=0o700)
            return {'destination': str(folder / 'candidate')}
        require(folder.resolve() == folder and folder.stat().st_uid == 0 and not folder.stat().st_mode & 0o077)
        if action == 'start':
            require(not (folder / 'before').exists())
            return self.start(folder, request)
        if action == 'rollback':
            return self.rollback(folder)
        require(action == 'commit' and self.pending.read_text() == operation)
        require(self.inspect() == json.loads((folder / 'after').read_bytes()))
        replace(folder / 'phase', b'committed', 0o600)
        self.pending.unlink()
        return {'phase': 'committed'}


def main():
    os.umask(0o077)
    alias, action, operation = sys.argv[1:]
    node = Node(alias)
    request = {} if action == 'rollback' else json.load(sys.stdin)
    with (node.root / 'fleet.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        print(json.dumps(node.execute(action, operation, request)))


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        print(json.dumps({'failure': type(error).__name__}))
        sys.exit(1)
