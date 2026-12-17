"""Operator-side node registry and Xray release manager for the managed fleet."""
import argparse
import concurrent.futures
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
import uuid
import zipfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'src'))
sys.path.insert(0, str(HERE))
from tray_observation import balancer_route, probe_node_exit
from ops_inventory import NODES
from fleet_worker import NODES as CODES, replace, digest

ORDER = ('akl', 'lax', 'iad')
PORTS = {code: port for code, _, _, port in NODES}
ASSET = 'Xray-linux-64.zip'
REPOSITORY = 'XTLS/Xray-core'
CORE = '/usr/local/bin/xray'
API = '-s=127.0.0.1:10855'


def require(value, reason):
    if not value:
        raise RuntimeError(reason)


def version_key(version):
    require(re.fullmatch(r'[0-9]{1,4}\.[0-9]{1,3}\.[0-9]{1,3}', version), '版本格式错误')
    return tuple(map(int, version.split('.')))


def run(*args, stdin=None, timeout=60):
    result = subprocess.run(args, input=stdin, capture_output=True, timeout=timeout)
    require(result.returncode == 0, '命令失败，请核对原操作状态')
    return result.stdout


def save(path, value):
    replace(path, json.dumps(value, sort_keys=True).encode(), 0o600)


def load(path, default=None):
    return json.loads(path.read_bytes()) if path.exists() else default


def release_info():
    response = json.loads(run('gh', 'api', 'repos/' + REPOSITORY + '/releases/latest', timeout=30))
    require(not response['draft'] and not response['prerelease'], '需要正式版本')
    tag = response['tag_name']
    require(tag.startswith('v'), '上游标签格式不匹配')
    version_key(tag[1:])
    asset, = [item for item in response['assets'] if item['name'] == ASSET]
    require(re.fullmatch('sha256:[a-f0-9]{64}', asset.get('digest') or ''), '缺少上游摘要')
    require(0 < asset['size'] <= 100 * 1024**2, '归档大小异常')
    return dict(version=tag[1:], archive=asset['digest'][7:], size=asset['size'])


def download(root, info):
    version = info['version']
    version_key(version)
    directory = root / version
    directory.mkdir(mode=0o700, exist_ok=True)
    target = directory / 'xray'
    manifest = directory / 'release.json'
    previous = load(manifest)
    if previous:
        require(previous['archive'] == info['archive'], '同一版本的上游摘要发生变化')
        if target.is_file() and digest(target) == previous['sha']:
            return previous
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        archive = Path(tmp) / ASSET
        url = 'https://github.com/' + REPOSITORY + '/releases/download/v' + version + '/' + ASSET
        run('curl', '-q', '-fsSL', '--proto', '=https', '--proto-redir', '=https',
            '--max-filesize', str(info['size']), '--max-time', '150', '-o', str(archive), url, timeout=160)
        require(archive.stat().st_size == info['size'] and digest(archive) == info['archive'], '归档校验失败')
        with zipfile.ZipFile(archive) as package:
            entry, = [v for v in package.infolist() if v.filename == 'xray']
            require(0 < entry.file_size <= 150 * 1024**2, '文件大小异常')
            data = package.read(entry)
        require(data.startswith(b'\x7fELF'), '二进制格式异常')
        replace(target, data, 0o600)
        record = dict(info, sha=hashlib.sha256(data).hexdigest())
        save(manifest, record)
        return record


class Fleet:
    def __init__(self, root, inventory, ssh_config):
        self.root = root
        for path in (root, inventory, ssh_config):
            require(path.resolve() == path and path.stat().st_uid == os.getuid()
                    and not path.stat().st_mode & 0o077, '请检查私有目录和配置权限')
        self.addresses = load(inventory)
        self.options = ['-F', str(ssh_config), '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes',
                        '-o', 'UpdateHostKeys=no', '-o', 'ConnectTimeout=10', '-o', 'ConnectionAttempts=1']
        self.worker = (HERE / 'fleet_worker.py').read_text()
        self.transaction = uuid.uuid4().hex

    def event(self, phase, node=None, version=None):
        record = dict(timestamp=int(time.time()), actor=os.getuid(), operation=self.transaction,
                      phase=phase, node=node, version=version)
        with (self.root / 'events.jsonl').open('a') as handle:
            handle.write(json.dumps(record) + '\n')
            handle.flush()
            os.fsync(handle.fileno())

    def remote(self, alias, action, **request):
        require(alias in ORDER and action in ('inspect','prepare','start','commit','rollback'), '未知操作')
        if action == 'start':
            request['worker'] = self.worker
        script = ("import sys,io\nsys.stdin=io.StringIO(" + repr(json.dumps(request)) + ")\n" + self.worker)
        command = 'python3 -IB - ' + alias + ' ' + action + ' ' + self.transaction
        return json.loads(run('ssh', '-T', *self.options, 'vpnrepair-' + alias, command,
                              stdin=script.encode(), timeout=230 if action in ('start','rollback') else 55))

    def probe(self, alias, port=None):
        return probe_node_exit(dict(ip=self.addresses[alias], socks=port or PORTS[CODES[alias]])) is True

    def identity(self, alias, state):
        return dict(code=CODES[alias], guard=state['guard'], endpoint=hashlib.sha256(
            self.addresses[alias].encode()).hexdigest())

    def inspect(self, alias, register=False):
        state = self.remote(alias, 'inspect')
        require(state['node'] == CODES[alias] and not state['pending'], '节点身份或事务异常')
        require(self.probe(alias), '专用出口核验失败')
        path = self.root / (alias + '.json')
        identity = self.identity(alias, state)
        if register and not path.exists():
            save(path, identity)
            self.event('registered', alias)
        require(load(path) == identity, '尚未登记或身份发生变化')
        return state

    def check(self, register=False):
        def read(alias):
            try:
                row = self.inspect(alias, register)
                return dict(status='verified', version=row['version'], listeners=len(row['users']))
            except Exception as error:
                return dict(status='unknown', reason=str(error) if isinstance(error, RuntimeError) else type(error).__name__)
        with concurrent.futures.ThreadPoolExecutor(3) as pool:
            rows = dict(zip(ORDER, pool.map(read, ORDER)))
        status = dict(checked=int(time.time()), nodes=rows)
        save(self.root / 'status.json', status)
        return status

    def selection(self):
        output = run(CORE, 'api', 'bi', API, 'auto', timeout=10).decode()
        override, selected = balancer_route(output, {v:k for k,v in CODES.items()})
        require(selected and 'Selecting Override:' in output, '无法确定原始选路')
        return override

    def select(self, alias):
        run(CORE, 'api', 'bo', API, '-b=auto', CODES[alias] if alias else '-r', timeout=10)
        require(self.selection() == alias, '临时选路未确认')
        if alias:
            require(self.probe(alias, 10808), '自动入口未通过验证')

    def update_one(self, alias, before, info):
        binary = self.root / info['version'] / 'xray'
        require(digest(binary) == info['sha'], '候选文件摘要不一致')
        self.event('preparing', alias, info['version'])
        target = self.remote(alias, 'prepare', before=before)['destination']
        require(target == '/var/lib/panai-' + alias + '-local/' + self.transaction + '/candidate', '目标路径错误')
        run('scp', *self.options, str(binary), 'vpnrepair-' + alias + ':' + target, timeout=300)
        result = self.remote(alias, 'start', before=before, version=info['version'], sha=info['sha'])
        self.event(result['phase'], alias, info['version'])
        require(result['phase'] == 'testing', '节点已回滚')
        try:
            if not self.probe(alias):
                time.sleep(5)
                require(self.probe(alias), '更新后的真实出口不可用')
        except Exception:
            result = self.remote(alias, 'rollback')
            require(result['phase'] == 'rolled_back' and self.probe(alias), '回滚需要复核')
            self.event('rollback_verified', alias)
            raise
        receipt = self.remote(alias, 'commit')
        require(receipt['phase'] == 'committed', '提交结果待核实')
        self.event('committed', alias, info['version'])

    def apply(self, version):
        target = version_key(version)
        info = load(self.root / version / 'release.json')
        require(info and info['version'] == version, '请选择已校验下载的正式版本')
        before = {a:self.inspect(a) for a in ORDER}
        require(all(version_key(v['version']) <= target for v in before.values()), '禁止降级')
        require(all(v['version'] != version or v['binary'] == info['sha'] for v in before.values()),
                '相同版本的程序摘要不同')
        todo = [a for a in ORDER if before[a]['version'] != version]
        if not todo:
            self.event('already_current', version=version)
            return
        original = self.selection()
        try:
            for alias in todo:
                alternate = 'iad' if alias == 'lax' else 'lax'
                self.select(alternate)
                self.update_one(alias, before[alias], info)
        except Exception:
            self.event('halted_check_receipt', version=version)
            raise
        finally:
            self.select(original)


def scan(fleet):
    status = fleet.check()
    info = download(fleet.root, release_info())
    rows = status['nodes'].values()
    newer = any(n['status'] == 'verified' and version_key(n['version']) < version_key(info['version'])
                for n in rows)
    save(fleet.root / 'last-check.json', dict(checked=status['checked'], version=info['version'],
                                              update_available=newer))
    print(json.dumps(dict(status, downloaded=info['version'], update_available=newer),
                     ensure_ascii=False), flush=True)
    if newer and shutil.which('notify-send'):
        subprocess.run(['notify-send', 'PanAI-FreeVPN', '已下载 Xray ' + info['version'] +
                        '，请在节点与升级中心选择版本。'], capture_output=True, timeout=10)
    require(all(n['status'] == 'verified' for n in rows), '节点采集不完整，请核对节点状态')


def main():
    parser = argparse.ArgumentParser(description='节点管理与 Xray 升级中心')
    parser.add_argument('--inventory', required=True, type=Path)
    parser.add_argument('--ssh-config', required=True, type=Path)
    parser.add_argument('--state', type=Path, default=Path.home()/'.local/state/panai-fleet')
    parser.add_argument('action', choices=['register', 'check', 'dashboard', 'upgrade', 'status'])
    parser.add_argument('version', nargs='?')
    args = parser.parse_args()
    os.umask(0o077)
    args.state.mkdir(parents=True, exist_ok=True, mode=0o700)
    fleet = Fleet(args.state, args.inventory, args.ssh_config)
    if args.action == 'dashboard':
        from fleet_window import show
        return show(fleet.root, ORDER, CODES)
    with (fleet.root / 'controller.lock').open('a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if args.action == 'register':
                state = fleet.check(True)
                print(json.dumps(state, ensure_ascii=False))
                require(all(n['status'] == 'verified' for n in state['nodes'].values()), '存在未核验节点')
            elif args.action == 'status':
                print(json.dumps(load(fleet.root/'status.json'), ensure_ascii=False))
                print('已下载', *sorted(p.parent.name for p in fleet.root.glob('*/release.json')))
            elif args.action == 'upgrade':
                require(bool(args.version), '手动更新必须选择版本')
                version_key(args.version)
                fleet.event('approved', version=args.version)
                fleet.apply(args.version)
                state = fleet.check()
                print(json.dumps(state, ensure_ascii=False))
                require(all(n.get('version') == args.version for n in state['nodes'].values()), '请核对最终版本')
            else:
                scan(fleet)
        except BlockingIOError:
            print('已有任务正在运行')
            return 1
        except Exception as error:
            print('检查或操作中止', str(error) if isinstance(error, RuntimeError) else type(error).__name__, flush=True)
            return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
