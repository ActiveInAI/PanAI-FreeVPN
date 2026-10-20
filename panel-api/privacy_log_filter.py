#!/usr/bin/env python3
"""Filter named-pipe log records in memory; only public records reach disk."""
import argparse
import json
import os
from pathlib import Path
import re
import selectors
import socket
import stat
import time
import base64
import errno
from urllib.parse import unquote_to_bytes


class Policy:
    def __init__(self, path):
        self.path = Path(path)
        self.signature = None
        self.refresh()

    def refresh(self):
        st = self.path.stat()
        if st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) & 0o077:
            raise RuntimeError('policy ownership or permissions invalid')
        data = json.loads(self.path.read_text())
        node = Path(data['xray_config']) if data.get('xray_config') else None
        node_stat = node.stat() if node else None
        signature = (st.st_mtime_ns, st.st_size,
                     node_stat.st_mtime_ns if node else None,
                     node_stat.st_size if node else None)
        if signature == self.signature:
            return
        aliases = [x.encode() for x in data['aliases'] if x]
        self.groups = tuple(x.encode() for x in data['groups'])
        if node:
            config = json.loads(node.read_text())
            for inbound in config.get('inbounds', []):
                for client in inbound.get('settings', {}).get('clients', []):
                    if str(client.get('email', '')).encode().startswith(self.groups):
                        aliases.extend(str(client[key]).encode() for key in ('id', 'email') if client.get(key))
        if not aliases:
            raise RuntimeError('empty privacy identity policy')
        self.identities = re.compile(rb'(?<![A-Za-z0-9_-])(?:' + b'|'.join(re.escape(x) for x in aliases) + rb')(?![A-Za-z0-9_-])')
        self.streams = data['streams']
        self.sub_dir = Path(data['sub_dir']) if data.get('sub_dir') else None
        self.signature = signature

    def private_uri(self, uri):
        self.refresh()
        uri = unquote_to_bytes(uri)
        if self.identities.search(uri):
            return True
        if not self.sub_dir:
            return False
        match = re.fullmatch(rb'/([A-Za-z0-9_-]{4,128})(\.json)?(?:\?[^ ]*)?', uri)
        if not match:
            return False
        path = self.sub_dir / (match.group(1) + (match.group(2) or b'')).decode()
        if not path.is_file() or path.is_symlink():
            return False
        if path.stat().st_size > 4 * 1024 * 1024:
            return True  # Unclassifiable oversized subscription: no record.
        value = path.read_bytes()
        if self.identities.search(value):
            return True
        try:
            value = base64.b64decode(b''.join(value.split()), validate=True)
        except ValueError:
            return False
        return bool(self.identities.search(value))

    def private(self, line, kind='generic'):
        self.refresh()
        if kind == 'nginx_access':
            request = re.search(rb'"(?:GET|HEAD|POST|PUT|PATCH|DELETE) (\S+) HTTP/', line)
            return bool(request and self.private_uri(request.group(1)))
        if kind == 'nginx_error':
            request = re.search(rb'request: "(?:GET|HEAD|POST|PUT|PATCH|DELETE) (\S+) HTTP/', line)
            if request:
                return self.private_uri(request.group(1))
        email = re.search(rb'\bemail:\s*(\S+)', line)
        return bool(self.identities.search(line) or
                    (email and email.group(1).startswith(self.groups)))


def notify(message):
    address = os.environ.get('NOTIFY_SOCKET')
    if not address:
        return
    if address.startswith('@'):
        address = '\0' + address[1:]
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as connection:
        connection.connect(address)
        connection.sendall(message.encode())


def run(path):
    policy = Policy(path)
    selector = selectors.DefaultSelector()
    streams = []
    try:
        for config in policy.streams:
            pipe, sink = Path(config['pipe']), Path(config['sink'])
            if not stat.S_ISFIFO(pipe.stat().st_mode):
                raise RuntimeError('input is not a named pipe')
            fd = os.open(pipe, os.O_RDWR | os.O_NONBLOCK | os.O_NOFOLLOW)
            state = {'sink': sink, 'buffer': bytearray(), 'kind': config.get('kind', 'generic')}
            selector.register(fd, selectors.EVENT_READ, state)
            streams.append(fd)
        notify('READY=1')
        refreshed = time.monotonic()
        while True:
            for key, _ in selector.select(timeout=1):
                state = key.data
                try:
                    chunk = os.read(key.fd, 65536)
                except BlockingIOError as error:
                    if error.errno not in (errno.EAGAIN, errno.EWOULDBLOCK):
                        raise
                    continue
                if not chunk:
                    continue
                state['buffer'].extend(chunk)
                if len(state['buffer']) > 1024 * 1024:
                    raise RuntimeError('log record exceeds safe bound')
                end = state['buffer'].rfind(b'\n')
                if end < 0:
                    continue
                batch = bytes(state['buffer'][:end + 1])
                del state['buffer'][:end + 1]
                kept = b''.join(line for line in batch.splitlines(keepends=True)
                                if not policy.private(line, state['kind']))
                if kept:
                    # Open per batch: rotation never leaves an orphaned output fd.
                    out = os.open(state['sink'], os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
                    try:
                        view = memoryview(kept)
                        while view:
                            count = os.write(out, view)
                            view = view[count:]
                    finally:
                        os.close(out)
            if time.monotonic() - refreshed >= 2:
                policy.refresh()
                notify('WATCHDOG=1')
                refreshed = time.monotonic()
    finally:
        selector.close()
        for fd in streams:
            os.close(fd)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--policy', required=True)
    args = parser.parse_args()
    try:
        run(args.policy)
    except Exception:
        # Log no identities, lines, credentials, or configuration values.
        raise SystemExit('privacy log filter failed closed')
