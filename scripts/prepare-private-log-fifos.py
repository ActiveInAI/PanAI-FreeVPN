#!/usr/bin/env python3
"""Prepare stopped log FIFO metadata for systemd 255. Never read pipe data."""
import os
import pwd
import grp
import signal
import stat
import subprocess
from pathlib import Path

PATHS = tuple(Path('/var/log') / service / name
              for service in ('xray', 'nginx') for name in ('access.log', 'error.log'))
UNITS = ('xray.service', 'nginx.service', 'panai-private-logs.service')


def require_stopped():
    for unit in UNITS:
        r = subprocess.run(['systemctl', 'show', unit, '-p', 'MainPID', '-p', 'ActiveState'],
                           capture_output=True, text=True, check=True, timeout=3)
        values = dict(line.split('=', 1) for line in r.stdout.splitlines() if '=' in line)
        if values.get('MainPID') != '0' or values.get('ActiveState') not in ('inactive', 'failed'):
            raise RuntimeError('log consumer is not stopped')


def require_unheld(identities):
    for process in Path('/proc').iterdir():
        if not process.name.isdecimal() or int(process.name) == os.getpid():
            continue
        try:
            for entry in (process / 'fd').iterdir():
                try:
                    info = entry.stat()
                except FileNotFoundError:
                    continue
                if (info.st_dev, info.st_ino) in identities:
                    raise RuntimeError('log FIFO is still held by another process')
        except FileNotFoundError:
            continue


def normalize(paths=PATHS, owner=0, group=0, stopped=require_stopped, unheld=require_unheld):
    stopped()
    opened = []
    before = []
    try:
        for path in paths:
            for parent in (path.parent, *path.parent.parents):
                info = parent.lstat()
                if not stat.S_ISDIR(info.st_mode) or info.st_uid not in (0, owner) or info.st_mode & 0o022:
                    raise RuntimeError('untrusted FIFO parent')
            fd = os.open(path, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
            opened.append(fd)
            info = os.fstat(fd)
            if not stat.S_ISFIFO(info.st_mode) or info.st_nlink != 1:
                raise RuntimeError('expected a single-link FIFO')
            allowed_owners = {owner}
            if owner == 0:
                allowed_owners.add(pwd.getpwnam('nginx').pw_uid)
            if (info.st_uid not in allowed_owners or
                    info.st_gid not in (group, grp.getgrnam('nogroup').gr_gid) or
                    stat.S_IMODE(info.st_mode) != 0o620):
                raise RuntimeError('unexpected FIFO metadata')
            before.append(info)
        unheld({(s.st_dev, s.st_ino) for s in before})
        stopped()
        for path, fd, info in zip(paths, opened, before):
            current = path.lstat()
            if (current.st_dev, current.st_ino) != (info.st_dev, info.st_ino):
                raise RuntimeError('FIFO identity changed')
            # O_PATH never creates a reader. /proc/self/fd pins that inode for metadata operations.
            descriptor = '/proc/self/fd/' + str(fd)
            os.chown(descriptor, owner, group)
            os.chmod(descriptor, 0o620)
            current = os.fstat(fd)
            if (current.st_uid, current.st_gid, stat.S_IMODE(current.st_mode)) != (owner, group, 0o620):
                raise RuntimeError('FIFO metadata did not converge')
    finally:
        for fd in opened:
            os.close(fd)


if __name__ == '__main__':
    signal.alarm(20)
    if os.geteuid() != 0:
        raise SystemExit('root startup required')
    try:
        normalize()
    except Exception:
        raise SystemExit('FIFO preparation refused; inspect consumer state and path metadata')
