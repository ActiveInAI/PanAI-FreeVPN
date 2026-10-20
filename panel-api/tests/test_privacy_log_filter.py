import importlib.util
import errno
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / 'privacy_log_filter.py'
spec = importlib.util.spec_from_file_location('privacy_log_filter', SCRIPT)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class PrivacyFilterTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.base = Path(self.directory.name)
        self.pipe = self.base / 'input'
        self.output = self.base / 'public.log'
        os.mkfifo(self.pipe, 0o600)
        self.policy = self.base / 'policy.json'
        self.policy.write_text(json.dumps({'aliases': ['private-user', 'private-sub'],
            'groups': ['CTO专用', '首席专用'],
            'streams': [{'pipe': str(self.pipe), 'sink': str(self.output)}]}))
        self.policy.chmod(0o600)

    def test_identity_and_future_group_detection_preserves_ordinary_lines(self):
        policy = module.Policy(self.policy)
        for line in ['email: private-user\n', 'GET /private-sub.json HTTP/1.1\n',
                     'email: CTO专用-123\n', 'email: 首席专用-002\n']:
            self.assertTrue(policy.private(line.encode()))
        for line in ['email: ordinary\n', 'GET /ordinary-sub HTTP/1.1\n',
                     'GET /private-sub-suffix HTTP/1.1\n']:
            self.assertFalse(policy.private(line.encode()))

    def test_unsafe_policy_permissions_fail_closed(self):
        self.policy.chmod(0o644)
        with self.assertRaises(RuntimeError):
            module.Policy(self.policy)

    def test_nginx_uses_request_identity_not_spoofed_user_agent(self):
        policy = module.Policy(self.policy)
        ordinary = '"GET /ordinary-sub HTTP/1.1" 200 1 "-" "email: CTO专用-001 private-user"'.encode()
        private = b'"GET /private-sub.json HTTP/1.1" 200 1 "-" "ordinary-client"'
        self.assertFalse(policy.private(ordinary, 'nginx_access'))
        self.assertTrue(policy.private(private, 'nginx_access'))

    def test_competing_reader_does_not_terminate_filter_or_leak_private_records(self):
        consumer = os.open(self.pipe, os.O_RDONLY | os.O_NONBLOCK)
        writer = os.open(self.pipe, os.O_WRONLY | os.O_NONBLOCK)
        self.addCleanup(os.close, consumer)
        self.addCleanup(os.close, writer)
        original = module.selectors.DefaultSelector
        case = self

        class CompetingSelector:
            def __init__(self):
                self.selector = original()
                self.calls = 0

            def register(self, *args):
                return self.selector.register(*args)

            def select(self, timeout):
                self.calls += 1
                if self.calls == 3:
                    raise StopIteration
                data = (b'consumed by competitor\n' if self.calls == 1 else
                        b'private email: private-user\npublic email: ordinary\n')
                os.write(writer, data)
                ready = self.selector.select(timeout=.5)
                case.assertTrue(ready)
                if self.calls == 1:
                    case.assertEqual(os.read(consumer, 65536), data)
                return ready

            def close(self):
                self.selector.close()

        with patch.object(module.selectors, 'DefaultSelector', CompetingSelector):
            with self.assertRaises(StopIteration):
                module.run(self.policy)
        self.assertEqual(self.output.read_bytes(), b'public email: ordinary\n')

    def test_unexpected_io_errors_still_fail_closed(self):
        writer = os.open(self.pipe, os.O_RDWR | os.O_NONBLOCK)
        self.addCleanup(os.close, writer)
        os.write(writer, b'synthetic record\n')
        with patch.object(module.os, 'read', side_effect=OSError(errno.EIO, 'synthetic failure')):
            with self.assertRaises(OSError) as raised:
                module.run(self.policy)
        self.assertEqual(raised.exception.errno, errno.EIO)
        self.assertFalse(self.output.exists())

    def test_pipe_burst_rotation_and_reader_restart(self):
        def start():
            process = subprocess.Popen([sys.executable, str(SCRIPT), '--policy', str(self.policy)],
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            self.addCleanup(lambda: process.poll() is None and process.kill())
            end = time.monotonic() + 3
            while time.monotonic() < end:
                try:
                    fd = os.open(self.pipe, os.O_WRONLY | os.O_NONBLOCK)
                    os.set_blocking(fd, True)
                    return process, fd
                except OSError:
                    time.sleep(.01)
            self.fail('reader startup deadline')
        process, fd = start()
        expected = b'public email: ordinary\n' * 10000
        data = b'private email: private-user\npublic email: ordinary\n' * 10000
        view = memoryview(data)
        while view:
            count = os.write(fd, view[:8192])
            view = view[count:]
        os.close(fd)
        end = time.monotonic() + 5
        while time.monotonic() < end:
            if self.output.exists() and self.output.stat().st_size == len(expected):
                break
            time.sleep(.01)
        self.assertEqual(self.output.read_bytes(), expected)
        self.output.rename(self.base / 'rotated.log')
        fd = os.open(self.pipe, os.O_WRONLY)
        os.write(fd, b'after rotation email: ordinary\n')
        os.close(fd)
        end = time.monotonic() + 2
        while not self.output.exists() and time.monotonic() < end:
            time.sleep(.01)
        self.assertEqual(self.output.read_bytes(), b'after rotation email: ordinary\n')
        process.kill(); process.wait(timeout=2)
        process, fd = start()
        os.write(fd, b'restarted email: ordinary\n')
        os.close(fd)
        end = time.monotonic() + 2
        while time.monotonic() < end and b'restarted' not in self.output.read_bytes():
            time.sleep(.01)
        self.assertIn(b'restarted email: ordinary\n', self.output.read_bytes())
        process.kill(); process.wait(timeout=2)
