import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('domain_role', ROOT / 'scripts/panel-domain-role.py')
role = importlib.util.module_from_spec(spec)
spec.loader.exec_module(role)


class GuardTests(unittest.TestCase):
    def test_remote_marker_directory_or_broken_link_is_not_absent(self):
        with tempfile.TemporaryDirectory() as directory:
            fake = Path(directory) / 'ssh'
            args = Path(directory) / 'arguments'
            fake.write_text('#!/bin/sh\nprintf "%s\\n" "$@" > "$TASK_TEST_ARGS"\nexit 1\n')
            fake.chmod(0o700)
            env = dict(os.environ, PATH=directory + ':' + os.environ['PATH'],
                       TASK_TEST_ARGS=str(args))
            subprocess.run(['bash', str(ROOT / 'scripts/panel-startup-guard.sh')],
                           env=env, capture_output=True, timeout=3)
            state = Path(directory) / 'state';state.mkdir()
            command = args.read_text().splitlines()[-1].replace('/root/a1-standby', str(state))
            def status():
                return subprocess.run(['bash', '-c', command], timeout=3).returncode
            self.assertEqual(status(), 1)
            marker = state / 'ACTIVE';marker.mkdir()
            self.assertEqual(status(), 0)
            marker.rmdir();marker.symlink_to(state / 'missing')
            self.assertEqual(status(), 0)
            marker.unlink();state.rmdir()
            self.assertEqual(status(), 2)

    def invoke(self, result):
        with tempfile.TemporaryDirectory() as directory:
            fake = Path(directory) / 'ssh'
            fake.write_text('#!/bin/sh\nexit "$TASK_TEST_SSH_RC"\n')
            fake.chmod(0o700)
            env = dict(os.environ, PATH=directory + ':' + os.environ['PATH'], TASK_TEST_SSH_RC=str(result))
            return subprocess.run(['bash', str(ROOT / 'scripts/panel-startup-guard.sh')],
                                  env=env, capture_output=True, timeout=3).returncode

    def test_verified_absent_marker_allows_start(self):
        self.assertEqual(self.invoke(1), 0)

    def test_active_marker_fences_primary(self):
        self.assertEqual(self.invoke(0), 1)

    def test_authentication_or_transport_failure_fences_primary(self):
        self.assertEqual(self.invoke(255), 1)

    def test_other_remote_error_cannot_clear_fence(self):
        self.assertEqual(self.invoke(2), 1)


class RoleTests(unittest.TestCase):
    def test_local_route_strips_external_api_prefix(self):
        value = role.render({'domain': 'vpn.example.com', 'peer': '203.0.113.9'}, False)
        self.assertIn('http://127.0.0.1:9009', value)
        self.assertIn('$vpn_api_prefix { default "";', value)

    def test_peer_route_preserves_external_api_prefix(self):
        value = role.render({'domain': 'vpn.example.com', 'peer': '203.0.113.9'}, True)
        self.assertIn('https://203.0.113.9:443', value)
        self.assertIn('$vpn_api_prefix { default "/api/v2";', value)

    def test_invalid_peer_cannot_inject_nginx_directives(self):
        with self.assertRaises(ValueError):
            role.render({'domain': 'vpn.example.com', 'peer': '203.0.113.9; root /'}, True)

    def test_invalid_domain_cannot_inject_nginx_directives(self):
        with self.assertRaises(ValueError):
            role.render({'domain': 'vpn.example.com; root /', 'peer': '203.0.113.9'}, True)


if __name__ == '__main__':
    unittest.main()
