from pathlib import Path
import os
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts/kuma-push-probes.sh'


class MonitorTests(unittest.TestCase):
    def exercise(self, fail):
        with tempfile.TemporaryDirectory() as name:
            home = Path(name)
            (home / '.local/state').mkdir(parents=True)
            (home / '.config/archgpt').mkdir(parents=True)
            (home / '.config/archgpt/kuma-push.env').write_text('test-placeholder\tvpn|10848|192.0.2.1\tVPN test\n')
            bin_dir = home / 'bin'; bin_dir.mkdir()
            curl = bin_dir / 'curl'
            curl.write_text('''#!/bin/bash
if [[ "$*" == *--socks5-hostname* ]]; then
  if [[ "$TEST_FAIL" == 1 ]]; then printf '192.0.2.99'; else printf '192.0.2.1'; fi
elif [[ "$*" == *--config* ]]; then
  input=$(cat)
  if [[ "$input" == *status=down* ]]; then printf 'down\\n' >> "$HOME/push-status"; else printf 'up\\n' >> "$HOME/push-status"; fi
  printf '200'
else printf '200'; fi
''')
            curl.chmod(0o700)
            env = dict(os.environ, HOME=name, PATH=str(bin_dir) + ':' + os.environ['PATH'], TEST_FAIL=str(fail))
            result = subprocess.run(['bash', str(SCRIPT)], env=env, capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn('test-placeholder', result.stdout + result.stderr)
            return (home / 'push-status').read_text().strip(), result.stdout

    def test_success_pushes_egress_health(self):
        self.assertEqual(self.exercise(0)[0], 'up')

    def test_failed_egress_is_reported_instead_of_silent_missing_heartbeat(self):
        status, log = self.exercise(1)
        self.assertEqual(status, 'down')
        self.assertIn('check_rc=1', log)


if __name__ == '__main__':
    unittest.main()
