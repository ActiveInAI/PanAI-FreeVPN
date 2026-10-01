from pathlib import Path
import os
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts/kuma-push-probes.sh'


class MonitorTests(unittest.TestCase):
    def exercise(self, scenario):
        with tempfile.TemporaryDirectory() as name:
            home = Path(name)
            (home / '.local/state').mkdir(parents=True)
            (home / '.config/archgpt').mkdir(parents=True)
            (home / '.config/archgpt/kuma-push.env').write_text('test-placeholder\tvpn|10848|192.0.2.1\tVPN test\n')
            bin_dir = home / 'bin'; bin_dir.mkdir()
            curl = bin_dir / 'curl'
            curl.write_text('''#!/bin/bash
if [[ "$*" == *--socks5-hostname* ]]; then
  if [[ "$TEST_SCENARIO" == mismatch ]]; then printf '192.0.2.99';
  elif [[ "$TEST_SCENARIO" == down ]]; then exit 28;
  elif [[ "$TEST_SCENARIO" == secondary && "$*" == *api.ipify.org* ]]; then exit 28;
  elif [[ "$TEST_SCENARIO" == https && "$*" != *generate_204* ]]; then exit 28;
  elif [[ "$*" == *generate_204* ]]; then printf '204';
  else printf '192.0.2.1'; fi
elif [[ "$*" == *--config* ]]; then
  input=$(cat)
  message=${input#*msg=}; printf '%s' "${message%%&*}" > "$HOME/push-message"
  if [[ "$input" == *status=down* ]]; then printf 'down\\n' >> "$HOME/push-status"; else printf 'up\\n' >> "$HOME/push-status"; fi
  printf '200'
else printf '200'; fi
''')
            curl.chmod(0o700)
            env = dict(os.environ, HOME=name, PATH=str(bin_dir) + ':' + os.environ['PATH'], TEST_SCENARIO=scenario)
            result = subprocess.run(['bash', str(SCRIPT)], env=env, capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn('test-placeholder', result.stdout + result.stderr)
            if scenario == 'https':
                self.assertEqual((home / 'push-message').read_text().strip(), 'HTTPS_OK_IP_CHECK_UNAVAILABLE')
            if scenario == 'mismatch':
                self.assertEqual((home / 'push-message').read_text().strip(), 'egress_ip_mismatch')
            return (home / 'push-status').read_text().strip(), result.stdout

    def test_success_pushes_egress_health(self):
        self.assertEqual(self.exercise('good')[0], 'up')

    def test_failed_egress_is_reported_instead_of_silent_missing_heartbeat(self):
        status, log = self.exercise('down')
        self.assertEqual(status, 'down')
        self.assertIn('check_rc=1', log)

    def test_primary_provider_failure_uses_independent_ip_confirmation(self):
        status, log = self.exercise('secondary')
        self.assertEqual(status, 'up')
        self.assertIn('provider=api.ipify.org rc=28', log)
        self.assertIn('provider=checkip.amazonaws.com rc=0', log)

    def test_working_https_does_not_claim_ip_verification(self):
        status, log = self.exercise('https')
        self.assertEqual(status, 'up')
        self.assertIn('check_rc=0', log)

    def test_returned_wrong_egress_ip_is_not_hidden_by_https_success(self):
        self.assertEqual(self.exercise('mismatch')[0], 'down')


if __name__ == '__main__':
    unittest.main()
