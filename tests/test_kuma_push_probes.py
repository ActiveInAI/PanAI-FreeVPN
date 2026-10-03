from pathlib import Path
import os
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts/kuma-push-probes.sh'


class MonitorTests(unittest.TestCase):
    def test_canonical_sink_bypasses_dns_without_changing_custom_url(self):
        for url, expected in [('https://status.in.arch-gpt.com',True),('https://example.invalid',False)]:
            with self.subTest(url=url), tempfile.TemporaryDirectory() as name:
                home=Path(name); (home/'.local/state').mkdir(parents=True); (home/'.config/archgpt').mkdir(parents=True)
                (home/'.config/archgpt/kuma-push.env').write_text('test-placeholder\thttps://example.invalid/\tDelivery test\n')
                bin_dir=home/'bin'; bin_dir.mkdir(); curl=bin_dir/'curl'
                curl.write_text('''#!/bin/bash
if [[ "$*" == *--config* ]]; then
 cat >/dev/null
 if [[ "$*" == *"--resolve status.in.arch-gpt.com:443:10.200.0.24"* ]]; then echo fixed > "$HOME/route"; else echo dns > "$HOME/route"; fi
fi
printf '200 0.01 0.02 0.03 0.001 0.02 1'
'''); curl.chmod(0o700)
                env=dict(os.environ,HOME=name,PATH=str(bin_dir)+':'+os.environ['PATH'],KUMA_URL=url,KUMA_PUSH_TRANSPORT='https')
                env.pop('KUMA_RESOLVE_ENTRY',None)
                result=subprocess.run(['bash',str(SCRIPT)],env=env,capture_output=True,text=True,timeout=10)
                self.assertEqual(result.returncode,0)
                self.assertEqual((home/'route').read_text().strip(),'fixed' if expected else 'dns')

    def test_https_retry_only_before_any_connection_or_request(self):
        for scenario, expected_attempts, expected_rc in [('recovered',2,0),('persistent',2,1),('sent',1,1),('tls',1,1)]:
            with self.subTest(scenario=scenario), tempfile.TemporaryDirectory() as name:
                home=Path(name); (home/'.local/state').mkdir(parents=True); (home/'.config/archgpt').mkdir(parents=True)
                (home/'.config/archgpt/kuma-push.env').write_text('test-placeholder\thttps://example.invalid/\tDelivery test\n')
                bin_dir=home/'bin'; bin_dir.mkdir(); curl=bin_dir/'curl'
                curl.write_text('''#!/bin/bash
if [[ "$*" != *--config* ]]; then printf 200; exit; fi
cat >/dev/null
n=$(cat "$HOME/push-count" 2>/dev/null || echo 0); n=$((n+1)); echo "$n" > "$HOME/push-count"
if [ "$TEST_SCENARIO" = recovered ] && [ "$n" = 2 ]; then printf '200 0.01 0.02 0.03 0.001 0.02 1'; exit; fi
if [ "$TEST_SCENARIO" = sent ]; then printf '000 0.01 0.02 8.0 0.001 0.02 1'; exit 28; fi
if [ "$TEST_SCENARIO" = tls ]; then printf '000 0.01 0 0.02 0.001 0 1'; exit 60; fi
printf '000 0.000000 0.000000 4.001 0.001 0.000000 0'; exit 28
'''); curl.chmod(0o700)
                env=dict(os.environ, HOME=name, PATH=str(bin_dir)+':'+os.environ['PATH'], TEST_SCENARIO=scenario, KUMA_PUSH_TRANSPORT='https')
                result=subprocess.run(['bash',str(SCRIPT)],env=env,capture_output=True,text=True,timeout=10)
                self.assertEqual(int((home/'push-count').read_text()),expected_attempts)
                self.assertEqual(result.returncode,expected_rc)
                self.assertNotIn('test-placeholder',result.stdout+result.stderr)

    def exercise_delivery(self, scenario):
        with tempfile.TemporaryDirectory() as name:
            home=Path(name);(home/'.local/state').mkdir(parents=True);(home/'.config/archgpt').mkdir(parents=True)
            (home/'.config/archgpt/kuma-push.env').write_text('test-placeholder\thttps://example.invalid/\tDelivery test\n')
            bin_dir=home/'bin';bin_dir.mkdir()
            curl=bin_dir/'curl';curl.write_text('#!/bin/bash\nprintf 200\n');curl.chmod(0o700)
            ssh=bin_dir/'ssh';ssh.write_text('''#!/bin/bash
if [[ "$*" == *test-placeholder* ]]; then echo TOKEN_ARGUMENT_LEAK >&2; exit 3; fi
cat > "$HOME/delivered"
echo attempted >> "$HOME/ssh-count"
if [ "$TEST_SCENARIO" = uncertain ]; then exit 124; fi
printf 200
''');ssh.chmod(0o700)
            result=subprocess.run(['bash',str(SCRIPT)],env=dict(os.environ,HOME=name,PATH=str(bin_dir)+':'+os.environ['PATH'],KUMA_PUSH_TRANSPORT='ssh',TEST_SCENARIO=scenario),capture_output=True,text=True,timeout=10)
            self.assertNotIn('test-placeholder',result.stdout+result.stderr)
            self.assertNotIn('TOKEN_ARGUMENT_LEAK',result.stdout+result.stderr)
            self.assertEqual(len((home/'ssh-count').read_text().splitlines()),1)
            self.assertIn('test-placeholder\nup\n',(home/'delivered').read_text())
            return result

    def exercise_wg(self, scenario, vps='93.179.112.188'):
        with tempfile.TemporaryDirectory() as name:
            home=Path(name)
            (home/'.local/state').mkdir(parents=True)
            (home/'.config/archgpt').mkdir(parents=True)
            (home/'.config/archgpt/kuma-push.env').write_text(f'test-placeholder\twgssh|{vps}\tWG test\n')
            bin_dir=home/'bin';bin_dir.mkdir()
            ssh=bin_dir/'ssh'
            ssh.write_text('''#!/bin/bash
n=$(cat "$HOME/attempts" 2>/dev/null || echo 0); n=$((n+1)); echo "$n" > "$HOME/attempts"
if [[ "$TEST_SCENARIO" == auth ]]; then echo 'Permission denied (publickey)' >&2; exit 255; fi
if [[ "$TEST_SCENARIO" == timeout || ( "$TEST_SCENARIO" == recovered && "$n" == 1 ) ]]; then exit 124; fi
if [[ "$TEST_SCENARIO" == invalid ]]; then exit 0; fi
age=10; if [[ "$TEST_SCENARIO" == stale ]]; then age=200; fi
if [[ "$TEST_SCENARIO" == future ]]; then age=-100; fi
printf 'wg-s1 fake-public-key %s\\n' "$(( $(date +%s)-age ))"
''');ssh.chmod(0o700)
            curl=bin_dir/'curl'
            curl.write_text('''#!/bin/bash
if [[ "$*" == *--config* ]]; then
 input=$(cat); printf '%s' "$input" > "$HOME/push-input"
 if [[ "$input" == *status=down* ]]; then printf down > "$HOME/push-status"; else printf up > "$HOME/push-status"; fi
fi
printf 200
''');curl.chmod(0o700)
            result=subprocess.run(['bash',str(SCRIPT)],env=dict(os.environ,HOME=name,PATH=str(bin_dir)+':'+os.environ['PATH'],TEST_SCENARIO=scenario),capture_output=True,text=True,timeout=10)
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertNotIn('fake-public-key',result.stdout+result.stderr)
            self.assertNotIn('test-placeholder',result.stdout+result.stderr)
            return ((home/'push-status').read_text(),int((home/'attempts').read_text()),(home/'push-input').read_text(),result.stdout)

    def exercise_api(self, scenario, script=SCRIPT):
        with tempfile.TemporaryDirectory() as name:
            home = Path(name)
            (home / '.local/state').mkdir(parents=True)
            (home / '.config/archgpt').mkdir(parents=True)
            (home / '.config/archgpt/kuma-push.env').write_text(
                'test-placeholder\tresolvekw|api.arch-gpt.com|192.0.2.1|https://api.arch-gpt.com/healthz|ok\tAPI test\n')
            bin_dir = home / 'bin'; bin_dir.mkdir()
            curl = bin_dir / 'curl'
            curl.write_text('''#!/bin/bash
if [[ "$*" == *--config* ]]; then
  input=$(cat)
  if [[ "$input" == *status=down* ]]; then printf down > "$HOME/push-status"; else printf up > "$HOME/push-status"; fi
  printf 200
elif [[ "$*" == *"--resolve api.arch-gpt.com:"* ]]; then
  n=$(cat "$HOME/attempts" 2>/dev/null || echo 0); n=$((n+1)); echo "$n" > "$HOME/attempts"
  output=''; while [ "$#" -gt 0 ]; do
    if [ "$1" = -o ]; then output=$2; shift; fi; shift
  done
  code=200; rc=0; body='{"status":"ok"}'
  if [[ "$TEST_SCENARIO" == down || ( "$TEST_SCENARIO" == recovered && "$n" == 1 ) ]]; then code=000; rc=28; body=''; fi
  if [[ "$TEST_SCENARIO" == bad_http ]]; then code=500; fi
  if [[ "$TEST_SCENARIO" == auth ]]; then code=403; fi
  if [[ "$TEST_SCENARIO" == cert ]]; then code=000; rc=60; body=''; fi
  if [[ "$TEST_SCENARIO" == keyword ]]; then body='unhealthy'; fi
  if [[ "$TEST_SCENARIO" == wrong_status ]]; then body='{"status":"not_ok"}'; fi
  if [ -n "$output" ]; then printf '%s' "$body" > "$output"; printf '%s 0.01 0.02 0.03' "$code"; else printf '%s' "$body"; fi
  exit "$rc"
else printf 200; fi
''')
            curl.chmod(0o700)
            env = dict(os.environ, HOME=name, PATH=str(bin_dir)+':'+os.environ['PATH'], TEST_SCENARIO=scenario)
            result = subprocess.run(['bash', str(script)], env=env, capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn('test-placeholder', result.stdout+result.stderr)
            status = (home/'push-status').read_text() if (home/'push-status').exists() else 'missing'
            return status, int((home/'attempts').read_text()), result.stdout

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

    def test_api_transient_timeout_has_one_bounded_recheck(self):
        status, attempts, log = self.exercise_api('recovered')
        self.assertEqual((status, attempts), ('up', 2))
        self.assertIn('attempt=1 curl_rc=28 http=000', log)
        self.assertIn('attempt=2 curl_rc=0 http=200', log)

    def test_api_confirmed_failure_is_explicitly_reported(self):
        status, attempts, log = self.exercise_api('down')
        self.assertEqual((status, attempts), ('down', 2))
        self.assertIn('push_http=200', log)

    def test_api_http_error_cannot_pass_just_because_body_contains_ok(self):
        self.assertEqual(self.exercise_api('bad_http')[:2], ('down', 1))

    def test_api_auth_and_certificate_failures_are_not_retried(self):
        for scenario in ['auth','cert']:
            with self.subTest(scenario=scenario):
                self.assertEqual(self.exercise_api(scenario)[:2], ('down', 1))

    def test_api_keyword_failure_is_not_retried(self):
        self.assertEqual(self.exercise_api('keyword')[:2], ('down', 1))

    def test_api_json_status_is_checked_exactly(self):
        self.assertEqual(self.exercise_api('wrong_status')[:2], ('down', 1))

    def test_wg_fresh_handshake_is_reported(self):
        status,attempts,_,log=self.exercise_wg('fresh')
        self.assertEqual((status,attempts),('up',1))
        self.assertIn('handshake_age=',log)

    def test_iad_future_handshake_cannot_claim_health(self):
        status,attempts,_,log=self.exercise_wg('future','45.11.230.84')
        self.assertEqual((status,attempts),('down',1))
        self.assertIn('handshake_age=-100',log)

    def test_iad_auth_error_is_diagnosed_without_retry(self):
        status,attempts,payload,_=self.exercise_wg('auth','45.11.230.84')
        self.assertEqual((status,attempts),('down',1))
        self.assertIn('wg_observer_auth_failed',payload)

    def test_wg_ssh_timeout_rechecks_once(self):
        self.assertEqual(self.exercise_wg('recovered')[:2],('up',2))

    def test_wg_transport_failure_has_explicit_observer_status(self):
        status,attempts,payload,_=self.exercise_wg('timeout')
        self.assertEqual((status,attempts),('down',2))
        self.assertIn('msg=wg_observer_transport_failed',payload)

    def test_wg_auth_failure_is_not_retried(self):
        status,attempts,payload,_=self.exercise_wg('auth')
        self.assertEqual((status,attempts),('down',1))
        self.assertIn('msg=wg_observer_auth_failed',payload)

    def test_wg_stale_or_invalid_data_is_not_retried(self):
        for scenario,reason in [('stale','wg_handshake_stale'),('invalid','wg_observer_invalid_peer_data')]:
            with self.subTest(scenario=scenario):
                status,attempts,payload,_=self.exercise_wg(scenario)
                self.assertEqual((status,attempts),('down',1))
                self.assertIn('msg='+reason,payload)

    def test_ssh_delivery_uses_stdin_and_reports_success(self):
        result=self.exercise_delivery('success')
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertIn('push_transport=ssh push_rc=0 push_http=200',result.stdout)

    def test_uncertain_delivery_is_not_replayed_or_marked_healthy(self):
        result=self.exercise_delivery('uncertain')
        self.assertEqual(result.returncode,1)
        self.assertIn('push_delivery_unconfirmed',result.stdout)
        self.assertIn('no automatic replay',result.stdout)


if __name__ == '__main__':
    unittest.main()
