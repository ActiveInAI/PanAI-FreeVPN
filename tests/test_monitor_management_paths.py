from pathlib import Path
import os
import subprocess
import tempfile
import time
import unittest

SCRIPT=Path(__file__).parents[1]/'scripts/kuma-push-probes.sh'
TOKEN='fixture-placeholder'

class ManagementPaths(unittest.TestCase):
    def exercise(self,check,scenario='good',samples=None):
        with tempfile.TemporaryDirectory() as name:
            home=Path(name);(home/'.config/archgpt').mkdir(parents=True);state=home/'.local/state/archgpt-kuma-push';state.mkdir(parents=True)
            (home/'.config/archgpt/kuma-push.env').write_text(TOKEN+'\t'+check+'\tFixture\n')
            if samples:
                (state/('relaylog-'+TOKEN)).write_text(''.join(f'{int(time.time())-age} {count}\n' for age,count in samples))
            bins=home/'bin';bins.mkdir()
            ssh=bins/'ssh';ssh.write_text('''#!/bin/bash
printf '%s\\n' "$*" > "$HOME/ssh-args"
if [ "$SCENARIO" = auth ]; then echo 'Permission denied (publickey)' >&2; exit 255; fi
if [ "$SCENARIO" = transport ]; then echo 'Connection timed out' >&2; exit 255; fi
if [ "$SCENARIO" = missing ]; then exit 1; fi
if [ "$SCENARIO" = invalid ]; then printf invalid; exit; fi
if [[ "$*" == *latest-handshakes* ]]; then printf 'wg-s1 private-fixture %s\\n' "$(( $(date +%s)-10 ))";
elif [ "$SCENARIO" = exceeded ]; then printf 7;
elif [ "$SCENARIO" = rotation ]; then printf 3;
else printf 0; fi
''');ssh.chmod(0o700)
            curl=bins/'curl';curl.write_text('''#!/bin/bash
if [[ "$*" == *--config* ]]; then cat > "$HOME/push"; printf '200 0.1 0.1 0.1 0 0.1 1'; exit; fi
if [[ "$*" == *--resolve* && "$*" != *status.in.arch-gpt.com* ]]; then
 printf '%s\\n' "$*" > "$HOME/curl-args"
 output=''; while [ "$#" -gt 0 ]; do if [ "$1" = -o ]; then output=$2; shift; fi; shift; done
 if [ -n "$output" ]; then printf '筑智 Arch-GPT {"success":true}' > "$output"; fi
 if [ "$SCENARIO" = timeout ]; then printf '000 0 0 10'; exit 28; fi
 if [ "$SCENARIO" = bad_http ]; then printf '500 .1 .2 .3'; else printf '200 .1 .2 .3'; fi
else printf 200; fi
''');curl.chmod(0o700)
            result=subprocess.run(['bash',str(SCRIPT)],env=dict(os.environ,HOME=name,PATH=str(bins)+':'+os.environ['PATH'],SCENARIO=scenario,KUMA_PUSH_TRANSPORT='https'),capture_output=True,text=True,timeout=10)
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertNotIn(TOKEN,result.stdout+result.stderr)
            return {key:(home/key).read_text() if (home/key).exists() else '' for key in ('push','ssh-args','curl-args')}|{'log':result.stdout,'samples':(state/('relaylog-'+TOKEN)).read_text() if (state/('relaylog-'+TOKEN)).exists() else ''}

    def test_iad_management_hops_are_strict_and_lax_is_direct(self):
        iad=self.exercise('wgssh|45.11.230.84');args=iad['ssh-args']
        self.assertIn('ProxyCommand=ssh',args);self.assertIn('root@93.179.112.188',args);self.assertIn('root@45.11.230.84',args)
        self.assertEqual(args.count('StrictHostKeyChecking=yes'),2);self.assertIn('status=up',iad['push'])
        lax=self.exercise('wgssh|93.179.112.188');self.assertNotIn('ProxyCommand',lax['ssh-args'])

    def test_relay_failures_do_not_become_zero_samples(self):
        for scenario,reason in [('auth','auth_failed'),('transport','transport_failed'),('missing','command_failed'),('invalid','invalid_data')]:
            with self.subTest(scenario=scenario):
                r=self.exercise('relaylog|45.11.230.84|/var/log/nginx/archgpt-iad-relay.log|300|5',scenario)
                self.assertIn('status=down',r['push']);self.assertIn('relay_observer_'+reason,r['push']);self.assertEqual(r['samples'],'')

    def test_relay_unknown_path_is_not_executed(self):
        r=self.exercise('relaylog|45.11.230.84|/tmp/unreviewed|300|5')
        self.assertEqual(r['ssh-args'],'');self.assertIn('relay_observer_invalid_target',r['push'])

    def test_relay_threshold_remains_failure(self):
        r=self.exercise('relaylog|45.11.230.84|/var/log/nginx/archgpt-iad-relay.log|300|5','exceeded',[(100,0)])
        self.assertIn('relay_threshold_exceeded',r['push'])

    def test_rotation_compares_previous_sample_not_window_oldest(self):
        r=self.exercise('relaylog|45.11.230.84|/var/log/nginx/archgpt-iad-relay.log|300|5','rotation',[(100,0),(50,100)])
        self.assertIn('relay_observer_counter_reset',r['push']);self.assertEqual(len(r['samples'].splitlines()),1)

    def test_three_websites_keep_iad_and_report_failed_connect(self):
        for check in ('resolve|arch-gpt.com|45.11.230.84|https://arch-gpt.com/',
                      'resolvekw|app.arch-gpt.com|45.11.230.84|https://app.arch-gpt.com/|筑智 Arch-GPT',
                      'resolvekw|ai.arch-gpt.com|45.11.230.84|https://ai.arch-gpt.com/api/auth/status|"success":true'):
            with self.subTest(check=check):
                r=self.exercise(check,'timeout');self.assertIn('status=down',r['push']);self.assertIn('rc28_http000',r['push']);self.assertIn(':443:45.11.230.84',r['curl-args']);self.assertNotIn('93.179.112.188',r['curl-args']);self.assertNotIn('-sk',r['curl-args'])

    def test_bad_http_and_wrong_url_or_empty_keyword_cannot_pass(self):
        base='resolvekw|app.arch-gpt.com|45.11.230.84|https://app.arch-gpt.com/|筑智 Arch-GPT'
        self.assertIn('status=down',self.exercise(base,'bad_http')['push'])
        for check in (base.replace('https://app.arch-gpt.com/','https://other.invalid/'),base.rsplit('|',1)[0]+'|'):
            r=self.exercise(check);self.assertEqual(r['curl-args'],'');self.assertIn('site_probe_invalid_target',r['push'])
