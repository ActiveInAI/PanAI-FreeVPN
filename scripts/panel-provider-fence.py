#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Independent LAX power-fence adapter; command-line entry is read-only.

Power actions stay disabled until the protected readiness policy is enabled.
The controller supplies a trusted live readiness observer, never a request proof.
"""
import importlib.util
import fcntl
import json
import os
from pathlib import Path
import re
import stat
import time
from contextlib import contextmanager
import urllib.error
import urllib.parse
import urllib.request

spec = importlib.util.spec_from_file_location('provider_control', Path(__file__).with_name('panel-ha-control.py'))
ha = importlib.util.module_from_spec(spec);spec.loader.exec_module(ha)
BASE = 'https://api.64clouds.com/v1/'
SOURCE = 'LAX'
ADDRESS = '93.179.112.188'
USER_AGENT = ('Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 '
              '(KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36')


class UnknownFenceOutcome(RuntimeError):
    pass


class RejectRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise RuntimeError('provider redirect refused')


def request_provider(config, action):
    if action not in ('getServiceInfo', 'getLiveServiceInfo', 'stop'):
        raise RuntimeError('provider action not allowed')
    request = urllib.request.Request(BASE + action,
        data=urllib.parse.urlencode({'veid':config['veid'], 'api_key':config['api_key']}).encode(),
        headers={'User-Agent':USER_AGENT, 'Accept':'application/json',
                 'Content-Type':'application/x-www-form-urlencoded', 'Cache-Control':'no-store'}, method='POST')
    opener = urllib.request.build_opener(RejectRedirect())
    try:
        with opener.open(request, timeout=25) as response:
            raw = response.read(8 * 1024 * 1024 + 1)
            if len(raw) > 8 * 1024 * 1024:raise RuntimeError('provider response exceeds bound')
            value = json.loads(raw)
        if not isinstance(value, dict) or type(value.get('error')) is not int or value['error'] != 0:
            raise RuntimeError('provider request not acknowledged')
        return value
    except Exception:
        # Do not propagate response bodies, request objects or secret-bearing settings.
        raise UnknownFenceOutcome('provider outcome not verified; no automatic action retry') from None


class Provider:
    def __init__(self, config_path='/etc/panai-panel/provider-fence.json', transport=request_provider):
        cfg = json.loads(ha.protected(Path(config_path)))
        if not isinstance(cfg, dict) or set(cfg) != {'schema','source','expected_ip','veid','api_key','allow_stop'}:
            raise RuntimeError('provider configuration structure invalid')
        if type(cfg['schema']) is not int or cfg['schema'] != 1 or cfg['source'] != SOURCE or cfg['expected_ip'] != ADDRESS:
            raise RuntimeError('provider canonical target mismatch')
        if not isinstance(cfg['veid'], str) or not re.fullmatch('[1-9][0-9]{0,19}', cfg['veid']):
            raise RuntimeError('invalid service binding')
        if not isinstance(cfg['api_key'], str) or not 16 <= len(cfg['api_key']) <= 256 or type(cfg['allow_stop']) is not bool:
            raise RuntimeError('invalid protected provider policy')
        self.config = cfg;self.transport = transport
        self.binding = ha.digest(json.dumps({'source':SOURCE,'expected_ip':ADDRESS,'veid':cfg['veid']},sort_keys=True).encode())

    def inspect(self):
        value = self.transport(self.config, 'getLiveServiceInfo')
        if (type(value.get('error')) is not int or value['error'] != 0
                or value.get('vm_type') != 'kvm' or str(value.get('veid')) != self.config['veid']
                or ADDRESS not in value.get('ip_addresses', []) or value.get('suspended')):
            raise RuntimeError('live provider identity not verified')
        status = value.get('ve_status')
        if not isinstance(status, str) or status.casefold() not in ('running','stopped','starting'):
            raise RuntimeError('provider power state unknown')
        return {'source':SOURCE,'expected_ip':ADDRESS,'binding_sha256':self.binding,
                'power_state':status.casefold(), 'observed_at':time.time()}


class Fence:
    def __init__(self, root, provider, readiness, clock=time.monotonic, pause=time.sleep):
        self.root = Path(root);self.provider = provider;self.readiness = readiness
        self.clock = clock;self.pause = pause

    @contextmanager
    def operation_lock(self):
        info = self.root.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise RuntimeError('unsafe fence transaction root')
        fd = os.open(self.root/'operation.lock', os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'a') as lock:
            info = os.fstat(lock.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
                raise RuntimeError('unsafe fence operation lock')
            fcntl.flock(lock, fcntl.LOCK_EX|fcntl.LOCK_NB);yield

    @staticmethod
    def check_readiness(value, operation):
        if not isinstance(value, dict) or value.get('operation_id') != operation or value.get('source') != SOURCE:
            raise RuntimeError('fence readiness identity mismatch')
        required = ('primary_unhealthy','independent_observer_unhealthy',
                    'startup_writer_guard_verified','committed_checkpoint_frozen','destination_ready')
        if any(value.get(key) is not True for key in required):
            raise RuntimeError('fence readiness is incomplete')
        if type(value.get('revision')) is not int or value['revision'] < 0:
            raise RuntimeError('frozen revision missing')
        if not isinstance(value.get('commit_sha256'), str) or not re.fullmatch('[0-9a-f]{64}', value['commit_sha256']):
            raise RuntimeError('frozen committed state digest missing')

    def execute(self, operation, deadline_seconds=60):
        if not isinstance(operation, str) or not re.fullmatch('[0-9a-f]{32}', operation):
            raise RuntimeError('invalid fence operation')
        if self.provider.config['allow_stop'] is not True:
            raise RuntimeError('power fencing is disabled by protected policy')
        # Same lock as transition/control; failed or unknown actions cannot be replayed.
        directory = self.root/'operations'/operation/'provider-fence'
        with self.operation_lock():
            journal = directory/'journal.json'
            if journal.exists():raise UnknownFenceOutcome('existing fence attempt requires read-only reconciliation')
            readiness = self.readiness(operation);self.check_readiness(readiness, operation)
            observed = self.provider.inspect()
            if observed['power_state'] == 'starting':raise RuntimeError('provider reports an existing startup operation')
            directory.mkdir(mode=0o700, parents=True)
            base = {'operation_id':operation,'actor_uid':os.getuid(),'binding_sha256':self.provider.binding,
                    'revision':readiness['revision'],'commit_sha256':readiness['commit_sha256']}
            ha.atomic(journal, dict(base, phase='stop_pending', prior_power_state=observed['power_state']))
            if observed['power_state'] != 'stopped':
                result = self.provider.transport(self.provider.config, 'stop')
                if type(result.get('error')) is not int or result['error'] != 0:
                    raise UnknownFenceOutcome('provider stop not acknowledged; no retry')
            deadline = self.clock() + deadline_seconds
            while self.clock() < deadline:
                state = self.provider.inspect()
                if state['power_state'] == 'stopped':
                    # Recheck the protected committed checkpoint before returning proof.
                    after = self.readiness(operation);self.check_readiness(after, operation)
                    if any(after[key] != readiness[key] for key in ('revision','commit_sha256')):
                        raise UnknownFenceOutcome('frozen checkpoint changed; stop proof cannot activate destination')
                    proof = dict(base, phase='provider_stopped', proof_kind='provider_vm_stopped',
                                 power_state='stopped', observed_at=state['observed_at'])
                    ha.atomic(journal, proof);return proof
                self.pause(min(2,max(0,deadline-self.clock())))
            raise UnknownFenceOutcome('provider stop deadline exceeded; no force kill or replay')

    def reconcile(self, operation):
        """Read-only proof refresh; never repeats stop or clears a failed attempt."""
        if not isinstance(operation, str) or not re.fullmatch('[0-9a-f]{32}', operation):
            raise RuntimeError('invalid fence operation')
        journal = self.root/'operations'/operation/'provider-fence'/'journal.json'
        value = json.loads(ha.protected(journal));state = self.provider.inspect()
        if value.get('operation_id') != operation or value.get('binding_sha256') != state['binding_sha256']:
            raise RuntimeError('provider fence receipt binding mismatch')
        return {'operation_id':operation,'phase':value['phase'],'power_state':state['power_state'],
                'binding_sha256':state['binding_sha256'],'read_only':True}


if __name__ == '__main__':
    try:
        if os.getuid() != 0:raise RuntimeError('root required')
        # Intentionally no command-line power action until integrated readiness is deployed.
        import sys
        if sys.argv[1:] != ['--inspect']:raise RuntimeError('only read-only inspection is exposed')
        print(json.dumps(Provider().inspect()))
    except Exception:raise SystemExit('provider inspection not verified; no secret diagnostics emitted')
