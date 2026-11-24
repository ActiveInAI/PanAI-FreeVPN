import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('ha_rpc_test', ROOT / 'scripts/panel-ha-rpc.py')
r = importlib.util.module_from_spec(spec);spec.loader.exec_module(r)
spec = importlib.util.spec_from_file_location('ha_client_test', ROOT / 'scripts/panel-ha-client.py')
c = importlib.util.module_from_spec(spec);spec.loader.exec_module(c)
AUTHORITY = '192.0.2.53'  # documentation address: no authority host is built into the scripts


def bundle(operation, value=0):
    records = {name: {'fixture': value} for name in r.authority.ha.STATE_FILES[:4]}
    value = {'schema':1, 'operation_id':operation, 'records':records,
             'manifest':{name:r.authority.ha.digest(json.dumps(record,sort_keys=True,ensure_ascii=False).encode())
                         for name, record in records.items()},
             'absent_files':list(r.authority.ha.STATE_FILES[4:])}
    return json.dumps(value).encode()


def frame(action, operation='b'*32, raw=b'', **fields):
    output = io.BytesIO()
    r.write_frame(output, dict(fields, request_id=operation, action=action), raw)
    return output.getvalue()


class Fixture:
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.store = r.authority.Authority(self.root, create=True)
        self.store.bootstrap('LAX', 'a'*32, bundle('a'*32))

    def serve(self, data, caller='LAX'):
        output = io.BytesIO()
        r.serve(self.store, caller, io.BytesIO(data), output)
        return r.read_frame(io.BytesIO(output.getvalue()))


class RPCTests(Fixture, unittest.TestCase):
    def test_node_observers_can_read_but_never_commit_state(self):
        result,raw=self.serve(frame('status'),caller='AKL')
        self.assertEqual(result['result']['holder'],'LAX')
        payload=bundle('b'*32,1)
        with self.assertRaises(RuntimeError):
            self.serve(frame('commit',raw=payload,epoch=1,revision=0,operation_id='b'*32,
                             snapshot_sha256=r.authority.ha.digest(payload)),caller='AKL')

    def test_readonly_forced_key_cannot_mutate_even_for_a_writer_identity(self):
        raw=bundle('b'*32,1);header,payload=r.read_frame(io.BytesIO(frame('commit',raw=raw,epoch=1,revision=0,
            operation_id='b'*32,snapshot_sha256=r.authority.ha.digest(raw))))
        with self.assertRaises(RuntimeError):r.dispatch(self.store,'LAX',header,payload,read_only=True)
        self.assertEqual(self.store.status()['revision'],0)

    def test_frozen_checkpoint_read_is_bound_to_handover_and_original_commit(self):
        self.store.begin_handover('c'*32,'LAX','IAD',1,0)
        result,raw=self.serve(frame('handover_checkpoint',handover_operation_id='c'*32),caller='AKL')
        metadata=result['result'];r.authority.verify_transfer(raw,'c'*32,metadata)
        self.assertEqual(metadata['commit_sha256'],self.store.status()['sha256'])
        self.assertEqual(metadata['phase'],'fencing_pending')
        with self.assertRaises(RuntimeError):self.serve(frame('handover_checkpoint',handover_operation_id='d'*32),caller='AKL')

    def test_forced_command_source_identity_is_required(self):
        env = {'SSH_ORIGINAL_COMMAND':r.COMMAND, 'SSH_CONNECTION':'93.179.112.188 12345 '+AUTHORITY+' 22'}
        self.assertEqual(r.authenticated_caller('LAX', env, AUTHORITY), 'LAX')
        for altered in [env | {'SSH_ORIGINAL_COMMAND':'sh'}, env | {'SSH_CONNECTION':'45.11.230.84 12345 '+AUTHORITY+' 22'}, {},
                        env | {'SSH_CONNECTION':'93.179.112.188 0 '+AUTHORITY+' 22'},
                        env | {'SSH_CONNECTION':'93.179.112.188 12345 192.0.2.54 22'}]:
            with self.assertRaises((RuntimeError, ValueError)):r.authenticated_caller('LAX', altered, AUTHORITY)

    def test_forced_command_without_a_configured_independent_authority_is_refused(self):
        for authority in (None, '', 'authority.example', '192.0.2.053', 53, '93.179.112.188', '45.11.230.84'):
            env = {'SSH_ORIGINAL_COMMAND':r.COMMAND, 'SSH_CONNECTION':'93.179.112.188 12345 '+str(authority)+' 22'}
            with self.assertRaises(RuntimeError):r.authenticated_caller('LAX', env, authority)
        env = {'SSH_ORIGINAL_COMMAND':r.COMMAND, 'SSH_CONNECTION':'93.179.112.188 12345 '+AUTHORITY+' 22'}
        with self.assertRaises(RuntimeError):r.authenticated_caller('LAX', env)

    def test_commit_identity_comes_from_transport_and_cannot_be_claimed_in_body(self):
        raw = bundle('b'*32, 1)
        fields = {'epoch':1, 'revision':0, 'operation_id':'b'*32, 'snapshot_sha256':r.authority.ha.digest(raw)}
        with self.assertRaises(RuntimeError):self.serve(frame('commit', raw=raw, **fields), caller='IAD')
        with self.assertRaises(RuntimeError):self.serve(frame('commit', raw=raw, holder='LAX', **fields), caller='IAD')
        result, payload = self.serve(frame('commit', raw=raw, **fields))
        self.assertEqual(result['result']['revision'], 1);self.assertEqual(payload, b'')

    def test_status_contains_metadata_and_snapshot_is_exact(self):
        result, raw = self.serve(frame('status'), caller='IAD')
        self.assertEqual(raw, b'');self.assertNotIn('raw', result['result'])
        result, raw = self.serve(frame('snapshot'), caller='IAD')
        self.assertEqual(raw, bundle('a'*32));self.assertEqual(result['result']['sha256'], r.authority.ha.digest(raw))

    def test_initialization_role_transfer_and_shell_actions_are_not_rpc(self):
        for action in ('bootstrap', 'begin_handover', 'complete_handover', 'exec', 'fence'):
            with self.assertRaises(RuntimeError):self.serve(frame(action))
        self.assertEqual(self.store.status()['epoch'], 1)

    def test_commit_request_id_must_match_operation(self):
        raw = bundle('c'*32)
        with self.assertRaises(RuntimeError):
            self.serve(frame('commit', raw=raw, epoch=1, revision=0, operation_id='c'*32,
                             snapshot_sha256=r.authority.ha.digest(raw)))

    def test_read_requests_cannot_smuggle_payload_or_extra_fields(self):
        for data in [frame('status', raw=b'x'), frame('snapshot', holder='LAX')]:
            with self.assertRaises(RuntimeError):self.serve(data)

    def test_truncated_trailing_and_oversized_frames_are_rejected(self):
        for data in [b'x'*4097, b'{}', b'{}\n', frame('status')+b'x',
                     frame('commit', raw=b'abc')[:-1],
                     b'{"schema":1,"request_id":"' + b'b'*32 + b'","payload_bytes":268435457}\n']:
            with self.assertRaises((RuntimeError, ValueError)):r.read_frame(io.BytesIO(data))

    def test_duplicate_frame_fields_are_rejected(self):
        raw = b'{"schema":1,"request_id":"' + b'b'*32 + b'","payload_bytes":0,"payload_bytes":1}\n'
        with self.assertRaises(RuntimeError):r.read_frame(io.BytesIO(raw))

    def test_boolean_payload_size_is_not_an_integer(self):
        raw = b'{"schema":1,"request_id":"' + b'b'*32 + b'","payload_bytes":true}\n'
        with self.assertRaises(RuntimeError):r.read_frame(io.BytesIO(raw))

    def test_repeating_confirmed_commit_only_reads_historical_receipt(self):
        raw = bundle('b'*32, 1)
        data = frame('commit', raw=raw, epoch=1, revision=0, operation_id='b'*32,
                     snapshot_sha256=r.authority.ha.digest(raw))
        first, _ = self.serve(data);again, _ = self.serve(data)
        self.assertFalse(first['result']['historical_receipt'])
        self.assertTrue(again['result']['historical_receipt'])
        self.assertEqual(self.store.status()['revision'], 1)


class ClientTests(Fixture, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.config = self.root / 'client.json'
        self.key = self.root / 'fixture-key';self.key.write_text('fixture only');self.key.chmod(0o600)
        self.known = self.root / 'fixture-hosts';self.known.write_text('fixture only');self.known.chmod(0o600)
        self.config.write_text(json.dumps({'schema':1, 'host':AUTHORITY, 'caller':'LAX',
                                         'ssh_key':str(self.key), 'known_hosts':str(self.known)}))
        self.config.chmod(0o600)
        self.calls = []

    def runner(self, argv, **kwargs):
        self.calls.append(argv)
        output = io.BytesIO()
        r.serve(self.store, 'LAX', io.BytesIO(kwargs['input']), output)
        return subprocess.CompletedProcess(argv, 0, output.getvalue(), b'')

    def test_multiplexing_is_private_and_changes_with_transport_identity(self):
        first=c.Client(self.config,runner=self.runner)
        path=next(x.split('=',1)[1] for x in first.command if x.startswith('ControlPath='))
        self.assertEqual(Path(path).parent.stat().st_mode&0o777,0o700)
        self.assertIn('ControlMaster=auto',first.command)
        self.assertIn('ControlPersist=60',first.command)
        self.assertIn('-C',first.command)
        self.assertIn('StrictHostKeyChecking=yes',first.command)
        self.key.write_text('replacement fixture key')
        second=c.Client(self.config,runner=self.runner)
        self.assertNotEqual(first.command,second.command)

    def test_multiplexing_refuses_shared_or_symlinked_socket_directory(self):
        directory=self.root/'.ha-authority-ssh';directory.mkdir(mode=0o755);directory.chmod(0o755)
        with self.assertRaises(RuntimeError):c.Client(self.config,runner=self.runner)
        directory.rmdir();directory.symlink_to(self.root,target_is_directory=True)
        with self.assertRaises(RuntimeError):c.Client(self.config,runner=self.runner)

    def test_client_status_and_commit_round_trip(self):
        client = c.Client(self.config, runner=self.runner)
        status, payload = client.request('status')
        self.assertEqual(status['holder'], 'LAX');self.assertEqual(payload, b'')
        raw = bundle('b'*32, 1)
        result, _ = client.request('commit', 'b'*32, raw, epoch=1, revision=0,
                                   snapshot_sha256=r.authority.ha.digest(raw))
        self.assertEqual(result['revision'], 1)
        self.assertIn('StrictHostKeyChecking=yes', self.calls[0])
        self.assertIn('IdentitiesOnly=yes', self.calls[0])
        self.assertNotIn(raw.decode(), ' '.join(self.calls[-1]))

    def patch(self):
        before=json.loads(self.store.snapshot()['raw']);name=r.authority.ha.STATE_FILES[0]
        changes={name:{'base_sha256':before['manifest'][name],'present':True,'value':{'fixture':12}}}
        raw=r.authority.encoded({'schema':1,'operation_id':'d'*32,'changes':changes})
        expected=r.authority.ha.digest(r.authority.apply_patch_value(before,changes,'d'*32))
        return raw,r.authority.ha.digest(raw),expected

    def test_group_patch_round_trip_transmits_only_changed_records(self):
        raw,patch_sha,state_sha=self.patch();client=c.Client(self.config,runner=self.runner)
        value,_=client.request('commit_patch','d'*32,raw,epoch=1,revision=0,
                               patch_sha256=patch_sha,snapshot_sha256=state_sha)
        self.assertEqual(value['revision'],1);self.assertEqual(value['payload_sha256'],patch_sha)
        self.assertEqual(set(json.loads(raw)['changes']),{r.authority.ha.STATE_FILES[0]})

    def test_unknown_patch_ack_can_only_be_resolved_by_exact_read_receipt(self):
        raw,patch_sha,state_sha=self.patch()
        def lost(argv,**kwargs):
            self.runner(argv,**kwargs);raise subprocess.TimeoutExpired('fixture',55)
        with self.assertRaises(c.UnknownOutcome):
            c.Client(self.config,runner=lost).request('commit_patch','d'*32,raw,epoch=1,revision=0,
                patch_sha256=patch_sha,snapshot_sha256=state_sha)
        value=c.Client(self.config,runner=self.runner).resolve_patch('d'*32,1,0,patch_sha,state_sha)
        self.assertTrue(value['historical_receipt']);self.assertEqual(self.store.status()['revision'],1)
        with self.assertRaises(c.UnknownOutcome):
            c.Client(self.config,runner=self.runner).resolve_patch('d'*32,1,0,'f'*64,state_sha)

    def test_client_reads_and_verifies_exact_snapshot(self):
        client = c.Client(self.config, runner=self.runner)
        result, raw = client.request('snapshot')
        self.assertEqual(raw, bundle('a'*32));self.assertEqual(result['revision'], 0)

    def test_transport_timeout_never_retries_or_falls_back(self):
        def failing(*args, **kwargs):self.calls.append(args);raise subprocess.TimeoutExpired('fixture', 55)
        client = c.Client(self.config, runner=failing)
        with self.assertRaises(c.UnknownOutcome):client.request('commit', 'b'*32, bundle('b'*32), epoch=1, revision=0,
                                                               snapshot_sha256=r.authority.ha.digest(bundle('b'*32)))
        self.assertEqual(len(self.calls), 1)

    def test_unverified_or_mismatched_response_is_unknown_not_success(self):
        def wrong(*args, **kwargs):
            output = io.BytesIO();r.write_frame(output, {'request_id':'f'*32, 'ok':True, 'result':{}})
            return subprocess.CompletedProcess([], 0, output.getvalue(), b'')
        with self.assertRaises(c.UnknownOutcome):c.Client(self.config, runner=wrong).request('status')

    def test_wrong_authority_host_or_unprotected_credentials_are_rejected(self):
        self.key.chmod(0o644)
        with self.assertRaises(RuntimeError):c.Client(self.config, runner=self.runner)
        self.key.chmod(0o600)
        cfg = json.loads(self.config.read_text())
        for host in ('93.179.112.188', '45.11.230.84', '', None, 'authority.example', '192.0.2.053'):
            cfg['host'] = host;self.config.write_text(json.dumps(cfg))
            with self.assertRaises(RuntimeError):c.Client(self.config, runner=self.runner)
        cfg['host'] = AUTHORITY;self.config.write_text(json.dumps(cfg))
        self.assertEqual(c.Client(self.config, runner=self.runner).command[-2], 'root@'+AUTHORITY)

    def test_authority_denial_does_not_retry(self):
        def denied(*args, **kwargs):self.calls.append(args);return subprocess.CompletedProcess([], 1, b'', b'fixture-denial')
        with self.assertRaises(c.UnknownOutcome):c.Client(self.config, runner=denied).request('status')
        self.assertEqual(len(self.calls), 1)

    def test_false_commit_receipt_cannot_be_reported_as_confirmed(self):
        def wrong(argv, **kwargs):
            request, _ = r.read_frame(io.BytesIO(kwargs['input']))
            output = io.BytesIO()
            r.write_frame(output, {'request_id':request['request_id'], 'ok':True,
                                  'result':self.store.status() | {'historical_receipt':False}})
            return subprocess.CompletedProcess([], 0, output.getvalue(), b'')
        raw = bundle('b'*32, 1)
        with self.assertRaises(c.UnknownOutcome):
            c.Client(self.config, runner=wrong).request('commit', 'b'*32, raw, epoch=1, revision=0,
                                                       snapshot_sha256=r.authority.ha.digest(raw))

    def test_invalid_request_is_rejected_before_transport(self):
        client = c.Client(self.config, runner=self.runner)
        with self.assertRaises(RuntimeError):client.request('complete_handover')
        with self.assertRaises(RuntimeError):client.request('commit', 'b'*32, b'not-json', epoch=1,
                                                           revision=0, snapshot_sha256='0'*64)
        self.assertEqual(len(self.calls), 0)

    def test_unknown_commit_is_resolved_by_reading_receipt_without_replaying(self):
        def committed_but_reply_lost(argv, **kwargs):
            self.runner(argv, **kwargs)
            raise subprocess.TimeoutExpired('fixture', 55)
        raw = bundle('b'*32, 1)
        with self.assertRaises(c.UnknownOutcome):
            c.Client(self.config, runner=committed_but_reply_lost).request('commit', 'b'*32, raw,
                        epoch=1, revision=0, snapshot_sha256=r.authority.ha.digest(raw))
        result = c.Client(self.config, runner=self.runner).resolve_commit('b'*32, 1, 0, r.authority.ha.digest(raw))
        self.assertTrue(result['historical_receipt'])
        self.assertEqual(self.store.status()['revision'], 1)
        # runner was called only once for the commit and once for its read-only query.
        self.assertEqual(len(self.calls), 2)

    def test_malformed_snapshot_structure_is_unknown_after_transport(self):
        def malformed(argv, **kwargs):
            request, _ = r.read_frame(io.BytesIO(kwargs['input']))
            value = json.loads(bundle('a'*32));value['manifest'] = list(value['manifest'])
            raw = json.dumps(value).encode();metadata = self.store.status() | {'sha256':r.authority.ha.digest(raw)}
            output = io.BytesIO();r.write_frame(output, {'request_id':request['request_id'], 'ok':True, 'result':metadata}, raw)
            return subprocess.CompletedProcess([], 0, output.getvalue(), b'')
        with self.assertRaises(c.UnknownOutcome):c.Client(self.config, runner=malformed).request('snapshot')

    def test_commit_receipt_query_requires_the_original_authenticated_caller(self):
        raw = bundle('b'*32, 1)
        self.store.commit('LAX', 1, 0, 'b'*32, raw, r.authority.ha.digest(raw))
        with self.assertRaises(RuntimeError):self.serve(frame('receipt', commit_operation_id='b'*32), caller='IAD')
        with self.assertRaises(RuntimeError):self.serve(frame('receipt', commit_operation_id='f'*32))

    def test_wrong_historical_operation_receipt_is_not_accepted(self):
        def wrong(argv, **kwargs):
            request, _ = r.read_frame(io.BytesIO(kwargs['input']))
            output = io.BytesIO();r.write_frame(output, {'request_id':request['request_id'], 'ok':True,
                'result':self.store.status() | {'historical_receipt':True, 'commit_operation_id':'f'*32}})
            return subprocess.CompletedProcess([], 0, output.getvalue(), b'')
        with self.assertRaises(c.UnknownOutcome):
            c.Client(self.config, runner=wrong).request('receipt', commit_operation_id='b'*32)

    def test_reconciliation_requires_original_epoch_revision_and_digest(self):
        raw = bundle('b'*32, 1)
        self.store.commit('LAX', 1, 0, 'b'*32, raw, r.authority.ha.digest(raw))
        client = c.Client(self.config, runner=self.runner)
        for epoch, revision, sha in [(2, 0, r.authority.ha.digest(raw)),
                                     (1, 1, r.authority.ha.digest(raw)), (1, 0, 'f'*64)]:
            with self.assertRaises(c.UnknownOutcome):client.resolve_commit('b'*32, epoch, revision, sha)
        self.assertEqual(self.store.status()['revision'], 1)


class BoundedTransportTests(unittest.TestCase):
    def test_response_is_limited_while_receiving(self):
        with patch.object(c, 'MAX_REPLY', 512):
            with self.assertRaises(c.UnknownOutcome):
                c.bounded_run([sys.executable, '-c', 'import sys;sys.stdout.buffer.write(b"x"*4096)'],
                              input=b'', capture_output=True, timeout=5)

    def test_stderr_is_discarded_and_not_returned_or_logged(self):
        result = c.bounded_run([sys.executable, '-c',
                               'import sys;sys.stderr.buffer.write(b"fixture"*100000);sys.stdout.buffer.write(b"ok")'],
                              input=b'', capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 0);self.assertEqual(result.stdout, b'ok');self.assertEqual(result.stderr, b'')

    def test_deadline_kills_stalled_transport(self):
        with self.assertRaises(subprocess.TimeoutExpired):
            c.bounded_run([sys.executable, '-c', 'import time;time.sleep(5)'],
                          input=b'', capture_output=True, timeout=0.05)
