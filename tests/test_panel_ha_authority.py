"""Durable authority tests; fixtures contain no production records or credentials."""
from concurrent.futures import ThreadPoolExecutor
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('authority', ROOT / 'scripts/panel-ha-authority.py')
a = importlib.util.module_from_spec(spec)
spec.loader.exec_module(a)


def bundle(operation, value=0):
    records = {name: {'fixture': value} for name in a.ha.STATE_FILES[:4]}
    result = {'schema': 1, 'operation_id': operation, 'records': records,
              'manifest': {name: a.ha.digest(json.dumps(record, sort_keys=True,
                            ensure_ascii=False).encode()) for name, record in records.items()},
              'absent_files': list(a.ha.STATE_FILES[4:])}
    return json.dumps(result).encode()


class AuthorityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.store = a.Authority(self.root, create=True)
        self.boot = 'a' * 32
        self.store.bootstrap('LAX', self.boot, bundle(self.boot))

    def commit(self, operation='b' * 32, revision=0, value=1, holder='LAX', epoch=1):
        raw = bundle(operation, value)
        return self.store.commit(holder, epoch, revision, operation, raw, a.ha.digest(raw))

    def patch(self, operation='c'*32):
        before=json.loads(self.store.snapshot()['raw'])
        changes={name:{'base_sha256':before['manifest'][name],'present':True,'value':{'fixture':9}}
                 for name in a.ha.STATE_FILES[:3]}
        raw=a.encoded({'schema':1,'operation_id':operation,'changes':changes})
        updated=a.apply_patch_value(before,changes,operation)
        return raw,a.ha.digest(raw),a.ha.digest(updated)

    def test_group_patch_commits_all_records_at_one_revision_and_survives_reopen(self):
        raw,patch_sha,state_sha=self.patch()
        result=self.store.commit_patch('LAX',1,0,'c'*32,raw,patch_sha,state_sha)
        self.assertEqual(result['revision'],1)
        value=json.loads(a.Authority(self.root).snapshot()['raw'])
        for name in a.ha.STATE_FILES[:3]:self.assertEqual(value['records'][name],{'fixture':9})
        self.assertEqual(value['records'][a.ha.STATE_FILES[3]],{'fixture':0})
        again=self.store.commit_patch('LAX',1,0,'c'*32,raw,patch_sha,state_sha)
        self.assertTrue(again['historical_receipt']);self.assertEqual(self.store.status()['revision'],1)

    def test_group_patch_partial_validation_failure_changes_no_records(self):
        raw,_,state_sha=self.patch();value=json.loads(raw)
        value['changes'][a.ha.STATE_FILES[1]]['base_sha256']='f'*64
        bad=a.encoded(value)
        with self.assertRaises(RuntimeError):self.store.commit_patch('LAX',1,0,'c'*32,bad,a.ha.digest(bad),state_sha)
        self.assertEqual(self.store.status()['revision'],0)
        for name in a.ha.STATE_FILES[:4]:self.assertEqual(json.loads(self.store.snapshot()['raw'])['records'][name],{'fixture':0})

    def test_patch_cannot_remove_mandatory_state_or_write_outside_inventory(self):
        for changes in [{a.ha.STATE_FILES[0]:{'present':False,'base_sha256':'f'*64}},
                        {'../config.json':{'present':True,'base_sha256':None,'value':{}}}]:
            raw=a.encoded({'schema':1,'operation_id':'c'*32,'changes':changes})
            with self.assertRaises(RuntimeError):a.verify_patch(raw,'c'*32,a.ha.digest(raw))

    def test_patch_result_must_match_complete_expected_state(self):
        raw,patch_sha,_=self.patch()
        with self.assertRaises(RuntimeError):self.store.commit_patch('LAX',1,0,'c'*32,raw,patch_sha,'f'*64)
        self.assertEqual(self.store.status()['revision'],0)

    def test_patch_receipt_is_bound_to_original_payload(self):
        raw,patch_sha,state_sha=self.patch();self.store.commit_patch('LAX',1,0,'c'*32,raw,patch_sha,state_sha)
        receipt=self.store.commit_receipt('LAX','c'*32)
        self.assertEqual(receipt['payload_sha256'],patch_sha);self.assertEqual(receipt['sha256'],state_sha)
        self.assertTrue(receipt['historical_receipt'])

    def test_nested_dictionary_patch_is_atomic_and_does_not_transfer_unchanged_entries(self):
        before=json.loads(self.store.snapshot()['raw']);name=a.ha.STATE_FILES[0]
        changes={name:{'base_sha256':before['manifest'][name],'present':True,
                       'operations':[{'op':'set','path':['fixture'],'value':7},{'op':'set','path':['new'],'value':{'leaf':8}}]}}
        raw=a.encoded({'schema':1,'operation_id':'d'*32,'changes':changes});expected=a.apply_patch_value(before,changes,'d'*32)
        self.store.commit_patch('LAX',1,0,'d'*32,raw,a.ha.digest(raw),a.ha.digest(expected))
        self.assertEqual(json.loads(self.store.snapshot()['raw'])['records'][name],{'fixture':7,'new':{'leaf':8}})

    def test_bad_nested_path_aborts_the_complete_group(self):
        before=json.loads(self.store.snapshot()['raw']);name=a.ha.STATE_FILES[0]
        changes={name:{'base_sha256':before['manifest'][name],'present':True,
                       'operations':[{'op':'set','path':['fixture'],'value':7},{'op':'remove','path':['missing']} ]}}
        raw=a.encoded({'schema':1,'operation_id':'d'*32,'changes':changes})
        with self.assertRaises(RuntimeError):self.store.commit_patch('LAX',1,0,'d'*32,raw,a.ha.digest(raw),'f'*64)
        self.assertEqual(self.store.status()['revision'],0)

    def test_confirmed_commit_survives_new_connection_with_exact_payload(self):
        self.commit()
        snapshot = a.Authority(self.root).snapshot()
        self.assertEqual(snapshot['revision'], 1)
        self.assertEqual(snapshot['raw'], bundle('b' * 32, 1))
        self.assertEqual(snapshot['sha256'], a.ha.digest(snapshot['raw']))

    def test_bootstrap_never_overwrites_existing_authority(self):
        with self.assertRaises(RuntimeError):
            self.store.bootstrap('IAD', 'c' * 32, bundle('c' * 32))
        self.assertEqual(self.store.status()['holder'], 'LAX')

    def test_same_operation_is_idempotent_but_changed_payload_is_rejected(self):
        first = self.commit(); self.assertEqual(dict(first, historical_receipt=True), self.commit())
        with self.assertRaises(RuntimeError): self.commit(value=2)
        self.assertEqual(self.store.status()['revision'], 1)

    def test_stale_revision_unknown_holder_and_old_epoch_are_rejected(self):
        self.commit()
        for changes in [{'revision': 0}, {'holder': 'IAD', 'revision': 1},
                        {'epoch': 0, 'revision': 1}, {'epoch': True, 'revision': 1}]:
            with self.assertRaises(RuntimeError):self.commit(operation='c' * 32, **changes)
        self.assertEqual(self.store.status()['revision'], 1)

    def test_concurrent_same_revision_has_only_one_winner(self):
        def attempt(operation):
            try:return a.Authority(self.root).commit('LAX', 1, 0, operation,
                        bundle(operation), a.ha.digest(bundle(operation)))
            except RuntimeError:return None
        with ThreadPoolExecutor(max_workers=2) as executor:
            results = list(executor.map(attempt, ['b' * 32, 'c' * 32]))
        self.assertEqual(sum(result is not None for result in results), 1)
        self.assertEqual(self.store.status()['revision'], 1)

    def test_handover_closes_writes_and_survives_restart_without_auto_activation(self):
        self.commit()
        self.store.begin_handover('d' * 32, 'LAX', 'IAD', 1, 1)
        store = a.Authority(self.root)
        self.assertEqual(store.status()['phase'], 'fencing_pending')
        with self.assertRaises(RuntimeError):self.commit(operation='e' * 32, revision=1)
        with self.assertRaises(RuntimeError):store.begin_handover('e' * 32, 'LAX', 'IAD', 1, 1)

    def test_missing_or_unknown_fence_proof_never_assigns_writer(self):
        self.store.begin_handover('d' * 32, 'LAX', 'IAD', 1, 0)
        for result in [False, None, 'true', 1]:
            with self.assertRaises(RuntimeError):
                self.store.complete_handover('d' * 32, lambda *args: result)
        self.assertEqual(self.store.status()['phase'], 'fencing_pending')
        with self.assertRaises(RuntimeError):self.commit()

    def test_completed_handover_increments_epoch_and_preserves_committed_data(self):
        self.commit()
        self.store.begin_handover('d' * 32, 'LAX', 'IAD', 1, 1)
        calls = []
        def proof(*args):calls.append(args);return True
        result = self.store.complete_handover('d' * 32, proof)
        self.assertEqual(calls, [('d' * 32, 'LAX', 1, 1, a.ha.digest(bundle('b' * 32, 1)))])
        self.assertEqual((result['holder'], result['epoch'], result['revision']), ('IAD', 2, 1))
        with self.assertRaises(RuntimeError):self.commit(operation='e' * 32, revision=1)
        raw = bundle('e' * 32, 2)
        self.store.commit('IAD', 2, 1, 'e' * 32, raw, a.ha.digest(raw))
        self.assertEqual(self.store.snapshot()['revision'], 2)

    def test_handover_receipt_reuse_is_read_only_and_does_not_reinvoke_fencing(self):
        self.store.begin_handover('d' * 32, 'LAX', 'IAD', 1, 0)
        first = self.store.complete_handover('d' * 32, lambda *args: True)
        def unexpected(*args):raise AssertionError('fence must not replay')
        self.assertEqual(self.store.complete_handover('d' * 32, unexpected), dict(first, historical_receipt=True))

    def test_two_way_transfer_after_interruption_keeps_one_writer_and_exact_snapshot(self):
        self.commit()
        for i, (src, dst) in enumerate([('LAX', 'IAD'), ('IAD', 'LAX')], start=1):
            op = ('d' if i == 1 else 'e') * 32
            prior = self.store.snapshot()
            self.store.begin_handover(op, src, dst, i, i)
            self.store = a.Authority(self.root)
            self.assertEqual(self.store.status()['phase'], 'fencing_pending')
            for holder in (src, dst):
                with self.assertRaises(RuntimeError):
                    self.commit(operation='f'*32, revision=i, holder=holder, epoch=i)
            with self.assertRaises(RuntimeError):
                self.store.complete_handover(op, lambda *_: False)
            proof = (op, src, i, i, a.ha.digest(prior['raw']))
            result = self.store.complete_handover(op, lambda *args: args == proof)
            self.assertEqual((result['holder'], result['epoch']), (dst, i+1))
            self.store = a.Authority(self.root)
            self.assertEqual(prior['raw'], self.store.snapshot()['raw'])
            with self.assertRaises(RuntimeError):
                self.commit(operation='f'*32, revision=i, holder=src, epoch=i)
            self.commit(operation=('1' if i == 1 else '2')*32, revision=i,
                        holder=dst, epoch=i+1, value=i+1)
        self.assertEqual(self.store.status()['revision'], 3)

    def test_unknown_fencing_outcome_retains_pending_transaction(self):
        self.store.begin_handover('d' * 32, 'LAX', 'IAD', 1, 0)
        def timeout(*args):raise TimeoutError('fixture')
        with self.assertRaises(TimeoutError):self.store.complete_handover('d' * 32, timeout)
        self.assertEqual(a.Authority(self.root).status()['phase'], 'fencing_pending')

    def test_corrupt_payload_or_missing_inventory_never_commits(self):
        raw = bundle('b' * 32)
        with self.assertRaises(RuntimeError):
            self.store.commit('LAX', 1, 0, 'b' * 32, raw, '0' * 64)
        value = json.loads(raw);del value['records']['roster.json'];bad = json.dumps(value).encode()
        with self.assertRaises(RuntimeError):
            self.store.commit('LAX', 1, 0, 'b' * 32, bad, a.ha.digest(bad))
        self.assertEqual(self.store.status()['revision'], 0)

    def test_unprotected_directory_or_symlink_database_is_rejected(self):
        self.root.chmod(0o755)
        with self.assertRaises(RuntimeError):a.Authority(self.root)
        self.root.chmod(0o700)
        other = self.root / 'other';other.mkdir(mode=0o700)
        (other / 'INITIALIZED').write_bytes(b'fixture');(other / 'INITIALIZED').chmod(0o600)
        (other / 'authority.sqlite3').symlink_to(self.root / 'authority.sqlite3')
        with self.assertRaises(RuntimeError):a.Authority(other)

    def test_uninitialized_database_does_not_infer_writer(self):
        other = self.root / 'other';other.mkdir(mode=0o700)
        store = a.Authority(other, create=True)
        with self.assertRaises(RuntimeError):store.status()

    def test_status_contains_metadata_only(self):
        self.assertNotIn('raw', self.store.status())
        self.assertNotIn('records', self.store.status())

    def child(self, body):
        code = "import importlib.util,os,pathlib\ns=importlib.util.spec_from_file_location('a',%r)\na=importlib.util.module_from_spec(s);s.loader.exec_module(a)\nstore=a.Authority(pathlib.Path(%r))\n" % (str(ROOT / 'scripts/panel-ha-authority.py'), str(self.root))
        return subprocess.run([sys.executable, '-c', code + body], capture_output=True, timeout=10)

    def test_process_exit_before_commit_rolls_back_without_advancing_revision(self):
        result = self.child("with store.transaction() as db:\n db.execute('UPDATE authority SET revision=99 WHERE id=1')\n os._exit(17)\n")
        self.assertEqual(result.returncode, 17)
        self.assertEqual(a.Authority(self.root).status()['revision'], 0)
        self.assertEqual(self.commit()['revision'], 1)

    def test_process_exit_after_commit_preserves_confirmed_revision_and_payload(self):
        raw = bundle('b' * 32, 7)
        result = self.child("store.commit('LAX',1,0,%r,%r,%r)\nos._exit(17)\n" % ('b' * 32, raw, a.ha.digest(raw)))
        self.assertEqual(result.returncode, 17)
        snapshot = a.Authority(self.root).snapshot()
        self.assertEqual(snapshot['revision'], 1)
        self.assertEqual(snapshot['raw'], raw)

    def test_authority_unavailable_never_falls_back_to_local_write(self):
        self.store.path.rename(self.root / 'unavailable.sqlite3')
        with self.assertRaises(FileNotFoundError):self.commit()
        with self.assertRaises(FileNotFoundError):a.Authority(self.root)
        with self.assertRaises(RuntimeError):a.Authority(self.root, create=True)

    def test_symlink_journal_is_rejected_before_database_open(self):
        journal = Path(str(self.store.path) + '-journal')
        journal.symlink_to(self.root / 'unrelated')
        with self.assertRaises(RuntimeError):self.store.status()

    def test_pending_handover_does_not_accept_client_supplied_proof(self):
        self.store.begin_handover('d' * 32, 'LAX', 'IAD', 1, 0)
        with self.assertRaises(TypeError):self.store.complete_handover('d' * 32, {'safe_to_takeover':True})
        self.assertEqual(self.store.status()['phase'], 'fencing_pending')

    def test_partial_state_corruption_blocks_snapshot_and_promotion(self):
        self.store.begin_handover('d' * 32, 'LAX', 'IAD', 1, 0)
        with self.store.transaction() as db:db.execute('UPDATE authority SET raw=? WHERE id=1', (b'corrupt-fixture',))
        with self.assertRaises(RuntimeError):self.store.snapshot()
        with self.assertRaises(RuntimeError):self.store.complete_handover('d' * 32, lambda *args:True)
        self.assertEqual(self.store.status()['phase'], 'fencing_pending')

    def test_old_handover_receipt_after_failback_never_grants_old_epoch_write(self):
        self.store.begin_handover('d' * 32, 'LAX', 'IAD', 1, 0)
        self.store.complete_handover('d' * 32, lambda *args:True)
        self.store.begin_handover('e' * 32, 'IAD', 'LAX', 2, 0)
        self.store.complete_handover('e' * 32, lambda *args:True)
        old = self.store.complete_handover('d' * 32, lambda *args:False)
        self.assertTrue(old['historical_receipt'])
        self.assertEqual(self.store.status()['holder'], 'LAX')
        with self.assertRaises(RuntimeError):self.commit('f' * 32, holder='IAD', epoch=old['epoch'])

    def test_unknown_schema_is_not_reinitialized(self):
        with self.store.transaction() as db:db.execute('PRAGMA user_version=99')
        with self.assertRaises(RuntimeError):a.Authority(self.root)
        with self.assertRaises(RuntimeError):a.Authority(self.root, create=True)

    def test_frozen_transfer_binds_commit_and_distinct_handover_nonce(self):
        self.commit()
        self.store.begin_handover('d' * 32, 'LAX', 'IAD', 1, 1)
        transfer = self.store.handover_snapshot('d' * 32)
        value = a.ha.verify_snapshot(transfer['raw'], 'd' * 32, transfer['snapshot_sha256'])
        self.assertEqual(value['records'], json.loads(bundle('b' * 32, 1))['records'])
        self.assertEqual(value['authority_checkpoint']['commit_sha256'], a.ha.digest(bundle('b' * 32, 1)))
        self.assertNotEqual(transfer['snapshot_sha256'], transfer['commit_sha256'])
        self.assertEqual(value['authority_checkpoint']['revision'], 1)
        self.assertEqual(self.store.snapshot()['raw'], bundle('b' * 32, 1))

    def test_transfer_cannot_read_unfrozen_or_wrong_operation_checkpoint(self):
        with self.assertRaises(RuntimeError):self.store.handover_snapshot('d' * 32)
        self.store.begin_handover('d' * 32, 'LAX', 'IAD', 1, 0)
        with self.assertRaises(RuntimeError):self.store.handover_snapshot('e' * 32)
        self.store.complete_handover('d' * 32, lambda *args:True)
        with self.assertRaises(RuntimeError):self.store.handover_snapshot('d' * 32)

    def test_receiver_verifies_checkpoint_against_independent_authority_receipt(self):
        self.store.begin_handover('d' * 32, 'LAX', 'IAD', 1, 0)
        transfer = self.store.handover_snapshot('d' * 32)
        value = a.verify_transfer(transfer['raw'], 'd' * 32, transfer)
        self.assertEqual(value['authority_checkpoint']['holder'], 'LAX')
        for change in [{'revision':1}, {'holder':'IAD'}, {'epoch':2},
                       {'commit_sha256':'f'*64}, {'operation_id':'e'*32}]:
            with self.assertRaises(RuntimeError):
                a.verify_transfer(transfer['raw'], 'd' * 32, transfer | change)

    def test_generic_snapshot_validation_alone_does_not_authorize_transfer(self):
        self.store.begin_handover('d' * 32, 'LAX', 'IAD', 1, 0)
        transfer = self.store.handover_snapshot('d' * 32)
        value = json.loads(transfer['raw']);value['authority_checkpoint']['revision'] = 99
        forged = json.dumps(value).encode()
        # Even a coherent per-file inventory is insufficient without the trusted receipt.
        a.ha.verify_snapshot(forged, 'd' * 32, a.ha.digest(forged))
        with self.assertRaises(RuntimeError):a.verify_transfer(forged, 'd' * 32, transfer)
