import copy
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
import threading

spec = importlib.util.spec_from_file_location('cancel_pending', Path(__file__).parents[1]/'scripts/panel-ha-cancel-pending.py')
c = importlib.util.module_from_spec(spec); spec.loader.exec_module(c)
a = c.a


class CancelPendingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name); self.root.chmod(0o700)
        self.store = a.Authority(self.root, create=True)
        operation='a'*32
        # Use the repository's canonical fixture envelope, preserving schema requirements.
        import sys
        sys.path.insert(0,str(Path(__file__).parent))
        from test_panel_ha_authority import bundle
        base=json.loads(bundle(operation))
        base['records']['ip-throttle.json']={'fixture': {'tier': 'soft'}}
        base['manifest']['ip-throttle.json']=a.ha.digest(a.encoded(base['records']['ip-throttle.json']))
        base['absent_files']=[n for n in base['absent_files'] if n!='ip-throttle.json']
        self.store.bootstrap('LAX',operation,a.encoded(base))
        self.before=self.store.snapshot()
        change={'base_sha256':base['manifest']['ip-throttle.json'],'present':True,
                'value':{'fixture':{'tier':'hard'}}}
        patch={'schema':1,'operation_id':'b'*32,'changes':{'ip-throttle.json':change}}
        self.pending={'operation_id':'b'*32,'epoch':1,'revision':0,'patch':patch,
            'patch_sha256':a.ha.digest(a.encoded(patch)),
            'snapshot_sha256':a.ha.digest(a.apply_patch_value(base,patch['changes'],'b'*32))}

    def tearDown(self):self.tmp.cleanup()

    def cancel(self,pending=None):
        return c.cancel(self.store,pending or self.pending,expected_base_sha256=self.before['sha256'])

    def commit(self):
        p=self.pending
        return self.store.commit_patch('LAX',p['epoch'],p['revision'],p['operation_id'],
            a.encoded(p['patch']),p['patch_sha256'],p['snapshot_sha256'])

    def test_cancellation_keeps_every_committed_byte_and_revision(self):
        receipt=self.cancel()
        self.assertEqual(receipt['resolution'],'cancelled_uncommitted')
        self.assertEqual(self.store.snapshot(),self.before)

    def test_late_original_commit_is_refused_after_cancellation(self):
        self.cancel()
        with self.assertRaises(RuntimeError):self.commit()
        self.assertEqual(self.store.snapshot(),self.before)

    def test_repeated_cancellation_is_idempotent(self):
        receipt=self.cancel()
        self.assertEqual(self.cancel(),dict(receipt,historical_receipt=True))

    def test_cancellation_survives_authority_reopen(self):
        self.cancel();self.store=a.Authority(self.root)
        with self.assertRaises(RuntimeError):self.commit()
        self.assertEqual(self.store.snapshot(),self.before)

    def test_racing_delayed_commit_and_cancel_have_one_winner(self):
        barrier=threading.Barrier(2)
        def run(action):
            barrier.wait()
            try:action();return True
            except RuntimeError:return False
        with ThreadPoolExecutor(max_workers=2) as pool:
            results=list(pool.map(run,(self.cancel,self.commit)))
        self.assertEqual(sum(results),1)
        self.assertEqual(self.store.status()['revision'],0 if results[0] else 1)

    def test_already_committed_operation_cannot_be_cancelled(self):
        self.commit();before=self.store.snapshot()
        with self.assertRaises(RuntimeError):self.cancel()
        self.assertEqual(self.store.snapshot(),before)

    def test_changed_payload_or_checkpoint_cannot_cancel(self):
        changed=copy.deepcopy(self.pending);changed['snapshot_sha256']='f'*64
        with self.assertRaises(RuntimeError):self.cancel(changed)
        changed=copy.deepcopy(self.pending);changed['revision']=1
        with self.assertRaises(RuntimeError):self.cancel(changed)
        self.assertEqual(self.store.snapshot(),self.before)

    def test_later_valid_business_commit_still_works(self):
        self.cancel();p=copy.deepcopy(self.pending)
        p['operation_id']=p['patch']['operation_id']='c'*32
        p['patch_sha256']=a.ha.digest(a.encoded(p['patch']))
        p['snapshot_sha256']=a.ha.digest(a.apply_patch_value(json.loads(self.before['raw']),p['patch']['changes'],'c'*32))
        r=self.store.commit_patch('LAX',1,0,p['operation_id'],a.encoded(p['patch']),p['patch_sha256'],p['snapshot_sha256'])
        self.assertEqual(r['revision'],1)


if __name__=='__main__':unittest.main()
