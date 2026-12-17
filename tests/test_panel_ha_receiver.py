import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
import fcntl
ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('receiver',ROOT/'scripts/panel-ha-receiver.py')
r=importlib.util.module_from_spec(spec);spec.loader.exec_module(r)

class ReceiverTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        b=Path(self.tmp.name);self.data=b/'data';self.data.mkdir();self.root=b/'state';self.root.mkdir()
        self.op='a'*32;self.proof={'operation_id':self.op,'fence_operation_id':self.op,'fence_phase':'writers_stopped','writer_policy_verified':True,'safe_to_takeover':True}
        self.control=r.ha.Controller(self.root,self.data,b/'policy',b/'lease',healthy=lambda:False,state=lambda:dict(r.ha.STOPPED))
        self.control.verified_policy=lambda:'policy-hash'
        r.ha.atomic(self.control.fence,{'operation_id':self.op,'phase':'writers_stopped','policy_sha256':'policy-hash'})
        self.receiver=r.Receiver(self.control,lambda operation:self.proof)
        self.value={'schema':1,'operation_id':self.op,'policy_sha256':'peer-policy','records':{},'manifest':{},'absent_files':list(r.ha.STATE_FILES[4:])}
        for name in r.ha.STATE_FILES[:4]:
            record={'value':7};self.value['records'][name]=record;self.value['manifest'][name]=r.ha.digest(json.dumps(record,sort_keys=True,ensure_ascii=False).encode())
        self.raw=json.dumps(self.value,sort_keys=True,ensure_ascii=False).encode();self.sha=r.ha.digest(self.raw)

    def test_verified_import_preserves_configuration_and_removes_stale_optional_state(self):
        (self.data/'config.json').write_text('{"unchanged":true}')
        (self.data/'ip-throttle.json').write_text('{"stale":true}')
        self.receiver.prepare(self.raw,self.op,self.sha);result=self.receiver.apply(self.op)
        self.assertEqual(result['files'],4);self.assertFalse(result['API_started'])
        self.assertEqual((self.data/'config.json').read_text(),'{"unchanged":true}')
        self.assertFalse((self.data/'ip-throttle.json').exists())
        self.assertEqual(self.control.marker()['phase'],'writers_stopped')
        with self.assertRaises(RuntimeError):self.receiver.apply(self.op)

    def test_meter_replaces_stale_observation_on_handover(self):
        name = 'node-observed-traffic.json'
        self.assertIn(name, self.value['absent_files'])
        self.value['absent_files'].remove(name)
        record = {'period': '2026-12', 'samples': {'A': {'updated': 42}}}
        self.value['records'][name] = record
        self.value['manifest'][name] = r.ha.digest(json.dumps(record,sort_keys=True).encode())
        raw = json.dumps(self.value,sort_keys=True).encode()
        r.ha.atomic(self.data/name, {'period': '2026-11'})
        self.receiver.prepare(raw,self.op,r.ha.digest(raw))
        self.receiver.apply(self.op)
        self.assertEqual(json.loads((self.data/name).read_bytes()), record)
        self.assertEqual((self.data/name).stat().st_mode & 0o777, 0o600)

    def test_lost_peer_proof_prevents_import(self):
        self.receiver.prepare(self.raw,self.op,self.sha);self.proof['safe_to_takeover']=False
        with self.assertRaises(RuntimeError):self.receiver.apply(self.op)
        self.assertFalse((self.data/'roster.json').exists())

    def test_partial_import_retains_fence_and_cannot_be_replayed(self):
        self.receiver.prepare(self.raw,self.op,self.sha)
        old=r.ha.atomic
        def failing(path,value):
            if path.name=='monthly-usage.json':raise OSError('simulated disk failure')
            old(path,value)
        r.ha.atomic=failing
        try:
            with self.assertRaises(OSError):self.receiver.apply(self.op)
        finally:r.ha.atomic=old
        self.assertEqual(self.control.marker()['phase'],'import_pending')
        with self.assertRaises(RuntimeError):self.receiver.apply(self.op)

    def test_competing_operation_cannot_prepare_or_apply(self):
        with (self.root/'operation.lock').open('a') as lock:
            (self.root/'operation.lock').chmod(0o600)
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            with self.assertRaises(BlockingIOError):self.receiver.prepare(self.raw,self.op,self.sha)
        self.receiver.prepare(self.raw,self.op,self.sha)
        with (self.root/'operation.lock').open('a') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            with self.assertRaises(BlockingIOError):self.receiver.apply(self.op)

    def test_old_local_snapshot_cannot_survive_state_import(self):
        self.receiver.prepare(self.raw,self.op,self.sha)
        marker=self.control.marker();marker['snapshot_sha256']='0'*64;r.ha.atomic(self.control.fence,marker)
        with self.assertRaises(RuntimeError):self.receiver.apply(self.op)
        self.assertFalse((self.data/'roster.json').exists())

    def test_original_snapshot_format_is_preserved(self):
        raw=json.dumps(self.value,indent=2).encode();sha=r.ha.digest(raw)
        directory=self.receiver.prepare(raw,self.op,sha)
        self.assertEqual((directory/'bundle.json').read_bytes(),raw)
        self.receiver.apply(self.op)
