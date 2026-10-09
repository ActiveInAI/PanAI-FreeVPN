import importlib.util
import fcntl
import os
from pathlib import Path
import sys
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'panel-api'))
spec=importlib.util.spec_from_file_location('ha_gate',ROOT/'panel-api/panai_ha_gate.py')
gate=importlib.util.module_from_spec(spec);spec.loader.exec_module(gate)

class WriterGateTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.base=Path(self.tmp.name);self.policy=self.base/'policy';self.fence=self.base/'fence';self.lock=self.base/'lock'
        self.policy.write_text('{}');self.policy.chmod(0o600)

    def acquire(self):
        return gate.acquire_writer_lease(self.policy,self.fence,self.lock)

    def test_live_writer_prevents_exclusive_stop_lease(self):
        lease=self.acquire()
        with self.lock.open('a') as other:
            with self.assertRaises(BlockingIOError):fcntl.flock(other,fcntl.LOCK_EX|fcntl.LOCK_NB)
            lease.close();fcntl.flock(other,fcntl.LOCK_EX|fcntl.LOCK_NB)
            with self.assertRaises(SystemExit):self.acquire()

    def test_all_fence_objects_refuse_new_writers(self):
        self.fence.symlink_to(self.base/'absent')
        with self.assertRaises(SystemExit):self.acquire()
        self.fence.unlink();self.fence.mkdir()
        with self.assertRaises(SystemExit):self.acquire()

    def test_unsafe_policy_and_symlink_lock_refused(self):
        self.policy.chmod(0o644)
        with self.assertRaises(SystemExit):self.acquire()
        self.policy.chmod(0o600);self.lock.symlink_to(self.base/'target')
        with self.assertRaises(OSError):self.acquire()

    def test_non_ha_installation_keeps_existing_behavior(self):
        self.policy.unlink();self.assertIsNone(self.acquire())
        self.fence.write_text('{}')
        with self.assertRaises(SystemExit):self.acquire()

    def test_cold_boot_without_local_fence_still_checks_current_authority(self):
        calls=[]
        def stale():
            calls.append('role-check');raise RuntimeError('fixture stale epoch')
        with self.assertRaises(SystemExit):
            gate.acquire_writer_lease(self.policy,self.fence,self.lock,authority_guard=stale)
        self.assertEqual(calls,['role-check'])
        with self.lock.open('a') as other:
            fcntl.flock(other,fcntl.LOCK_EX|fcntl.LOCK_NB)

    def test_unavailable_authority_cannot_open_writer(self):
        def unavailable():raise TimeoutError('fixture authority unreachable')
        with self.assertRaises(SystemExit):
            gate.acquire_writer_lease(self.policy,self.fence,self.lock,authority_guard=unavailable)
