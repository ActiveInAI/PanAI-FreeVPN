import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('ha_control',ROOT/'scripts/panel-ha-control.py')
ha=importlib.util.module_from_spec(spec);spec.loader.exec_module(ha)

class ControllerTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.base=Path(self.tmp.name);self.state_root=self.base/'state';self.state_root.mkdir()
        self.data=self.base/'data';self.data.mkdir();self.sources=self.base/'source';self.sources.mkdir()
        self.policy=self.base/'policy';self.lease=self.base/'lease';self.calls=[]
        self.running=dict(ha.STOPPED);self.running['MainPID']=123
        self.cron=b'* * * * * /reviewed/writer\n';self.config=b'{}'
        (self.data/'config.json').write_bytes(self.config)
        source_hashes={}
        for name in (*ha.WRITERS,'panai_ha_gate.py'):
            p=self.sources/name;p.write_bytes(b'# fixture');source_hashes[str(p)]=ha.digest(p.read_bytes())
        self.value={'schema':1,'approved':True,'sources':source_hashes,
                    'crontab_sha256':ha.digest(self.cron),'config_sha256':ha.digest(self.config),
                    'scheduler_sha256':'fixture-scheduler'}
        self.save_policy()
        self.op='a'*32
        self.control=ha.Controller(self.state_root,self.data,self.policy,self.lease,
                                   runner=self.fake_run,state=lambda:dict(self.running),sources_root=self.sources,
                                   healthy=lambda:False,scheduler=lambda:'fixture-scheduler')

    def save_policy(self):
        self.policy.write_text(json.dumps(self.value));self.policy.chmod(0o600)

    def fake_run(self,args,**kwargs):
        self.calls.append(args)
        if args==['crontab','-l']:return self.cron
        if args==['systemctl','stop','panai-panel-api']:
            self.assertEqual(self.control.marker()['phase'],'stop_pending')
            self.running=dict(ha.STOPPED);return b''
        self.fail('Unexpected external operation')

    def test_fence_precedes_stop_and_exact_nonce_required(self):
        proof=self.control.stop(self.op)
        self.assertTrue(proof['safe_to_takeover'])
        self.assertFalse(self.control.status('b'*32)['safe_to_takeover'])
        self.control.stop(self.op)
        self.assertEqual(self.calls.count(['systemctl','stop','panai-panel-api']),1)

    def test_healthy_primary_cannot_be_stopped_due_to_external_probe_failure(self):
        self.control.healthy=lambda:True
        with self.assertRaises(RuntimeError):self.control.stop(self.op)
        self.assertFalse(self.control.fence.exists())
        self.assertNotIn(['systemctl','stop','panai-panel-api'],self.calls)

    def test_explicit_planned_fence_can_stop_healthy_api(self):
        self.control.healthy=lambda:True
        proof=self.control.stop(self.op,allow_healthy=True)
        self.assertTrue(proof['safe_to_takeover'])
        self.assertEqual(self.calls.count(['systemctl','stop','panai-panel-api']),1)

    def test_cron_or_source_drift_never_stops_a_live_primary(self):
        self.cron+=b'# unexpected scheduler change\n'
        with self.assertRaises(RuntimeError):self.control.stop(self.op)
        self.assertFalse(self.control.fence.exists())
        self.assertNotIn(['systemctl','stop','panai-panel-api'],self.calls)
        self.cron=b'* * * * * /reviewed/writer\n'
        next(self.sources.iterdir()).write_text('different code')
        with self.assertRaises(RuntimeError):self.control.stop(self.op)
        self.assertFalse(self.control.fence.exists())

    def test_incomplete_inventory_or_unsafe_policy_refused(self):
        self.value['sources'].pop(next(iter(self.value['sources'])))
        self.save_policy()
        with self.assertRaises(RuntimeError):self.control.stop(self.op)
        self.assertFalse(self.control.fence.exists())
        self.policy.chmod(0o644)
        self.assertFalse(self.control.status(self.op)['writer_policy_verified'])

    def test_unknown_stop_outcome_retains_pending_fence_without_replay(self):
        old=self.control.runner
        def broken(args,**kwargs):
            if args[0]=='systemctl':raise RuntimeError('unknown stop outcome')
            return old(args,**kwargs)
        self.control.runner=broken
        with self.assertRaises(RuntimeError):self.control.stop(self.op)
        self.assertEqual(self.control.marker()['phase'],'stop_pending')
        self.assertFalse(self.control.status(self.op)['safe_to_takeover'])
        with self.assertRaises(RuntimeError):self.control.stop(self.op)

    def test_snapshot_integrity_and_no_code_or_config_in_payload(self):
        for name in ha.STATE_FILES[:4]:
            p=self.data/name;p.write_text('{}');p.chmod(0o600)
        p=self.data/'roster.json';p.write_text(json.dumps({'ordinary':{'name':'ordinary'}}));p.chmod(0o600)
        self.control.stop(self.op);result=self.control.snapshot(self.op)
        self.assertEqual(result['files'],4)
        path=self.state_root/'operations'/self.op/'snapshot.json'
        payload=json.loads(path.read_text());self.assertEqual(set(payload['records']),set(ha.STATE_FILES[:4]))
        self.assertEqual(result,self.control.snapshot(self.op))
        raw=self.control.export(self.op,result['snapshot_sha256'])
        self.assertEqual(ha.verify_snapshot(raw,self.op,result['snapshot_sha256'])['operation_id'],self.op)
        with self.assertRaises(RuntimeError):self.control.export(self.op,'0'*64)
        path.write_text('{}')
        with self.assertRaises(RuntimeError):self.control.snapshot(self.op)

    def test_meter_survives_verified_export(self):
        for name in ha.STATE_FILES[:4]:
            ha.atomic(self.data/name, {})
        meter = {'period': '2026-12', 'samples': {'node': {'updated': 12}}}
        ha.atomic(self.data/'node-observed-traffic.json', meter)
        self.control.stop(self.op)
        sha = self.control.snapshot(self.op)['snapshot_sha256']
        raw = self.control.export(self.op, sha)
        self.assertEqual(ha.verify_snapshot(raw, self.op, sha)['records']['node-observed-traffic.json'], meter)

    def test_snapshot_failure_does_not_publish_stop_proof(self):
        self.control.stop(self.op)
        p=self.data/'roster.json';p.write_text('corrupt JSON');p.chmod(0o600)
        with self.assertRaises(ValueError):self.control.snapshot(self.op)
        self.assertEqual(self.control.marker()['phase'],'snapshot_pending')
        self.assertFalse(self.control.status(self.op)['safe_to_takeover'])

    def test_other_nonce_cannot_reuse_or_replace_fence(self):
        self.control.stop(self.op)
        with self.assertRaises(RuntimeError):self.control.stop('b'*32)
        with self.assertRaises(RuntimeError):self.control.snapshot('b'*32)
        self.assertEqual(self.control.marker()['operation_id'],self.op)

    def test_snapshot_cannot_smuggle_code_or_paths_into_receiver(self):
        value={'schema':1,'operation_id':self.op,'manifest':{},'records':{},
               'absent_files':list(set(ha.STATE_FILES)-set(ha.STATE_FILES[:4]))}
        for name in (*ha.STATE_FILES[:4],'../../config.json'):
            value['records'][name]={};value['manifest'][name]=ha.digest(b'{}')
        raw=json.dumps(value).encode()
        with self.assertRaises(RuntimeError):ha.verify_snapshot(raw,self.op,ha.digest(raw))
        value['records'].pop('../../config.json');value['manifest'].pop('../../config.json')
        value['manifest']['roster.json']='0'*64;raw=json.dumps(value).encode()
        with self.assertRaises(RuntimeError):ha.verify_snapshot(raw,self.op,ha.digest(raw))

    def test_user_or_system_scheduler_drift_refuses_stop(self):
        self.control.scheduler=lambda:'changed-system-scheduler'
        with self.assertRaises(RuntimeError):self.control.stop(self.op)
        self.assertFalse(self.control.fence.exists())

    def test_new_imported_implementation_requires_new_inventory(self):
        (self.sources/'panai_admin.py').write_text('# new dependency')
        with self.assertRaises(RuntimeError):self.control.stop(self.op)
        self.assertFalse(self.control.fence.exists())

    def test_runtime_inventory_follows_packages_without_unrelated_deploy_files(self):
        package=self.sources/'implementation';package.mkdir();(package/'__init__.py').write_text('')
        (package/'writer.py').write_text('')
        (self.sources/'panai_admin.py').write_text('import implementation.writer')
        deploy=self.sources/'deploy';deploy.mkdir();(deploy/'publish.py').write_text('unused=1')
        actual=ha.runtime_sources(self.sources)
        self.assertIn(package/'writer.py',actual)
        self.assertNotIn(deploy/'publish.py',actual)

    def test_wrong_mandatory_record_type_retains_pending_snapshot(self):
        for name in ha.STATE_FILES[:4]:
            p=self.data/name;p.write_text('[]');p.chmod(0o600)
        self.control.stop(self.op)
        with self.assertRaises(RuntimeError):self.control.snapshot(self.op)
        self.assertEqual(self.control.marker()['phase'],'snapshot_pending')
        with self.assertRaises(RuntimeError):self.control.snapshot(self.op)

    def test_unknown_listener_state_is_not_treated_as_closed(self):
        with mock.patch.object(ha,'service_state',return_value=(0,0,True)), \
             mock.patch.object(ha.socket,'create_connection',side_effect=TimeoutError):
            with self.assertRaises(RuntimeError):ha.writer_state()

    def test_service_cgroup_state_must_be_known_and_loaded(self):
        raw=b'LoadState=loaded\nActiveState=active\nSubState=running\nControlGroup=/system.slice/panel.service\nMainPID=123\n'
        with mock.patch.object(ha,'run',return_value=raw):
            with self.assertRaises(RuntimeError):ha.service_state(self.base/'missing-cgroups')
        with mock.patch.object(ha,'run',return_value=b'LoadState=not-found\n'):
            with self.assertRaises(RuntimeError):ha.service_state(self.base)
