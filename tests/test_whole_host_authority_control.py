import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('whole_authority_fixture',ROOT/'scripts/panel-ha-authority-control.py')
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)


class WholeHostAuthorityTests(unittest.TestCase):
    def setUp(self):
        self.store=Mock();self.store.handover_snapshot.return_value={
            'holder':'LAX','epoch':1,'revision':9,'commit_sha256':'a'*64}
        self.provider=Mock();self.provider.inspect.return_value={'power_state':'stopped'}
        self.node=Mock(side_effect=lambda name:{'node':name,'generation':{
            'holder':'IAD','epoch':2,'operation_id':'d'*32},'effect_phase':'done','boot_ready':True,'runtime_ready':True})
        self.control=module.Control(self.store,self.provider,self.node,
            {'enabled':True,'source':'LAX','destination':'IAD'})
    def verify(self):return self.control.verify_fence('d'*32,'LAX',1,9,'a'*64)
    def test_promotion_requires_all_three_current_boots_and_fresh_power_readback(self):
        self.assertTrue(self.verify());self.assertEqual(self.node.call_count,3)
        self.assertEqual(self.provider.inspect.call_count,2)
    def test_node_cold_boot_not_verified_blocks_promotion(self):
        self.node.side_effect=lambda name:{'node':name,'generation':{
            'holder':'IAD','epoch':2,'operation_id':'d'*32},'effect_phase':'done','boot_ready':False}
        self.assertFalse(self.verify())
    def test_stale_epoch_unknown_effect_or_changed_checkpoint_blocks(self):
        for field,value in (('epoch',1),('operation_id','e'*32)):
            self.node.side_effect=lambda name,f=field,v=value:{'node':name,'generation':{
                **{'holder':'IAD','epoch':2,'operation_id':'d'*32},f:v},'effect_phase':'done','boot_ready':True}
            self.assertFalse(self.verify())
        self.store.handover_snapshot.return_value['revision']=10
        self.assertFalse(self.verify())
    def test_returning_primary_power_state_blocks_even_after_node_checks(self):
        self.provider.inspect.side_effect=[{'power_state':'stopped'},{'power_state':'running'}]
        self.assertFalse(self.verify())
    def test_live_kernel_marker_alone_does_not_prove_xray_runtime_ready(self):
        self.node.side_effect=lambda name:{'node':name,'generation':{
            'holder':'IAD','epoch':2,'operation_id':'d'*32},'effect_phase':'done','boot_ready':True,'runtime_ready':False}
        self.assertFalse(self.verify())
    def test_independent_readiness_requires_protected_exact_content(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'readiness.json'
            value={'source':'LAX','destination':'IAD',**{key:True for key in (
                'all_registered_writers_transactional','source_epoch_startup_guard_verified',
                'node_epoch_gate_verified','committed_authority_verified','independent_control_verified')}}
            raw=json.dumps(value).encode();path.write_bytes(raw);path.chmod(0o600)
            policy={'source_readiness_sha256':module.a.ha.digest(raw)}
            self.assertEqual(module.verify_readiness(policy,path),value)
            path.write_bytes(b'{}')
            with self.assertRaises(RuntimeError):module.verify_readiness(policy,path)
            policy['source_readiness_sha256']=module.a.ha.digest(b'{}')
            with self.assertRaises(RuntimeError):module.verify_readiness(policy,path)
    def test_healthy_or_ssh_reachable_primary_cannot_freeze(self):
        self.control.observe=Mock(return_value={'independent_primary_unhealthy':False,
                                               'independent_source_ssh_unavailable':True})
        with self.assertRaises(RuntimeError):self.control.freeze('d'*32,1,9)
        self.control.observe.return_value={'independent_primary_unhealthy':True,
                                          'independent_source_ssh_unavailable':False}
        with self.assertRaises(RuntimeError):self.control.freeze('d'*32,1,9)
        self.store.begin_handover.assert_not_called()
