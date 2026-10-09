import copy
from pathlib import Path
import sys
import unittest

ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'panel-api'))
import panai_ha_config as cfg
import panai_ha_state as state


class SharedConfigTests(unittest.TestCase):
    def setUp(self):
        self.local={'node_ssh_key':'/fixture/IAD/private-key','sub_dir':'/fixture/sub',
            'nodes':[{'code':'USA-LAX-A1','address':'192.0.2.1','local':False,'sni':'old'},
                     {'code':'USA-IAD-A1','address':'192.0.2.2','local':True,'sni':'old'}]}
        self.shared={'roles':{'business':['USA-LAX-A1']},'no_record_names':['private-fixture'],
            'nodes':[{'code':'USA-LAX-A1','address':'192.0.2.1','sni':'new'},
                     {'code':'USA-IAD-A1','address':'192.0.2.2','sni':'new'}]}
    def test_shared_business_updates_preserve_native_host_paths_and_local_node(self):
        result=cfg.merge(self.local,self.shared)
        self.assertEqual(result['node_ssh_key'],self.local['node_ssh_key'])
        self.assertEqual(result['sub_dir'],self.local['sub_dir'])
        self.assertFalse(result['nodes'][0]['local']);self.assertTrue(result['nodes'][1]['local'])
        self.assertEqual(result['nodes'][1]['sni'],'new')
        self.assertNotIn('local',self.shared['nodes'][0])
    def test_shared_config_cannot_redirect_host_paths_or_change_local_identity(self):
        for shared in (dict(self.shared,node_ssh_key='/unexpected'),dict(self.shared,nodes=[])):
            with self.assertRaises(state.StateBlocked):cfg.merge(self.local,shared)
        changed=copy.deepcopy(self.shared);changed['nodes'][1]['address']='192.0.2.3'
        with self.assertRaises(state.StateBlocked):cfg.merge(self.local,changed)
    def test_business_projection_excludes_host_paths_and_local_flags(self):
        source=dict(self.local,**{'roles':self.shared['roles']})
        projected=cfg.business(source)
        self.assertNotIn('node_ssh_key',projected);self.assertNotIn('sub_dir',projected)
        self.assertNotIn('local',projected['nodes'][1])
