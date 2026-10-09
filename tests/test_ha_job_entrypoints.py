import base64
import importlib.util
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'panel-api'))
import panai_ha_gate
import panai_ha_state


def load_job(name):
    spec=importlib.util.spec_from_file_location('fixture_job_'+name,ROOT/'panel-api'/ (name+'.py'))
    module=importlib.util.module_from_spec(spec)
    with patch.object(panai_ha_gate,'acquire_writer_lease',return_value=None):spec.loader.exec_module(module)
    return module


class HaJobEntrypointTests(unittest.TestCase):
    def test_sentinel_dry_main_compiles_remote_probe_and_does_not_write_or_notify(self):
        job=load_job('encryption_sentinel');job.DRY='1'
        node={'code':'USA-LAX-A1','address':'93.179.112.188','local':True,
              'pbk':'fixture-public','sni':'example.invalid','sid':'00000001'}
        cfg={'nodes':[node]}
        def run(command,**kwargs):
            probe=base64.b64decode(command.split()[1]);compile(probe,'remote-public-parameter-probe','exec')
            self.assertNotIn(b"['/usr/local/bin/xray'",probe)
            self.assertNotIn('privateKey',command)
            return subprocess.CompletedProcess(command,0,stdout='fixture-public|example.invalid|00000001|fixture-digest',stderr='')
        with patch.object(job._shared_cfg,'load',return_value=cfg),patch.object(job._state,'enabled',return_value=False),\
             patch.object(job.os.path,'exists',return_value=False),patch.object(job.subprocess,'run',side_effect=run),\
             patch.object(job._state,'save') as save,patch.object(job.urllib.request,'urlopen') as notify,\
             patch('builtins.print') as output:
            job.main();save.assert_not_called();notify.assert_not_called()
            self.assertIn('无漂移',str(output.call_args_list))
    def test_job_main_never_reports_success_when_canonical_commit_is_blocked(self):
        for name in ('encryption_sentinel','consistency_check','regenerate_subscriptions'):
            job=load_job(name)
            with patch.object(job,'_cycle',side_effect=panai_ha_state.StateBlocked('fixture unconfirmed commit')),\
                 patch('builtins.print') as output:
                with self.assertRaises(panai_ha_state.StateBlocked):job.main()
                output.assert_not_called()
