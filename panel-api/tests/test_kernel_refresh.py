import concurrent.futures
import sys
import time
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import panai_kernel as kernel


class KernelRefreshTests(unittest.TestCase):
    def test_concurrent_cold_requests_share_one_fleet_probe(self):
        nodes=[{'code':'fixture-'+str(i)} for i in range(4)]
        def probe(node):
            time.sleep(.02)
            return {'code':node['code'],'ok':True,'inbounds':[]}
        with patch.object(kernel,'CFG',{'nodes':nodes}), \
                patch.object(kernel,'_CACHE',{'data':None,'at':0}), \
                patch.object(kernel,'_probe',side_effect=probe) as call:
            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                rows=list(pool.map(lambda _:kernel.kernel_view(),range(4)))
        self.assertEqual(call.call_count,4)
        self.assertTrue(all(r['assurance']['nodes_ok']==4 for r in rows))
