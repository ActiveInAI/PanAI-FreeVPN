import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).parents[1]/'panel-api'))
import panai_ha_effects as effects

class SubscriptionPermissions(unittest.TestCase):
    def test_explicit_worker_group_and_distro_identity(self):
        self.assertEqual(effects.nginx_group_name('user nginx;\nworker_processes auto;'),'nginx')
        self.assertEqual(effects.nginx_group_name('user www-data;'),'www-data')
        self.assertEqual(effects.nginx_group_name('user nginx subscription-readers;'),'subscription-readers')
        self.assertEqual(effects.nginx_group_name('# user root;\nuser nginx;'),'nginx')
        for text in ('# user nginx;','user nginx;\nuser www-data;','user $ENV;'):
            with self.assertRaises(RuntimeError):effects.nginx_group_name(text)
    def test_content_alone_cannot_acknowledge_unreadable_subscription(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);executor=effects.Executor('USA-LAX-A1',root/'config',root)
            payload={'subid':'u12345678','links':'fixture','config':'{}','present':True}
            self.assertTrue(executor.subscription(payload))
            with patch.object(effects,'subscription_gid',return_value=os.getgid()+1):
                self.assertFalse(executor.inspect_subscription(payload))
            (root/'u12345678').chmod(0o600)
            self.assertFalse(executor.inspect_subscription(payload))
            (root/'u12345678').chmod(0o644)
            self.assertFalse(executor.inspect_subscription(payload))
            self.assertTrue(executor.subscription(payload))
            self.assertEqual((root/'u12345678').stat().st_mode&0o777,0o640)
            self.assertEqual((root/'u12345678.json').stat().st_mode&0o777,0o640)
