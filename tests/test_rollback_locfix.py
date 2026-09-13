import importlib.util
from pathlib import Path
import tempfile
import unittest

path = Path(__file__).resolve().parents[1]/'server/nginx/rollback-locfix.py'
spec = importlib.util.spec_from_file_location('rollback_locfix', path)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class RollbackTests(unittest.TestCase):
    def test_routes_removed_without_touching_subscription_or_health(self):
        kept = 'server {\n  location / { try_files $uri =404; }\n  location = /healthz { return 200; }\n'
        routes = '  location ~ "^/loc/[0-9a-f]{32}$" {\n    proxy_pass http://backend;\n  }\n  location = /loc/report {\n    client_max_body_size 8k;\n  }\n'
        self.assertEqual(module.strip_locations(kept+routes+'}\n'), kept+'}\n')

    def test_guard_restores_original_deny_rule(self):
        before = 'map $uri $panai_loc {\n default 0;\n "~^/loc/" 1;\n}\nmap "$panai_ua_ok$panai_internal$panai_loc" $panai_sub_allow {\n default 1;\n "000" 0;\n}\n'
        after = module.strip_exemption(before)
        self.assertNotIn('panai_loc', after)
        self.assertIn('"00" 0;', after)
        self.assertIn('default 1;', after)

    def test_unknown_shape_fails_closed(self):
        with self.assertRaises(ValueError):
            module.strip_locations('location /loc/ { proxy_pass http://backend; }')

    def test_symlink_live_and_backup_cannot_hide_route(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); conf = root/'conf.d'; sites = root/'sites-available'
            conf.mkdir(); sites.mkdir()
            live = sites/'panai-sub'; live.write_text('server {\n  location /loc/ {\n    proxy_pass http://backend;\n  }\n}\n')
            (conf/'panai-sub.conf').symlink_to(live)
            (conf/'panai-sub.conf.bak-locfix-old').symlink_to(live)
            (conf/'panai-sub-guard.conf').write_text('map "$panai_ua_ok$panai_internal" $panai_sub_allow {\n "00" 0;\n}\n')
            paths, original, planned = module.plan(conf)
            self.assertEqual(paths[0], live)
            self.assertIn(b'/loc/', original[0])
            self.assertNotIn(b'/loc/', planned[0])
            self.assertIn('/loc/', live.read_text())  # planning is read-only

    def test_idempotent(self):
        text = 'server {\n  location / { try_files $uri =404; }\n}\n'
        self.assertEqual(module.strip_locations(text), text)


if __name__ == '__main__':
    unittest.main()
