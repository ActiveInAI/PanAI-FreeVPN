import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "scripts/refresh-client-metadata.py"


class RefreshMetadataTests(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location("refresh_metadata", SCRIPT)
        self.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.module)
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.source = Path(self.temp.name) / "config.json"
        self.public = self.source.with_name("public-config.json")
        self.source.write_text('{"inbounds": [], "outbounds": []}')
        self.source.chmod(0o644)

    def test_invalid_json_is_protected_before_parse_failure(self):
        self.source.write_text("{invalid")
        with self.assertRaises(json.JSONDecodeError):
            self.module.refresh_metadata(self.source)
        self.assertEqual(self.source.stat().st_mode & 0o777, 0o600)
        self.assertFalse(self.public.exists())

    def test_unchanged_public_content_recovers_permissions(self):
        self.module.refresh_metadata(self.source)
        original = self.public.read_text()
        self.public.chmod(0o666)
        self.module.refresh_metadata(self.source)
        self.assertEqual(self.public.read_text(), original)
        self.assertEqual(self.public.stat().st_mode & 0o777, 0o644)
        self.assertEqual(self.public.stat().st_uid, os.geteuid())

    def test_public_symlink_is_replaced_without_changing_target(self):
        target = self.source.with_name("unrelated")
        target.write_text("preserve")
        self.public.symlink_to(target)
        self.module.refresh_metadata(self.source)
        self.assertFalse(self.public.is_symlink())
        self.assertEqual(target.read_text(), "preserve")

    def test_export_never_contains_authentication(self):
        self.source.write_text(json.dumps({"outbounds": [{"tag": "USA-IAD-A1",
            "protocol": "vless", "settings": {"vnext": [{"address": "192.0.2.1",
            "port": 443, "users": [{"id": "test-secret"}]}]}}]}))
        self.module.refresh_metadata(self.source)
        self.assertNotIn("test-secret", self.public.read_text())


if __name__ == "__main__":
    unittest.main()
