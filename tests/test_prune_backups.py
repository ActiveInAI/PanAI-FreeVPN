import importlib.util
import os
import pathlib
import tempfile
import time
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("prune_backups", ROOT / "scripts/prune-backups.py")
P = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(P)


def _ymd(days_ago):
    return time.strftime("%Y%m%d", time.localtime(time.time() - days_ago * 86400))


class RetentionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.d = pathlib.Path(self.tmp.name)

    def touch(self, name, days_ago=None):
        p = self.d / name
        p.write_text("x")
        if days_ago is not None:
            t = time.time() - days_ago * 86400
            os.utime(p, (t, t))
        return p

    def test_default_policy_is_seven_days_unlimited_count(self):
        self.assertEqual(P.MAX_AGE_DAYS, 7)
        self.assertEqual(P.KEEP, 0)

    def test_everything_within_week_kept_even_beyond_three(self):
        for i in range(5):
            self.touch(f"config.json.bak-x{i}-{_ymd(i)}")
        drop, hold = P.plan([str(self.d)])
        self.assertEqual(drop, [])
        self.assertEqual(len(hold), 5)

    def test_older_than_week_dropped_by_name_date_not_mtime(self):
        # cp -p 保留源 mtime:名里日期是 10 天前,mtime 却是刚才 —— 必须按名里日期删
        old = self.touch(f"panai_alert.py.bak-policy-{_ymd(10)}")
        fresh = self.touch(f"panai_alert.py.bak-osver-{_ymd(1)}", days_ago=30)
        drop, hold = P.plan([str(self.d)])
        self.assertEqual([e for e, _ in drop], [old])
        self.assertEqual([e for e, _ in hold], [fresh])

    def test_deploy_backup_dirs_are_covered_by_mtime(self):
        old = self.d / ".deploy-backup-abc123"; old.mkdir()
        t = time.time() - 9 * 86400; os.utime(old, (t, t))
        new = self.d / ".deploy-backup-def456"; new.mkdir()
        drop, hold = P.plan([str(self.d)])
        self.assertEqual([e for e, _ in drop], [old])
        self.assertIn(new, [e for e, _ in hold])

    def test_explicit_keep_still_caps_count(self):
        for i in range(4):
            self.touch(f"config.json.bak-x{i}-{_ymd(i)}")
        drop, hold = P.plan([str(self.d)], keep=3)
        self.assertEqual(len(drop), 1)
        self.assertEqual(len(hold), 3)

    def test_live_file_never_matched(self):
        self.touch("config.json")
        self.touch("panai_alert.py")
        drop, hold = P.plan([str(self.d)])
        self.assertEqual((drop, hold), ([], []))


if __name__ == "__main__":
    unittest.main()
