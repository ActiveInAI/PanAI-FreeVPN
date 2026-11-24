import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location('server_failover', Path(__file__).resolve().parents[1] / 'scripts/server-vpn-failover.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class FailoverTests(unittest.TestCase):
    def test_primary_failure_switches_to_first_healthy_backup(self):
        self.assertEqual(m.select_node({'USA-LAX-A1', 'NZL-AKL-A1'}, 'USA-IAD-A1', 0), 'USA-LAX-A1')

    def test_primary_recovery_requires_two_successes(self):
        healthy = {'USA-IAD-A1', 'USA-LAX-A1'}
        self.assertEqual(m.select_node(healthy, 'USA-LAX-A1', 1), 'USA-LAX-A1')
        self.assertEqual(m.select_node(healthy, 'USA-LAX-A1', 2), 'USA-IAD-A1')

    def test_failed_backup_is_not_retained_during_recovery(self):
        self.assertEqual(m.select_node({'NZL-AKL-A1'}, 'USA-LAX-A1', 0), 'NZL-AKL-A1')

    def test_all_failed_does_not_report_a_healthy_node(self):
        self.assertIsNone(m.select_node(set(), 'USA-IAD-A1', 0))


if __name__ == '__main__':
    unittest.main()
