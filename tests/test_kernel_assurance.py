"""Offline checks for per-node fingerprint comparisons."""
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'panel-api'))
import panai_kernel as kernel


def node(code, key, private):
    return dict(code=code, ok=True, inbounds=[
        dict(protocol="vless", security="reality", reality=dict(privateKey_fp=private),
             encryption=dict(key_fp=key, post_quantum=True)),
        dict(protocol="vless", security="tls", encryption=dict(key_fp=key, post_quantum=True)),
    ])


class KernelAssuranceTests(unittest.TestCase):
    def check_rows(self, *rows):
        with patch.object(kernel, 'CFG', {'nodes': rows}), patch.object(kernel, '_probe', lambda r: r), \
                patch.object(kernel, '_CACHE', {'data': None, 'at': 0}):
            return kernel.kernel_view(force=True)['assurance']

    def test_two_listeners_per_node(self):
        a = self.check_rows(node('A', 'a', 'p'), node('B', 'b', 'q'), node('C', 'c', 'r'))
        self.assertTrue(a['keys_distinct'])
        self.assertEqual(a['shared_keys'], {})
        self.assertEqual(a['local_repeats'], 3)
        self.assertEqual(a['post_quantum_nodes'], ['A', 'B', 'C'])

    def test_every_vless_inbound_must_confirm_post_quantum(self):
        partial = node("partial", "key", "private")
        partial["inbounds"][1]["encryption"]["post_quantum"] = False
        self.assertEqual(self.check_rows(partial)["post_quantum_nodes"], [])
        self.assertIsNone(self.check_rows(dict(ok=True, code="empty", inbounds=[]))["keys_distinct"])

    def test_real_cross_node_collision_retains_unique_codes(self):
        a = self.check_rows(node('B', 'common', 'p'), node('A', 'common', 'q'))
        self.assertFalse(a['keys_distinct'])
        self.assertEqual(a['shared_keys'], {'common': ['A', 'B']})
        self.assertEqual(a['local_repeats'], 0)

    def test_reality_private_key_and_mixed_fields(self):
        a = self.check_rows(node('A', 'a', 'p'), node('B', 'b', 'p'), node('C', 'p', 'q'))
        self.assertEqual(a['shared_keys'], {'p': ['A', 'B', 'C']})

    def test_missing_evidence_never_reports_success(self):
        for rows in [[], [node('A', 'a', None)], [node('A', None, 'p')],
                     [node('A', 'a', 'p'), dict(code='B', ok=False)],
                     [node('A', 'a', 'p'), node('A', 'b', 'q')]]:
            self.assertIsNone(self.check_rows(*rows)['keys_distinct'])

    def test_collision_takes_priority_over_missing_data(self):
        a = self.check_rows(node('A', 'a', 'p'), node('B', 'a', 'q'), dict(code='C', ok=False))
        self.assertFalse(a['keys_distinct'])
        self.assertEqual(a['shared_keys'], {'a': ['A', 'B']})
