# SPDX-License-Identifier: AGPL-3.0-or-later
"""pin-firewall: tables that belong to ufw and fail2ban are left to their owners."""
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('pin_firewall', ROOT / 'scripts' / 'pin-firewall.py')
pin = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pin)


class Guard:
    """Stands in for a node guard that does not pin fail2ban's table."""
    @staticmethod
    def foreign(item):
        return pin._table_of(item) == ('inet', 'f2b-table')


def table(family, name):
    return {'table': {'family': family, 'name': name, 'handle': 1}}


def rule(family, name, expr):
    return {'rule': {'family': family, 'table': name, 'chain': 'c', 'handle': 9, 'expr': expr}}


RULES = {'nftables': [
    {'metainfo': {'version': '1.0.9'}},
    table('inet', 'panai_gate'),
    {'set': {'family': 'inet', 'table': 'panai_gate', 'name': 'block4', 'type': 'ipv4_addr', 'elem': ['192.0.2.1']}},
    {'set': {'family': 'inet', 'table': 'panai_gate', 'name': 'up4', 'type': 'ipv4_addr', 'flags': ['dynamic'], 'elem': ['192.0.2.2']}},
    {'chain': {'family': 'inet', 'table': 'panai_gate', 'name': 'c'}},
    rule('inet', 'panai_gate', [{'drop': None}]),
    table('ip', 'filter'),
    {'chain': {'family': 'ip', 'table': 'filter', 'name': 'c'}},
    rule('ip', 'filter', [{'xt': {'type': 'match', 'name': 'limit'}}, {'accept': None}]),
    table('ip', 'plain'),
    {'chain': {'family': 'ip', 'table': 'plain', 'name': 'c'}},
    rule('ip', 'plain', [{'accept': None}]),
    table('inet', 'f2b-table'),
    {'set': {'family': 'inet', 'table': 'f2b-table', 'name': 'addr-set-sshd', 'type': 'ipv4_addr', 'elem': ['192.0.2.3']}},
]}


class PinFirewall(unittest.TestCase):
    def test_lax_runs_under_its_provider_hostname(self):
        self.assertEqual(pin.NODES['ideal-machine-1.localdomain'], 'panai-lax')
        self.assertEqual(sorted(pin.NODES.values()), ['panai-akl', 'panai-iad', 'panai-lax'])

    def test_xt_and_guard_foreign_tables_are_left_to_their_owners(self):
        self.assertEqual(pin.external(RULES, Guard), {('ip', 'filter'), ('inet', 'f2b-table')})
        kept = pin.tables(pin.strip(RULES, pin.external(RULES, Guard)))
        self.assertEqual(kept, ['inet panai_gate', 'ip plain'])          # a pure-nft ip table is still stored

    def test_guard_without_foreign_tables_changes_nothing(self):
        class Plain:
            pass
        plain = {'nftables': [item for item in RULES['nftables'] if pin._table_of(item) != ('ip', 'filter')]}
        self.assertEqual(pin.external(plain, Plain), set())
        self.assertEqual(pin.strip(plain, set()), plain)

    def test_snapshot_never_carries_foreign_objects_or_dynamic_members(self):
        commands = pin.loadable(pin.strip(RULES, pin.external(RULES, Guard)))['nftables']
        text = repr(commands)
        self.assertNotIn('f2b-table', text)
        self.assertNotIn("'xt'", text)
        self.assertNotIn('192.0.2.2', text)                              # accounting member
        self.assertNotIn('192.0.2.3', text)                              # fail2ban member
        self.assertIn('192.0.2.1', text)                                 # static blocklist member is kept
        self.assertEqual(commands[:4], [{'add': {'table': {'family': 'inet', 'name': 'panai_gate'}}},
                                        {'delete': {'table': {'family': 'inet', 'name': 'panai_gate'}}},
                                        {'add': {'table': {'family': 'ip', 'name': 'plain'}}},
                                        {'delete': {'table': {'family': 'ip', 'name': 'plain'}}}])


if __name__ == '__main__':
    unittest.main()
