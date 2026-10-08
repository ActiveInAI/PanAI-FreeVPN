import ast
from pathlib import Path
import unittest
import panai_conn

class LegacyDashboardPrivacyTests(unittest.TestCase):
    def test_existing_and_new_private_accounts_excluded_from_legacy_aggregation(self):
        path=Path(__file__).resolve().parents[1]/'gen_dashboard.py'
        tree=ast.parse(path.read_text())
        function=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='visible_roster')
        scope={'hidden_from_panel':panai_conn.hidden_from_panel}
        exec(compile(ast.Module(body=[function],type_ignores=[]),str(path),'exec'),scope)
        groups=['CTO专用','全栈专用','架构专用','AI专用','管理专用','首席专用']
        roster={str(i):{'name':g+'-new','current_usage_GB':100} for i,g in enumerate(groups)}
        roster['ordinary']={'name':'开发专用-003','current_usage_GB':7}
        result=scope['visible_roster'](roster,{'panel_hidden_groups':groups})
        self.assertEqual(list(result),['ordinary'])
        self.assertEqual(sum(m['current_usage_GB'] for m in result.values()),7)
        self.assertEqual(len(roster),7)
