from pathlib import Path
import sys
import unittest
from unittest.mock import Mock,patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'panel-api'))
import panai_ha_state as state


class StartupReconciliationTests(unittest.TestCase):
    def setUp(self):
        self.backend=Mock();self.backend.client.request.return_value=({'holder':'LAX','epoch':1},b'')
    def test_confirmed_pending_commit_is_reconciled_after_current_role_check(self):
        events=[];self.backend.guard.side_effect=lambda value:events.append('role')
        self.backend.reconcile.side_effect=lambda:events.append('receipt')
        with patch.object(state,'get_backend',return_value=self.backend),patch.object(state.os.path,'lexists',return_value=False):state.prepare_startup()
        self.assertEqual(events,['role','receipt'])
    def test_fenced_or_stale_role_cannot_recover_projection(self):
        with patch.object(state,'get_backend',return_value=self.backend),patch.object(state.os.path,'lexists',return_value=True):
            with self.assertRaises(state.StateBlocked):state.prepare_startup()
        self.backend.reconcile.assert_not_called()
        self.backend.guard.side_effect=state.StateBlocked('stale role')
        with patch.object(state,'get_backend',return_value=self.backend),patch.object(state.os.path,'lexists',return_value=False):
            with self.assertRaises(state.StateBlocked):state.prepare_startup()
        self.backend.reconcile.assert_not_called()
    def test_unknown_receipt_stays_blocked_without_commit_replay(self):
        self.backend.reconcile.side_effect=RuntimeError('fixture unknown receipt')
        with patch.object(state,'get_backend',return_value=self.backend),patch.object(state.os.path,'lexists',return_value=False):
            with self.assertRaises(state.StateBlocked):state.prepare_startup()
        self.assertEqual(self.backend.client.request.call_args.args,('status',))
