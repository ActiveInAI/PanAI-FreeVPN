import importlib.util
from pathlib import Path
import unittest
ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('watch',ROOT/'server/standby/panel-ha-watch.py')
w=importlib.util.module_from_spec(spec);spec.loader.exec_module(w)
class WatchTests(unittest.TestCase):
    def test_healthy_primary_does_not_trigger_transition(self):self.assertEqual(w.decision({},True,False,500),'healthy')
    def test_startup_grace_and_confirmed_unavailability(self):
        self.assertEqual(w.decision({'unavailable_since':400},False,False,500),'observe')
        self.assertEqual(w.decision({'unavailable_since':100},False,False,500),'takeover')
    def test_unknown_attempt_never_replays_even_if_primary_recovers(self):
        for phase in ['attempt_pending','requires_reconciliation']:
            self.assertEqual(w.decision({'phase':phase},True,False,500),'reconcile')
    def test_existing_active_marker_prevents_duplicate_takeover(self):self.assertEqual(w.decision({},False,True,500),'active')
