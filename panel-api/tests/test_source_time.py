import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import panai_conn as conn


class SourceTime(unittest.TestCase):
    def test_same_instant(self):
        expected = conn._nginx_ts('18/Dec/2026:00:57:37 +0800')
        self.assertEqual(conn._xray_ts('2026/12/18 00:57:37', 'USA-LAX-A1'), expected)
        for code in ('USA-IAD-A1', 'NZL-AKL-A1'):
            self.assertEqual(conn._xray_ts('2026/12/17 16:57:37', code), expected)

    def test_invalid_event_cannot_become_last_seen(self):
        history = {}
        with patch.object(conn, '_is_public', return_value=True), patch.object(conn, '_no_record_uuids', return_value=set()):
            conn._ingest_xray('2026/13/99 23:59:59 from 192.0.2.1:234 accepted tcp:test.invalid:443 email: test', 'USA-LAX-A1', history)
        self.assertFalse(history)

    def test_distinct_events_keep_their_own_time(self):
        history = {}
        suffix = ' from 192.0.2.1:234 accepted tcp:test.invalid:443 email: test'
        with patch.object(conn, '_is_public', return_value=True), patch.object(conn, '_no_record_uuids', return_value=set()):
            conn._ingest_xray('2026/12/18 00:57:37'+suffix, 'USA-LAX-A1', history)
            conn._ingest_xray('2026/12/17 17:00:00'+suffix, 'USA-IAD-A1', history)
        rec=history['test']['ips']['192.0.2.1']
        self.assertEqual(rec['last']-rec['first'], 143)
        self.assertEqual(rec['count'], 2)
