import sys
from pathlib import Path
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'panel-api'))
import panai_identity

UID='11111111-1111-4111-8111-111111111111'


class ForwardingAliasTests(unittest.TestCase):
    def test_committed_anonymous_alias_survives_account_rename_and_maps_legacy_statistics(self):
        meta={'name':'fixture-renamed','node_email_alias':'opaque-fixture'}
        self.assertEqual(panai_identity.email_for(UID,meta),'opaque-fixture')
        index=panai_identity.build_index({UID:meta})
        self.assertEqual(index['opaque-fixture'],UID)
        self.assertEqual(index['fixture-renamed'],UID)
        self.assertEqual(index[UID],UID)
    def test_invalid_explicit_alias_never_falls_back_to_logging_the_account_name(self):
        for alias in ('',UID,'unsafe alias',' padded ','x'*81,None,123):
            if alias is None:continue
            with self.assertRaises(ValueError):panai_identity.email_for(UID,{'name':'fixture','node_email_alias':alias})
    def test_existing_named_accounts_keep_their_original_identity_rule(self):
        self.assertEqual(panai_identity.email_for(UID,{'name':'fixture'}),'fixture')
        self.assertEqual(panai_identity.email_for(UID,{'name':'unsafe name'}),UID)
