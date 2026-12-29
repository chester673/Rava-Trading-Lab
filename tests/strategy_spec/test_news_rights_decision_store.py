"""Behavioral tests for immutable RNI rights decision validation."""
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "news-intelligence"))

from rights_decision_store import RightsDecisionRecord, validate_rights_decision


def valid_record(**overrides):
    now = datetime(2026, 12, 29, 3, 0, tzinfo=timezone.utc)
    values = dict(
        decision_id="decision-version-1",
        decision_series_id="decision-series-1",
        provider_id="provider",
        provider_item_id="item-1",
        source_revision="revision-1",
        source_contract_version="rni-canonical-source-v1",
        source_title_hash="a" * 64,
        source_body_hash="b" * 64,
        rights_classification={
            "collection": "permitted", "storage": "permitted",
            "internal_research": "permitted", "translation": "permitted",
            "display": "unknown", "redistribution": "prohibited",
        },
        scope={"action": "translate", "target_language": "fa"},
        authorization_document_ref="urn:license:approved-1",
        approver_id="approver-1",
        issued_at=now,
        expires_at=now + timedelta(hours=1),
        recorded_by="rights-admin",
        correlation_id="corr-1",
    )
    values.update(overrides)
    return RightsDecisionRecord(**values)


class RightsDecisionValidationTests(unittest.TestCase):
    def test_accepts_exact_source_scoped_internal_translation_approval(self):
        validate_rights_decision(valid_record())

    def test_rejects_missing_internal_research_permission(self):
        record = valid_record(rights_classification={
            "collection": "permitted", "storage": "permitted",
            "internal_research": "unknown", "translation": "permitted",
            "display": "unknown", "redistribution": "prohibited",
        })
        with self.assertRaises(PermissionError):
            validate_rights_decision(record)

    def test_rejects_unknown_right_fields_instead_of_ignoring_them(self):
        rights = dict(valid_record().rights_classification)
        rights["commercial_reuse"] = "permitted"
        with self.assertRaises(ValueError):
            validate_rights_decision(valid_record(rights_classification=rights))

    def test_rejects_noncanonical_digest_and_future_contract(self):
        with self.assertRaises(ValueError):
            validate_rights_decision(valid_record(source_title_hash="A" * 64))
        with self.assertRaises(ValueError):
            validate_rights_decision(valid_record(source_contract_version="rni-canonical-source-v2"))

    def test_rejects_naive_or_inverted_validity_window(self):
        now = datetime(2026, 12, 29, 3, 0)
        with self.assertRaises(ValueError):
            validate_rights_decision(valid_record(issued_at=now))
        with self.assertRaises(ValueError):
            validate_rights_decision(valid_record(expires_at=valid_record().issued_at))


if __name__ == "__main__":
    unittest.main()
