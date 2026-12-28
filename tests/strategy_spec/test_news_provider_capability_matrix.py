"""Provider-rights gate tests for Rava News Intelligence.

These tests define the evidence and fail-closed production approval boundary.
"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "news-intelligence"))

from provider_capabilities import (
    ProviderCapabilityError,
    evaluate_provider_capability,
)


def provider_record(**overrides):
    record = {
        "provider_id": "example-provider",
        "reviewed_at": "2026-12-28",
        "evidence_refs": ["https://provider.example/terms"],
        "access_method": {
            "programmatic_access": "permitted",
            "method": "documented_api",
            "evidence_ref": "https://provider.example/api",
        },
        "content_rights": [
            {
                "content_type": "calendar_event",
                "collection": "permitted",
                "storage": "permitted",
                "translation": "permitted",
                "display": "permitted",
                "redistribution": "permitted",
                "evidence_ref": "https://provider.example/calendar-license",
            },
            {
                "content_type": "news_headline",
                "collection": "permitted",
                "storage": "permitted",
                "translation": "permitted",
                "display": "permitted",
                "redistribution": "permitted",
                "evidence_ref": "https://provider.example/news-license",
            },
            {
                "content_type": "article_body",
                "collection": "permitted",
                "storage": "permitted",
                "translation": "permitted",
                "display": "permitted",
                "redistribution": "permitted",
                "evidence_ref": "https://provider.example/article-license",
            },
        ],
        "historical_data": {
            "access": "full",
            "max_days": None,
            "storage": "permitted",
            "evidence_ref": "https://provider.example/history-license",
        },
    }
    record.update(overrides)
    return record


class ProviderCapabilityGateTests(unittest.TestCase):
    def test_unverified_programmatic_access_cannot_be_approved(self):
        record = provider_record(
            access_method={
                "programmatic_access": "unverified",
                "method": "website_interface",
                "evidence_ref": "https://provider.example/terms",
            }
        )
        result = evaluate_provider_capability(record)
        self.assertNotEqual(result["status"], "approved")
        self.assertIn("programmatic_access_unverified", result["reasons"])

    def test_missing_storage_or_display_rights_prevents_production_approval(self):
        for field in ("storage", "display"):
            with self.subTest(field=field):
                record = provider_record()
                record["content_rights"][0][field] = "unknown"
                result = evaluate_provider_capability(record)
                self.assertNotEqual(result["status"], "approved")
                self.assertIn(f"{field}_rights_unverified:calendar_event",
                              result["reasons"])

    def test_limited_history_is_reported_as_a_limit_not_full_history(self):
        record = provider_record(
            historical_data={
                "access": "limited",
                "max_days": 30,
                "storage": "permitted",
                "evidence_ref": "https://provider.example/limited-history",
            }
        )
        result = evaluate_provider_capability(record)
        self.assertEqual(result["status"], "approved_with_limits")
        self.assertEqual(result["limits"]["historical_max_days"], 30)
        self.assertNotEqual(result["limits"]["historical_access"], "full")

    def test_evaluation_requires_evidence_and_review_date(self):
        for field in ("evidence_refs", "reviewed_at"):
            with self.subTest(field=field):
                record = provider_record()
                record.pop(field)
                with self.assertRaises(ProviderCapabilityError):
                    evaluate_provider_capability(record)

    def test_content_types_have_independent_rights_and_translation_is_derivative(self):
        record = provider_record()
        record["content_rights"][1]["translation"] = "prohibited"
        result = evaluate_provider_capability(record)
        self.assertEqual(result["content_rights"]["calendar_event"]["translation"],
                         "permitted")
        self.assertEqual(result["content_rights"]["news_headline"]["translation"],
                         "prohibited")
        self.assertEqual(result["status"], "rejected")
        self.assertIn("translation_not_permitted:news_headline",
                      result["reasons"])

    def test_unknown_rights_never_default_to_permitted(self):
        record = provider_record()
        del record["content_rights"][0]["redistribution"]
        result = evaluate_provider_capability(record)
        self.assertNotEqual(result["status"], "approved")
        self.assertIn("redistribution_rights_unverified:calendar_event",
                      result["reasons"])


    def test_prohibited_programmatic_access_is_rejected(self):
        record = provider_record(
            access_method={
                "programmatic_access": "prohibited",
                "method": "website_interface",
                "evidence_ref": "https://provider.example/terms",
            }
        )
        result = evaluate_provider_capability(record)
        self.assertEqual(result["status"], "rejected")
        self.assertIn("programmatic_access_not_permitted", result["reasons"])

    def test_missing_entire_content_rights_matrix_stays_pending(self):
        result = evaluate_provider_capability(provider_record(content_rights=[]))
        self.assertEqual(result["status"], "pending_verification")
        self.assertIn("content_rights_unverified", result["reasons"])

    def test_limited_content_right_is_exposed_as_an_explicit_limit(self):
        record = provider_record()
        record["content_rights"][0]["storage"] = "limited"
        record["content_rights"][0]["limits"] = {
            "storage": "retain normalized metadata for no more than 30 days"
        }
        result = evaluate_provider_capability(record)
        self.assertEqual(result["status"], "approved_with_limits")
        self.assertIn(
            {
                "content_type": "calendar_event",
                "right": "storage",
                "detail": "retain normalized metadata for no more than 30 days",
            },
            result["limits"]["content_rights"],
        )

    def test_prohibited_historical_storage_rejects_historical_capability(self):
        record = provider_record()
        record["historical_data"]["storage"] = "prohibited"
        result = evaluate_provider_capability(record)
        self.assertEqual(result["status"], "rejected")
        self.assertIn("historical_storage_not_permitted", result["reasons"])

    def test_invalid_review_date_is_rejected(self):
        record = provider_record(reviewed_at="not-a-date")
        with self.assertRaises(ProviderCapabilityError):
            evaluate_provider_capability(record)

    def test_unsupported_rights_state_is_rejected_as_malformed_input(self):
        record = provider_record()
        record["content_rights"][0]["display"] = "probably"
        with self.assertRaises(ProviderCapabilityError):
            evaluate_provider_capability(record)


    def test_limited_right_without_exact_scope_remains_pending(self):
        record = provider_record()
        record["content_rights"][0]["storage"] = "limited"
        result = evaluate_provider_capability(record)
        self.assertEqual(result["status"], "pending_verification")
        self.assertIn("storage_limit_unverified:calendar_event", result["reasons"])

    def test_limited_programmatic_access_requires_explicit_scope(self):
        record = provider_record(
            access_method={
                "programmatic_access": "limited",
                "method": "documented_api",
                "evidence_ref": "https://provider.example/api",
            }
        )
        result = evaluate_provider_capability(record)
        self.assertEqual(result["status"], "pending_verification")
        self.assertIn("programmatic_access_limit_unverified", result["reasons"])


    def test_limited_historical_storage_requires_exact_retention_scope(self):
        record = provider_record()
        record["historical_data"]["storage"] = "limited"
        record["historical_data"]["storage_limit"] = "retain historical payload for 14 days"
        result = evaluate_provider_capability(record)
        self.assertEqual(result["status"], "approved_with_limits")
        self.assertEqual(
            result["limits"]["historical_storage"],
            "retain historical payload for 14 days",
        )

    def test_limited_historical_storage_without_scope_stays_pending(self):
        record = provider_record()
        record["historical_data"]["storage"] = "limited"
        result = evaluate_provider_capability(record)
        self.assertEqual(result["status"], "pending_verification")
        self.assertIn("historical_storage_limit_unverified", result["reasons"])


    def test_internal_research_right_is_reported_without_blocking_other_provider_capabilities(self):
        record = provider_record()
        result = evaluate_provider_capability(record)
        self.assertEqual(result["status"], "approved")
        self.assertEqual(
            result["content_rights"]["news_headline"]["internal_research"],
            "unknown",
        )
        self.assertEqual(
            result["content_rights"]["news_headline"]["internal_research_status"],
            "pending_verification",
        )
        record["content_rights"][1]["internal_research"] = "permitted"
        result = evaluate_provider_capability(record)
        self.assertEqual(result["status"], "approved")
        self.assertEqual(
            result["content_rights"]["news_headline"]["internal_research"],
            "permitted",
        )
        self.assertEqual(
            result["content_rights"]["news_headline"]["internal_research_status"],
            "approved",
        )
        record["content_rights"][1]["internal_research"] = "prohibited"
        result = evaluate_provider_capability(record)
        self.assertEqual(result["status"], "approved")
        self.assertEqual(
            result["content_rights"]["news_headline"]["internal_research_status"],
            "rejected",
        )

    def test_complete_documented_rights_can_be_approved(self):
        result = evaluate_provider_capability(provider_record())
        self.assertEqual(result["status"], "approved")
        self.assertEqual(
            result["content_rights"]["calendar_event"]["evidence_ref"],
            "https://provider.example/calendar-license",
        )
        self.assertEqual(
            result["historical_data"]["evidence_ref"],
            "https://provider.example/history-license",
        )


if __name__ == "__main__":
    unittest.main()
