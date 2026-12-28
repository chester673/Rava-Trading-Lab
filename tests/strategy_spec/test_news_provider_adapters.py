"""Provider boundary and rights-gate tests for RNI adapters."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "news-intelligence"))

from news_contracts import NewsContractError
from provider_capabilities import evaluate_provider_capability
from providers.base import ProviderItem, normalize_provider_item, resolve_translation_rights
from providers.simulator import FixtureNewsProvider


def approved_capability():
    return {
        "provider_id": "fixture",
        "reviewed_at": "2026-12-28",
        "evidence_refs": ["fixture://terms"],
        "access_method": {
            "programmatic_access": "permitted",
            "method": "test_fixture",
            "evidence_ref": "fixture://access",
        },
        "content_rights": [{
            "content_type": "news_article",
            "collection": "permitted",
            "storage": "permitted",
            "internal_research": "unknown",
            "translation": "permitted",
            "display": "permitted",
            "redistribution": "prohibited",
            "evidence_ref": "fixture://rights",
        }],
        "historical_data": {
            "access": "unavailable",
            "storage": "unknown",
            "max_days": None,
        },
    }


class ProviderAdapterTests(unittest.TestCase):
    def test_normalization_maps_provider_payload_to_canonical_article(self):
        raw = {
            "provider_item_id": "story-7",
            "revision_id": "r1",
            "revision_sequence": 1,
            "language": "en",
            "title": "Inflation eases",
            "text": "The latest report showed slower inflation.",
            "url": "https://provider.example/story/7",
            "published": "2026-12-28T07:00:00Z",
            "updated": "2026-12-28T07:01:00Z",
        }
        record = normalize_provider_item(
            ProviderItem(kind="article", payload=raw),
            provider_id="fixture",
            connector_version="1.0.0",
            first_seen_at="2026-12-28T07:02:00Z",
            rights_classification={
                "collection": "permitted", "storage": "permitted",
                "internal_research": "unknown", "translation": "permitted", "display": "permitted",
                "redistribution": "prohibited",
            },
        )
        self.assertEqual(record["provider_id"], "fixture")
        self.assertEqual(record["headline"], "Inflation eases")
        self.assertEqual(record["published_at"], "2026-12-28T07:00:00Z")
        self.assertEqual(record["first_seen_at"], "2026-12-28T07:02:00Z")
        self.assertEqual(record["connector_version"], "1.0.0")

    def test_unapproved_provider_cannot_be_activated(self):
        capability = approved_capability()
        capability["content_rights"][0]["storage"] = "unknown"
        provider = FixtureNewsProvider("fixture", [], capability=capability)
        self.assertFalse(provider.is_enabled())
        with self.assertRaises(PermissionError):
            provider.assert_enabled()

    def test_provider_activation_requires_rights_for_exact_content_type(self):
        capability = approved_capability()
        provider = FixtureNewsProvider("fixture", [], capability=capability, content_type="economic_calendar")
        self.assertFalse(provider.is_enabled())
        with self.assertRaises(PermissionError):
            provider.assert_enabled()

    def test_provider_batch_contains_cursor_fetch_time_and_coverage(self):
        provider = FixtureNewsProvider("fixture", [], next_cursor="next")
        batch = provider.fetch_updates(None)
        self.assertEqual(batch.next_cursor, "next")
        self.assertTrue(batch.fetched_at)
        self.assertEqual(batch.coverage_status, "complete")

    def test_adapter_rejects_unknown_kind_and_malformed_payload(self):
        with self.assertRaises(NewsContractError):
            normalize_provider_item(
                ProviderItem(kind="mystery", payload={}),
                provider_id="fixture",
                connector_version="1.0.0",
                first_seen_at="2026-12-28T07:02:00Z",
                rights_classification={},
            )


    def test_payload_cannot_override_reviewed_collection_and_storage_rights(self):
        capability = approved_capability()
        capability["content_rights"][0]["storage"] = "prohibited"
        provider = FixtureNewsProvider(
            "fixture",
            [{
                "kind": "article",
                "provider_item_id": "story-8",
                "revision_id": "r1",
                "revision_sequence": 1,
                "source_language": "en",
                "headline": "Rights spoof",
                "body": "Payload claims permission.",
                "canonical_url": "https://provider.example/story/8",
                "content_hash": "8" * 64,
                "published_at": "2026-12-28T07:00:00Z",
                "rights_classification": {
                    "collection": "permitted", "storage": "permitted",
                    "internal_research": "unknown", "translation": "permitted", "display": "permitted",
                    "redistribution": "permitted",
                },
            }],
            capability=capability,
        )
        self.assertFalse(provider.is_enabled())
        with self.assertRaises(PermissionError):
            provider.assert_enabled()

    def test_capability_identity_must_match_provider_identity(self):
        capability = approved_capability()
        capability["provider_id"] = "different-provider"
        provider = FixtureNewsProvider("fixture", [], capability=capability)
        self.assertFalse(provider.is_enabled())


    def test_collection_storage_resolution_keeps_internal_research_unknown_by_default(self):
        from providers.base import resolve_collection_storage_rights
        rights = resolve_collection_storage_rights(
            approved_capability(), provider_id="fixture", content_type="news_article"
        )
        self.assertEqual(rights["collection"], "permitted")
        self.assertEqual(rights["storage"], "permitted")
        self.assertEqual(rights["internal_research"], "unknown")

    def test_translation_requires_explicit_translation_and_storage_rights(self):
        rights = resolve_translation_rights(
            approved_capability(), provider_id="fixture", content_type="news_article"
        )
        self.assertEqual(rights["translation"], "permitted")
        self.assertEqual(rights["storage"], "permitted")

    def test_translation_rights_fail_closed_for_unknown_or_limited_permissions(self):
        for state in ("unknown", "unverified", "limited", "prohibited"):
            capability = approved_capability()
            capability["content_rights"][0]["translation"] = state
            with self.subTest(state=state):
                with self.assertRaises(PermissionError):
                    resolve_translation_rights(
                        capability, provider_id="fixture", content_type="news_article"
                    )

        for field in ("collection", "storage"):
            capability = approved_capability()
            capability["content_rights"][0][field] = "unknown"
            with self.subTest(field=field):
                with self.assertRaises(PermissionError):
                    resolve_translation_rights(
                        capability, provider_id="fixture", content_type="news_article"
                    )

    def test_translation_rights_require_exact_provider_and_content_identity(self):
        capability = approved_capability()
        with self.assertRaises(PermissionError):
            resolve_translation_rights(
                capability, provider_id="other", content_type="news_article"
            )
        with self.assertRaises(PermissionError):
            resolve_translation_rights(
                capability, provider_id="fixture", content_type="article"
            )


if __name__ == "__main__":
    unittest.main()
