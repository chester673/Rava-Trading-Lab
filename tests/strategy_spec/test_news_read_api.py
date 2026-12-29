"""Read-only RNI service authorization and rights-gate tests."""
import asyncio
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "news-intelligence"))

from read_api import NewsReadAccessError, NewsReadService
from source_contract import canonical_source_fields


def source_record(**rights):
    classification = {
        "collection": "permitted", "storage": "permitted",
        "internal_research": "unknown", "translation": "permitted", "display": "permitted",
        "redistribution": "permitted",
    }
    classification.update(rights)
    return {
        "provider_id": "licensed-fixture",
        "provider_item_id": "story-1",
        "revision_id": "rev-2",
        "revision_sequence": 2,
        "source_language": "en",
        "headline": "Fixture headline",
        "body": "Fixture body",
        "rights_classification": classification,
    }


class FakeReadRepository:
    def __init__(self, record=None, translations=()):
        self.record = record
        self.translations = list(translations)
        self.calls = []

    async def get_revision(self, provider_id, provider_item_id, revision_id=None):
        self.calls.append(("get_revision", provider_id, provider_item_id, revision_id))
        if self.record is None:
            return None
        if provider_id != self.record["provider_id"] or provider_item_id != self.record["provider_item_id"]:
            return None
        if revision_id is not None and revision_id != self.record["revision_id"]:
            return None
        return dict(self.record)

    async def list_translations(self, provider_id, provider_item_id, source_revision):
        self.calls.append(("list_translations", provider_id, provider_item_id, source_revision))
        return [
            item for item in self.translations
            if item["provider_id"] == provider_id
            and item["provider_item_id"] == provider_item_id
            and item["source_revision"] == source_revision
        ]


class NewsReadServiceTests(unittest.TestCase):
    def test_article_requires_explicit_storage_and_display_rights(self):
        for rights in (
            {"collection": "unknown"},
            {"storage": "unknown"},
            {"storage": "limited"},
            {"display": "unknown"},
            {"display": "prohibited"},
            {"redistribution": "unknown"},
        ):
            with self.subTest(rights=rights):
                service = NewsReadService(FakeReadRepository(source_record(**rights)))
                with self.assertRaises(NewsReadAccessError):
                    asyncio.run(service.get_article("licensed-fixture", "story-1"))

    def test_article_rejects_invalid_internal_research_right_state(self):
        record = source_record(internal_research="maybe")
        with self.assertRaises(NewsReadAccessError):
            asyncio.run(NewsReadService(FakeReadRepository(record)).get_article(
                "licensed-fixture", "story-1"
            ))

    def test_article_display_does_not_require_internal_research_permission(self):
        record = source_record(internal_research="prohibited")
        result = asyncio.run(NewsReadService(FakeReadRepository(record)).get_article(
            "licensed-fixture", "story-1"
        ))
        self.assertEqual(result["headline"], "Fixture headline")
        self.assertEqual(result["rights_classification"]["internal_research"], "prohibited")

    def test_legacy_article_without_internal_research_right_remains_displayable(self):
        record = source_record()
        record["rights_classification"].pop("internal_research")
        result = asyncio.run(NewsReadService(FakeReadRepository(record)).get_article(
            "licensed-fixture", "story-1"
        ))
        self.assertEqual(result["headline"], "Fixture headline")
        self.assertEqual(result["rights_classification"]["internal_research"], "unknown")

    def test_article_returns_exact_requested_revision_only(self):
        repository = FakeReadRepository(source_record())
        service = NewsReadService(repository)
        result = asyncio.run(service.get_article("licensed-fixture", "story-1", "rev-2"))
        self.assertEqual(result["revision_id"], "rev-2")
        self.assertEqual(repository.calls[-1], ("get_revision", "licensed-fixture", "story-1", "rev-2"))

    def test_article_response_excludes_uncontracted_storage_fields(self):
        record = source_record()
        record["internal_review_notes"] = "private operator note"
        record["tenant_secret"] = "must never leave storage"
        repository = FakeReadRepository(record)
        result = asyncio.run(NewsReadService(repository).get_article(
            "licensed-fixture", "story-1"
        ))
        self.assertEqual(result["headline"], "Fixture headline")
        self.assertEqual(result["body"], "Fixture body")
        self.assertNotIn("internal_review_notes", result)
        self.assertNotIn("tenant_secret", result)

    def test_article_rejects_uncontracted_nested_timestamp_provenance_fields(self):
        record = source_record()
        record["timestamp_provenance"] = {
            "published_at": {
                "raw": "2026-12-28T08:00:00Z",
                "utc": "2026-12-28T08:00:00Z",
                "offset_seconds": 0,
                "internal_review_notes": "must not cross the API boundary",
            }
        }
        service = NewsReadService(FakeReadRepository(record))
        with self.assertRaises(NewsReadAccessError):
            asyncio.run(service.get_article("licensed-fixture", "story-1"))

    def test_article_preserves_only_canonical_timestamp_provenance_fields(self):
        record = source_record()
        record["timestamp_provenance"] = {
            "published_at": {
                "raw": "2026-12-28T08:00:00Z",
                "utc": "2026-12-28T08:00:00Z",
                "offset_seconds": 0,
            }
        }
        result = asyncio.run(NewsReadService(FakeReadRepository(record)).get_article(
            "licensed-fixture", "story-1"
        ))
        self.assertEqual(
            result["timestamp_provenance"]["published_at"],
            {
                "raw": "2026-12-28T08:00:00Z",
                "utc": "2026-12-28T08:00:00Z",
                "offset_seconds": 0,
            },
        )

    def test_original_article_remains_readable_when_translation_is_not_permitted(self):
        # Translation denial must not suppress a source article whose own
        # collection, storage, display and redistribution rights are permitted.
        repository = FakeReadRepository(source_record(translation="prohibited"))
        service = NewsReadService(repository)

        article = asyncio.run(service.get_article("licensed-fixture", "story-1"))
        self.assertEqual(article["headline"], "Fixture headline")
        self.assertEqual(article["rights_classification"]["translation"], "prohibited")

        with self.assertRaises(NewsReadAccessError):
            asyncio.run(service.get_translations(
                "licensed-fixture", "story-1", "rev-2"
            ))

    def test_translation_requires_separate_translation_permission(self):
        service = NewsReadService(FakeReadRepository(source_record(translation="unknown")))
        with self.assertRaises(NewsReadAccessError):
            asyncio.run(service.get_translations("licensed-fixture", "story-1", "rev-2"))

    def test_translation_results_are_bound_to_exact_provider_item_and_revision(self):
        rows = [
            {"provider_id": "licensed-fixture", "provider_item_id": "story-1",
             "source_revision": "rev-2", "translated_text": "ترجمه"},
            {"provider_id": "other-provider", "provider_item_id": "story-1",
             "source_revision": "rev-2", "translated_text": "نباید نمایش داده شود"},
            {"provider_id": "licensed-fixture", "provider_item_id": "story-1",
             "source_revision": "rev-1", "translated_text": "نسخهٔ قدیمی"},
        ]
        repository = FakeReadRepository(source_record(), rows)
        result = asyncio.run(NewsReadService(repository).get_translations(
            "licensed-fixture", "story-1", "rev-2"
        ))
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["translated_text"], "ترجمه")
        self.assertEqual(repository.calls[-1], ("list_translations", "licensed-fixture", "story-1", "rev-2"))

    def test_missing_source_revision_is_not_found(self):
        service = NewsReadService(FakeReadRepository(None))
        with self.assertRaises(NewsReadAccessError):
            asyncio.run(service.get_article("licensed-fixture", "missing"))


    def test_v1_translation_projection_exposes_separate_fields_not_private_attestation(self):
        fields = canonical_source_fields("Fixture headline", "Fixture body")
        row = {
            "provider_id": "licensed-fixture",
            "provider_item_id": "story-1",
            "source_revision": "rev-2",
            "source_contract_version": "rni-canonical-source-v1",
            "source_title_hash": fields.title_sha256,
            "source_body_hash": fields.body_sha256,
            "translated_title": "عنوان ترجمه",
            "translated_body": "متن ترجمه",
            "title_quality_status": "integrity_passed",
            "body_quality_status": "integrity_passed",
            "title_review_status": "pending",
            "body_review_status": "pending",
            "rights_attestation": {"private": "must not leave storage"},
            "translation_signer_private_metadata": "must not leave storage",
        }
        result = asyncio.run(NewsReadService(
            FakeReadRepository(source_record(), [row])
        ).get_translations("licensed-fixture", "story-1", "rev-2"))
        self.assertEqual(result[0]["translated_title"], "عنوان ترجمه")
        self.assertEqual(result[0]["translated_body"], "متن ترجمه")
        self.assertEqual(result[0]["source_contract_version"], "rni-canonical-source-v1")
        # Integrity success is not semantic approval; pending review must remain explicit.
        self.assertEqual(result[0]["title_quality_status"], "integrity_passed")
        self.assertEqual(result[0]["body_quality_status"], "integrity_passed")
        self.assertEqual(result[0]["title_review_status"], "pending")
        self.assertEqual(result[0]["body_review_status"], "pending")
        self.assertNotIn("rights_attestation", result[0])
        self.assertNotIn("translation_signer_private_metadata", result[0])

        row["source_contract_version"] = "rni-canonical-source-v2"
        unsupported = asyncio.run(NewsReadService(
            FakeReadRepository(source_record(), [row])
        ).get_translations("licensed-fixture", "story-1", "rev-2"))
        self.assertEqual(unsupported, [])


    def _lineage_row(self, *, engine="engine-a", revision=1, contract="rni-canonical-source-v1",
                     title_hash=None, supersedes=None, translation_id=None):
        fields = canonical_source_fields("Fixture headline", "Fixture body")
        return {
            "translation_id": translation_id or f"{engine}-translation-{revision}",
            "provider_id": "licensed-fixture",
            "provider_item_id": "story-1",
            "source_revision": "rev-2",
            "source_contract_version": contract,
            "source_language": "en",
            "source_title_hash": title_hash or fields.title_sha256,
            "source_body_hash": fields.body_sha256,
            "translated_title": f"عنوان {engine} {revision}",
            "translated_body": f"متن {engine} {revision}",
            "title_quality_status": "integrity_passed",
            "body_quality_status": "integrity_passed",
            "title_review_status": "human_reviewed",
            "body_review_status": "human_reviewed",
            "reviewer_id": "reviewer-1",
            "engine_id": engine,
            "engine_version": "1",
            "glossary_version": "fa-1",
            "target_language": "fa",
            "translated_at": f"2026-12-29T0{revision}:00:00Z",
            "revision": revision,
            "supersedes_translation_id": supersedes,
        }

    def test_v2_translation_lineages_keep_engine_revisions_separate(self):
        rows = [
            self._lineage_row(engine="engine-a", revision=1),
            self._lineage_row(engine="engine-a", revision=2, supersedes="engine-a-translation-1"),
            self._lineage_row(engine="engine-b", revision=1),
        ]
        result = asyncio.run(NewsReadService(
            FakeReadRepository(source_record(), rows)
        ).get_translation_lineages("licensed-fixture", "story-1", "rev-2"))
        self.assertEqual(result["schema_version"], "rni-translation-lineages-v1")
        self.assertEqual(len(result["lineages"]), 2)
        heads = {(lineage["engine_id"], lineage["head_revision"]) for lineage in result["lineages"]}
        self.assertEqual(heads, {("engine-a", 2), ("engine-b", 1)})
        self.assertTrue(all(lineage["head_state"] == "eligible" for lineage in result["lineages"]))
        self.assertNotIn("selected_translation_id", result)

    def test_v2_translation_lineage_does_not_downgrade_past_unsupported_newer_head(self):
        rows = [
            self._lineage_row(engine="engine-a", revision=1),
            self._lineage_row(engine="engine-a", revision=2, contract="rni-canonical-source-v2",
                              supersedes="engine-a-translation-1"),
        ]
        result = asyncio.run(NewsReadService(
            FakeReadRepository(source_record(), rows)
        ).get_translation_lineages("licensed-fixture", "story-1", "rev-2"))
        lineage = result["lineages"][0]
        self.assertEqual(lineage["head_revision"], 2)
        self.assertEqual(lineage["head_state"], "suppressed")
        self.assertEqual(lineage["suppression_reason"], "unsupported_source_contract")
        self.assertIsNone(lineage["candidate"])
    
    def test_v2_translation_lineage_does_not_downgrade_past_invalid_newer_source_hash(self):
        rows = [
            self._lineage_row(engine="engine-a", revision=1),
            self._lineage_row(engine="engine-a", revision=2, title_hash="0" * 64,
                              supersedes="engine-a-translation-1"),
        ]
        result = asyncio.run(NewsReadService(
            FakeReadRepository(source_record(), rows)
        ).get_translation_lineages("licensed-fixture", "story-1", "rev-2"))
        lineage = result["lineages"][0]
        self.assertEqual(lineage["head_revision"], 2)
        self.assertEqual(lineage["head_state"], "suppressed")
        self.assertEqual(lineage["suppression_reason"], "source_hash_mismatch")
        self.assertIsNone(lineage["candidate"])


    def test_v2_translation_lineage_pending_review_is_not_display_eligible(self):
        row = self._lineage_row(engine="engine-a", revision=1)
        row["body_review_status"] = "pending"
        result = asyncio.run(NewsReadService(
            FakeReadRepository(source_record(), [row])
        ).get_translation_lineages("licensed-fixture", "story-1", "rev-2"))
        lineage = result["lineages"][0]
        self.assertEqual(lineage["head_state"], "pending_review")
        self.assertEqual(lineage["suppression_reason"], "human_review_required")
        self.assertIsNone(lineage["candidate"])

    def test_v2_translation_lineage_rejects_cross_revision_predecessor(self):
        rows = [
            self._lineage_row(engine="engine-a", revision=1),
            self._lineage_row(engine="engine-a", revision=2,
                              supersedes="translation-from-another-lineage"),
        ]
        result = asyncio.run(NewsReadService(
            FakeReadRepository(source_record(), rows)
        ).get_translation_lineages("licensed-fixture", "story-1", "rev-2"))
        lineage = result["lineages"][0]
        self.assertEqual(lineage["head_state"], "suppressed")
        self.assertEqual(lineage["suppression_reason"], "unattributed_artifact_present")
        self.assertIsNone(lineage["candidate"])


    def test_v2_unattributed_artifact_blocks_all_lineage_candidates(self):
        valid = self._lineage_row(engine="engine-a", revision=1)
        malformed = self._lineage_row(engine="engine-a", revision=2,
                                      supersedes="engine-a-translation-1")
        malformed["engine_id"] = ""
        result = asyncio.run(NewsReadService(
            FakeReadRepository(source_record(), [valid, malformed])
        ).get_translation_lineages("licensed-fixture", "story-1", "rev-2"))
        self.assertTrue(result["selection_blocked"])
        self.assertEqual(result["unattributed_suppressed_count"], 1)
        self.assertEqual(result["lineages"][0]["head_state"], "suppressed")
        self.assertEqual(
            result["lineages"][0]["suppression_reason"],
            "unattributed_artifact_present",
        )
        self.assertIsNone(result["lineages"][0]["candidate"])


    def test_v2_translation_lineage_rejects_source_language_mismatch(self):
        row = self._lineage_row(engine="engine-a", revision=1)
        row["source_language"] = "de"
        result = asyncio.run(NewsReadService(
            FakeReadRepository(source_record(), [row])
        ).get_translation_lineages("licensed-fixture", "story-1", "rev-2"))
        lineage = result["lineages"][0]
        self.assertEqual(lineage["head_state"], "suppressed")
        self.assertEqual(lineage["suppression_reason"], "source_language_mismatch")
        self.assertIsNone(lineage["candidate"])


    def test_v2_human_correction_stays_in_predecessor_translation_lineage(self):
        original = self._lineage_row(engine="engine-a", revision=1)
        correction = self._lineage_row(
            engine="human-review", revision=2,
            supersedes="engine-a-translation-1",
        )
        result = asyncio.run(NewsReadService(
            FakeReadRepository(source_record(), [original, correction])
        ).get_translation_lineages("licensed-fixture", "story-1", "rev-2"))
        self.assertEqual(len(result["lineages"]), 1)
        lineage = result["lineages"][0]
        self.assertEqual(lineage["head_translation_id"], "human-review-translation-2")
        self.assertEqual(lineage["head_revision"], 2)
        self.assertEqual(lineage["head_state"], "eligible")
        self.assertEqual(lineage["candidate"]["engine_id"], "human-review")
        self.assertNotIn("reviewer_id", lineage["candidate"])


if __name__ == "__main__":
    unittest.main()
