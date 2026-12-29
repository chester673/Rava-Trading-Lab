"""Behavioral tests for strict point-in-time RNI research snapshots."""
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "news-intelligence"))

from research import NewsResearchQuery, build_research_snapshot
from source_contract import canonical_source_fields


CUTOFF = datetime(2026, 12, 28, 10, 0, tzinfo=timezone.utc)


def candidate(revision, sequence, *, available_at="2026-12-28T09:00:00Z",
              published_at="2026-12-28T08:00:00Z", relevance_at="2026-12-28T09:01:00Z",
              translation_at="2026-12-28T09:10:00Z", impact_at="2026-12-28T09:20:00Z",
              reaction_at="2026-12-28T09:30:00Z"):
    return {
        "source": {
            "provider_id": "licensed-fixture", "provider_item_id": "story-1",
            "revision_id": revision, "revision_sequence": sequence,
            "published_at": published_at, "available_at": available_at,
            "headline": f"headline-{revision}", "content_hash": str(sequence) * 64,
            "rights_classification": {
                "collection": "permitted", "storage": "permitted",
                "internal_research": "permitted", "translation": "permitted",
                "display": "permitted", "redistribution": "permitted",
            },
        },
        "relevance": {
            "instrument_id": "fx-eurusd", "source_revision": revision,
            "assessed_at": relevance_at, "created_at": relevance_at,
            "score": "0.8",
        },
        "translation": {
            "provider_id": "licensed-fixture", "provider_item_id": "story-1",
            "source_revision": revision, "created_at": translation_at,
            "translated_text": f"ترجمه-{revision}", "revision": 1,
        },
        "impact": {
            "provider_id": "licensed-fixture", "provider_item_id": "story-1",
            "source_revision": revision, "available_at": impact_at,
            "assessed_at": impact_at, "direction": "bearish",
        },
        "reactions": [{
            "provider_id": "licensed-fixture", "provider_item_id": "story-1",
            "source_revision": revision, "available_at": reaction_at,
            "measured_at": reaction_at, "horizon_minutes": 5,
            "return_bps": "12.5",
        }],
    }


class NewsPointInTimeTests(unittest.TestCase):
    def query(self, mode="strict_point_in_time"):
        return NewsResearchQuery("fx-eurusd", CUTOFF, mode)

    def test_research_requires_separate_explicit_internal_research_permission(self):
        for state in ("unknown", "unverified", "limited", "prohibited"):
            with self.subTest(state=state):
                item = candidate("rev-1", 1)
                item["source"]["rights_classification"]["internal_research"] = state
                snapshot = build_research_snapshot(self.query(), [item])
                self.assertEqual(snapshot.items, ())
                self.assertTrue(any("internal_research_not_permitted" in x for x in snapshot.limitations))

    def test_research_also_requires_explicit_collection_and_storage_rights(self):
        for field in ("collection", "storage"):
            for state in ("unknown", "unverified", "limited", "prohibited"):
                with self.subTest(field=field, state=state):
                    item = candidate("rev-1", 1)
                    item["source"]["rights_classification"][field] = state
                    snapshot = build_research_snapshot(self.query(), [item])
                    self.assertEqual(snapshot.items, ())
                    self.assertTrue(any("source_collection_or_storage_not_permitted" in x
                                        for x in snapshot.limitations))

    def test_internal_research_does_not_imply_display_or_redistribution(self):
        item = candidate("rev-1", 1)
        item["source"]["rights_classification"]["display"] = "prohibited"
        item["source"]["rights_classification"]["redistribution"] = "prohibited"
        snapshot = build_research_snapshot(self.query(), [item])
        self.assertEqual(len(snapshot.items), 1)
        self.assertEqual(
            snapshot.items[0]["source"]["rights_classification"]["display"],
            "prohibited",
        )
        self.assertEqual(
            snapshot.items[0]["source"]["rights_classification"]["redistribution"],
            "prohibited",
        )

    def test_research_rejects_malformed_non_authorizing_right_states(self):
        item = candidate("rev-1", 1)
        item["source"]["rights_classification"]["display"] = "probably"
        snapshot = build_research_snapshot(self.query(), [item])
        self.assertEqual(snapshot.items, ())
        self.assertIn("source_rights_missing_or_invalid", snapshot.limitations)

    def test_legacy_missing_internal_research_right_is_not_inferred(self):
        item = candidate("rev-1", 1)
        item["source"]["rights_classification"].pop("internal_research")
        snapshot = build_research_snapshot(self.query(), [item])
        self.assertEqual(snapshot.items, ())
        self.assertIn("source_rights_missing_or_invalid", snapshot.limitations)

    def test_translation_rights_are_evaluated_per_source_item(self):
        permitted = candidate("rev-a", 1)
        prohibited = candidate("rev-b", 1)
        for item, item_id in ((permitted, "story-a"), (prohibited, "story-b")):
            item["source"]["provider_item_id"] = item_id
            item["translation"]["provider_item_id"] = item_id
            item["impact"]["provider_item_id"] = item_id
            item["reactions"][0]["provider_item_id"] = item_id
        prohibited["source"]["rights_classification"]["translation"] = "prohibited"
        snapshot = build_research_snapshot(self.query(), [permitted, prohibited])
        by_item = {
            item["source"]["provider_item_id"]: item
            for item in snapshot.items
        }
        self.assertIsNotNone(by_item["story-a"]["translation"])
        self.assertIsNone(by_item["story-b"]["translation"])

    def test_translation_is_excluded_without_separate_translation_permission(self):
        item = candidate("rev-1", 1)
        item["source"]["rights_classification"]["translation"] = "prohibited"
        snapshot = build_research_snapshot(self.query(), [item])
        self.assertEqual(len(snapshot.items), 1)
        self.assertIsNone(snapshot.items[0]["translation"])
        self.assertTrue(any("translation_rights_not_permitted" in x for x in snapshot.limitations))

    def test_strict_mode_excludes_news_received_after_decision_time(self):
        late = candidate("rev-late", 1, available_at="2026-12-28T10:01:00Z")
        snapshot = build_research_snapshot(self.query(), [late])
        self.assertEqual(snapshot.items, ())
        self.assertTrue(any("availability" in item for item in snapshot.limitations))

    def test_selects_latest_revision_available_at_cutoff_and_exact_derivatives(self):
        old = candidate("rev-1", 1)
        latest = candidate("rev-2", 2)
        future_revision = candidate("rev-3", 3, available_at="2026-12-28T10:01:00Z")
        snapshot = build_research_snapshot(self.query(), [old, latest, future_revision])
        self.assertEqual(len(snapshot.items), 1)
        item = snapshot.items[0]
        self.assertEqual(item["source"]["revision_id"], "rev-2")
        self.assertEqual(item["translation"]["source_revision"], "rev-2")
        self.assertEqual(item["impact"]["source_revision"], "rev-2")
        self.assertEqual(item["reactions"][0]["source_revision"], "rev-2")

    def test_new_source_revision_without_yet_available_relevance_blocks_stale_revision(self):
        old = candidate("rev-1", 1)
        latest = candidate("rev-2", 2)
        latest["relevance"] = None
        snapshot = build_research_snapshot(self.query(), [old, latest])
        self.assertEqual(snapshot.items, ())
        self.assertTrue(any("relevance" in item for item in snapshot.limitations))

    def test_derivatives_must_match_exact_provider_item_and_source_revision(self):
        for derivative_name in ("translation", "impact", "reactions"):
            for field, wrong_value in (
                ("provider_id", "another-provider"),
                ("provider_item_id", "another-story"),
                ("source_revision", "another-revision"),
            ):
                with self.subTest(derivative=derivative_name, field=field):
                    item = candidate("rev-1", 1)
                    if derivative_name == "reactions":
                        item["reactions"][0][field] = wrong_value
                    else:
                        item[derivative_name][field] = wrong_value
                    snapshot = build_research_snapshot(self.query(), [item])
                    self.assertEqual(len(snapshot.items), 1)
                    selected = snapshot.items[0]
                    if derivative_name == "translation":
                        self.assertIsNone(selected["translation"])
                    elif derivative_name == "impact":
                        self.assertIsNone(selected["impact"])
                    else:
                        self.assertEqual(selected["reactions"], ())

    def test_excludes_late_translation_impact_and_market_reaction_independently(self):
        late = candidate(
            "rev-1", 1,
            translation_at="2026-12-28T10:01:00Z",
            impact_at="2026-12-28T10:02:00Z",
            reaction_at="2026-12-28T10:03:00Z",
        )
        snapshot = build_research_snapshot(self.query(), [late])
        self.assertEqual(len(snapshot.items), 1)
        item = snapshot.items[0]
        self.assertIsNone(item["translation"])
        self.assertIsNone(item["impact"])
        self.assertEqual(item["reactions"], ())

    def test_strict_mode_requires_proven_availability_but_historical_mode_discloses_gap(self):
        missing = candidate("rev-1", 1)
        del missing["source"]["available_at"]
        strict = build_research_snapshot(self.query(), [missing])
        historical = build_research_snapshot(self.query("historical_estimate"), [missing])
        self.assertEqual(strict.items, ())
        self.assertEqual(len(historical.items), 1)
        self.assertTrue(any("availability_time_missing" in item for item in historical.limitations))

    def test_dataset_version_is_reproducible_and_order_independent(self):
        first = candidate("rev-1", 1)
        second = candidate("rev-2", 2, available_at="2026-12-28T09:30:00Z")
        a = build_research_snapshot(self.query(), [first, second])
        b = build_research_snapshot(self.query(), [second, first])
        self.assertEqual(a.dataset_version, b.dataset_version)
        self.assertEqual(len(a.dataset_version), 64)

    def test_future_provider_health_is_not_leaked_into_historical_snapshot(self):
        snapshot = build_research_snapshot(
            self.query(), [candidate("rev-1", 1)],
            source_coverage=[{
                "provider_id": "licensed-fixture",
                "fresh": True,
                "last_attempt_at": "2026-12-28T10:01:00Z",
                "last_successful_fetch_at": "2026-12-28T09:30:00Z",
                "updated_at": "2026-12-28T10:01:00Z",
            }],
        )
        coverage = snapshot.source_coverage[0]
        self.assertNotIn("fresh", coverage)
        self.assertTrue(any("source_health_not_available_at_cutoff" in item for item in snapshot.limitations))

    def test_snapshot_items_are_deeply_immutable(self):
        snapshot = build_research_snapshot(self.query(), [candidate("rev-1", 1)])
        with self.assertRaises(TypeError):
            snapshot.items[0]["source"]["headline"] = "mutated"

    def test_source_coverage_order_does_not_change_dataset_version(self):
        first = candidate("rev-1", 1)
        a = build_research_snapshot(
            self.query(), [first],
            source_coverage=[{"provider_id": "b"}, {"provider_id": "a"}],
        )
        b = build_research_snapshot(
            self.query(), [first],
            source_coverage=[{"provider_id": "a"}, {"provider_id": "b"}],
        )
        self.assertEqual(a.dataset_version, b.dataset_version)

    def test_research_service_loads_candidates_and_source_coverage(self):
        class Repository:
            async def list_research_candidates(self, instrument_id):
                self.instrument_id = instrument_id
                return [candidate("rev-1", 1)]

            async def get_source_coverage(self, instrument_id):
                return [{"provider_id": "licensed-fixture", "fresh": True}]

        from research import NewsResearchService
        repository = Repository()
        snapshot = __import__("asyncio").run(
            NewsResearchService(repository).get_available_news(self.query())
        )
        self.assertEqual(repository.instrument_id, "fx-eurusd")
        self.assertEqual(len(snapshot.items), 1)
        self.assertEqual(snapshot.source_coverage[0]["provider_id"], "licensed-fixture")

    def test_decision_time_must_be_timezone_aware(self):
        with self.assertRaises(ValueError):
            NewsResearchQuery("fx-eurusd", datetime(2026, 12, 28, 10, 0))


    def test_v1_translation_requires_both_exact_source_field_hashes(self):
        item = candidate("rev-1", 1)
        item["source"]["body"] = "USD inflation was 3.2%."
        fields = canonical_source_fields(item["source"]["headline"], item["source"]["body"])
        item["translation"] = {
            "provider_id": "licensed-fixture",
            "provider_item_id": "story-1",
            "source_revision": "rev-1",
            "source_contract_version": "rni-canonical-source-v1",
            "source_title_hash": fields.title_sha256,
            "source_body_hash": fields.body_sha256,
            "translated_title": "عنوان 3.2%",
            "translated_body": "تورم USD برابر 3.2% بود.",
            "title_quality_status": "integrity_passed",
            "body_quality_status": "integrity_passed",
            "created_at": "2026-12-28T09:10:00Z",
            "revision": 1,
        }
        snapshot = build_research_snapshot(self.query(), [item])
        self.assertEqual(len(snapshot.items), 1)
        self.assertEqual(snapshot.items[0]["translation"]["translated_title"], "عنوان 3.2%")

        item["translation"]["source_body_hash"] = "0" * 64
        rejected = build_research_snapshot(self.query(), [item])
        self.assertEqual(len(rejected.items), 1)
        self.assertIsNone(rejected.items[0]["translation"])

        item["translation"]["source_body_hash"] = fields.body_sha256
        item["translation"]["body_quality_status"] = "integrity_failed"
        failed_integrity = build_research_snapshot(self.query(), [item])
        self.assertIsNone(failed_integrity.items[0]["translation"])

    def test_legacy_single_text_translation_cannot_satisfy_v1_source(self):
        item = candidate("rev-1", 1)
        item["source"]["body"] = "USD inflation was 3.2%."
        snapshot = build_research_snapshot(self.query(), [item])
        self.assertEqual(len(snapshot.items), 1)
        self.assertIsNone(snapshot.items[0]["translation"])


    def test_research_translation_projection_never_exposes_private_rights_evidence(self):
        item = candidate("rev-1", 1)
        item["translation"]["rights_attestation"] = {"private": "signed evidence"}
        item["translation"]["internal_signer_metadata"] = "must not leave storage"
        snapshot = build_research_snapshot(self.query(), [item])
        selected = snapshot.items[0]["translation"]
        self.assertNotIn("rights_attestation", selected)
        self.assertNotIn("internal_signer_metadata", selected)
        self.assertIn("translated_text", selected)


    def test_research_excludes_unknown_translation_contract_versions(self):
        item = candidate("rev-1", 1)
        item["source"]["body"] = "USD inflation was 3.2%."
        fields = canonical_source_fields(item["source"]["headline"], item["source"]["body"])
        item["translation"].update({
            "source_contract_version": "rni-canonical-source-v2",
            "source_title_hash": fields.title_sha256,
            "source_body_hash": fields.body_sha256,
            "translated_title": "عنوان 3.2%",
            "translated_body": "تورم USD برابر 3.2% بود.",
            "title_quality_status": "integrity_passed",
            "body_quality_status": "integrity_passed",
        })
        snapshot = build_research_snapshot(self.query(), [item])
        self.assertIsNone(snapshot.items[0]["translation"])


if __name__ == "__main__":
    unittest.main()
