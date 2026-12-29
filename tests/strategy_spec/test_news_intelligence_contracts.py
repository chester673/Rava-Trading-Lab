"""Canonical Rava News Intelligence source, article and calendar contracts."""
import json
import sys
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator, ValidationError

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "news-intelligence"))

from news_contracts import (
    NewsContractError,
    validate_economic_calendar_event,
    validate_news_article,
    validate_news_source,
    validate_news_sources,
)


def rights(storage="permitted"):
    return {
        "collection": "permitted",
        "storage": storage,
        "internal_research": "unknown",
        "translation": "permitted",
        "display": "permitted",
        "redistribution": "prohibited",
    }


def source_record(**overrides):
    record = {
        "schema_version": "1.0.0",
        "provider_id": "provider-a",
        "source_id": "provider-a-calendar",
        "name": "Provider A Calendar",
        "terms_url": "https://provider.example/terms",
        "access_method": "documented_api",
        "content_types": ["calendar_event", "news_headline"],
        "asset_classes": ["fx", "metals"],
        "geographies": ["global"],
        "languages": ["en"],
        "rights_classification": rights(),
    }
    record.update(overrides)
    return record


def article_record(**overrides):
    record = {
        "schema_version": "1.0.0",
        "article_id": "article-1",
        "provider_id": "provider-a",
        "provider_item_id": "item-100",
        "revision_id": "rev-1",
        "revision_sequence": 1,
        "source_language": "en",
        "headline": "Central bank holds rates",
        "body": "The committee kept its policy rate unchanged.",
        "canonical_url": "https://provider.example/news/100",
        "content_hash": "a" * 64,
        "published_at": "2026-12-28T06:30:00Z",
        "provider_updated_at": "2026-12-28T06:31:00Z",
        "first_seen_at": "2026-12-28T06:32:00Z",
        "available_at": "2026-12-28T06:32:01Z",
        "ingested_at": "2026-12-28T06:32:02Z",
        "timestamp_provenance": {
            "published_at": {
                "raw": "2026-12-28T10:00:00+03:30",
                "utc": "2026-12-28T06:30:00Z",
                "offset_seconds": 12600,
            }
        },
        "rights_classification": rights(),
    }
    record.update(overrides)
    return record


def calendar_record(**overrides):
    record = {
        "schema_version": "1.0.0",
        "event_id": "event-1",
        "provider_id": "provider-a",
        "provider_event_id": "us-cpi-2026-12",
        "revision_id": "rev-1",
        "revision_sequence": 1,
        "source_language": "en",
        "event_name": "Consumer Price Index",
        "region": "US",
        "currency": "USD",
        "category": "inflation",
        "source_importance": "high",
        "scheduled_at": "2026-12-28T13:30:00Z",
        "first_seen_at": "2026-12-20T08:00:00Z",
        "available_at": "2026-12-20T08:00:01Z",
        "ingested_at": "2026-12-20T08:00:02Z",
        "timestamp_provenance": {
            "scheduled_at": {
                "raw": "2026-12-28T08:30:00-05:00",
                "utc": "2026-12-28T13:30:00Z",
                "offset_seconds": -18000,
            }
        },
        "actual": {"value": "0.025", "unit": "percent"},
        "rights_classification": rights(),
    }
    record.update(overrides)
    return record


class NewsIntelligenceContractTests(unittest.TestCase):
    def _load_schema(self, filename):
        path = ROOT / "contracts" / filename
        with path.open(encoding="utf-8") as handle:
            schema = json.load(handle)
        Draft202012Validator.check_schema(schema)
        return Draft202012Validator(schema)

    def test_news_source_json_schema_accepts_canonical_source(self):
        self._load_schema("news-source.schema.json").validate(source_record())

    def test_news_article_json_schema_accepts_canonical_article(self):
        self._load_schema("news-article.schema.json").validate(article_record())

    def test_economic_calendar_json_schema_accepts_canonical_event(self):
        self._load_schema("economic-calendar-event.schema.json").validate(calendar_record())

    def test_news_json_schemas_reject_unknown_fields(self):
        cases = (
            ("news-source.schema.json", source_record(extra="no")),
            ("news-article.schema.json", article_record(extra="no")),
            ("economic-calendar-event.schema.json", calendar_record(extra="no")),
        )
        for filename, record in cases:
            with self.subTest(schema=filename):
                with self.assertRaises(ValidationError):
                    self._load_schema(filename).validate(record)

    def test_news_json_schemas_are_draft_2020_12(self):
        for filename in (
            "news-source.schema.json",
            "news-article.schema.json",
            "economic-calendar-event.schema.json",
        ):
            with self.subTest(schema=filename):
                validator = self._load_schema(filename)
                self.assertIsInstance(validator, Draft202012Validator)

    def test_valid_news_source_is_normalized_without_losing_metadata(self):
        result = validate_news_source(source_record())
        self.assertEqual(result["provider_id"], "provider-a")
        self.assertEqual(result["asset_classes"], ["fx", "metals"])

    def test_news_source_requires_provider_and_source_identity(self):
        for field in ("provider_id", "source_id"):
            with self.subTest(field=field):
                record = source_record()
                record.pop(field)
                with self.assertRaises(NewsContractError):
                    validate_news_source(record)

    def test_news_source_batch_rejects_duplicate_provider_source_identity(self):
        with self.assertRaises(NewsContractError):
            validate_news_sources([source_record(), source_record()])

    def test_article_preserves_exact_title_and_body_whitespace(self):
        title = "  CPI rose 3.2%\\n"
        body = "  Inflation remained elevated.\\u00a0"
        result = validate_news_article(article_record(headline=title, body=body))
        self.assertEqual(result["headline"], title)
        self.assertEqual(result["body"], body)

    def test_valid_article_preserves_original_timestamp_offset_and_utc(self):
        result = validate_news_article(article_record())
        provenance = result["timestamp_provenance"]["published_at"]
        self.assertEqual(provenance["raw"], "2026-12-28T10:00:00+03:30")
        self.assertEqual(provenance["utc"], "2026-12-28T06:30:00Z")
        self.assertEqual(provenance["offset_seconds"], 12600)

    def test_article_rejects_timezone_naive_timestamps(self):
        record = article_record(published_at="2026-12-28T06:30:00")
        with self.assertRaises(NewsContractError):
            validate_news_article(record)

    def test_article_rejects_inconsistent_timestamp_provenance(self):
        record = article_record()
        record["timestamp_provenance"]["published_at"]["utc"] = "2026-12-28T07:30:00Z"
        with self.assertRaises(NewsContractError):
            validate_news_article(record)

    def test_article_content_cannot_be_stored_when_storage_is_prohibited(self):
        record = article_record(rights_classification=rights(storage="prohibited"))
        with self.assertRaises(NewsContractError):
            validate_news_article(record)

    def test_article_can_retain_reference_and_hash_without_body_when_storage_is_prohibited(self):
        record = article_record(
            headline=None,
            body=None,
            rights_classification=rights(storage="prohibited"),
        )
        result = validate_news_article(record)
        self.assertIsNone(result["body"])
        self.assertEqual(result["content_hash"], "a" * 64)

    def test_article_revision_lineage_is_preserved(self):
        record = article_record(
            revision_id="rev-2",
            revision_sequence=2,
            supersedes_revision_id="rev-1",
        )
        result = validate_news_article(record)
        self.assertEqual(result["supersedes_revision_id"], "rev-1")
        self.assertEqual(result["revision_sequence"], 2)

    def test_article_rejects_unknown_fields(self):
        record = article_record(unreviewed_extra="must not pass")
        with self.assertRaises(NewsContractError):
            validate_news_article(record)

    def test_calendar_keeps_missing_forecast_missing_and_numeric_precision(self):
        result = validate_economic_calendar_event(calendar_record())
        self.assertNotIn("forecast", result)
        self.assertEqual(result["actual"], {"value": "0.025", "unit": "percent"})

    def test_calendar_preserves_scheduled_timestamp_offset_provenance(self):
        result = validate_economic_calendar_event(calendar_record())
        self.assertEqual(
            result["timestamp_provenance"]["scheduled_at"]["offset_seconds"],
            -18000,
        )

    def test_calendar_rejects_timezone_naive_release_time(self):
        record = calendar_record(released_at="2026-12-28T13:35:00")
        with self.assertRaises(NewsContractError):
            validate_economic_calendar_event(record)

    def test_calendar_requires_provider_event_identity_and_revision(self):
        for field in ("provider_event_id", "revision_id"):
            with self.subTest(field=field):
                record = calendar_record()
                record.pop(field)
                with self.assertRaises(NewsContractError):
                    validate_economic_calendar_event(record)

    def test_calendar_rejects_value_without_unit(self):
        record = calendar_record(actual={"value": "0.025"})
        with self.assertRaises(NewsContractError):
            validate_economic_calendar_event(record)

    def test_news_contracts_reject_unclassified_rights(self):
        record = article_record()
        record["rights_classification"].pop("display")
        with self.assertRaises(NewsContractError):
            validate_news_article(record)

    def test_legacy_record_without_internal_research_defaults_to_unknown(self):
        record = article_record()
        record["rights_classification"].pop("internal_research")
        result = validate_news_article(record)
        self.assertEqual(result["rights_classification"]["storage"], "permitted")
        self.assertEqual(result["rights_classification"]["internal_research"], "unknown")

    def test_news_domain_remains_separate_from_ohlcv_contract(self):
        result = validate_news_article(article_record())
        self.assertNotIn("open", result)
        self.assertNotIn("high", result)
        self.assertNotIn("low", result)
        self.assertNotIn("close", result)


    def test_article_does_not_store_content_when_storage_rights_are_unknown(self):
        record = article_record(rights_classification=rights(storage="unknown"))
        with self.assertRaises(NewsContractError):
            validate_news_article(record)

    def test_article_does_not_store_content_when_storage_rights_are_limited_without_scope(self):
        record = article_record(rights_classification=rights(storage="limited"))
        with self.assertRaises(NewsContractError):
            validate_news_article(record)

    def test_article_rejects_collection_when_collection_rights_are_prohibited(self):
        classified = rights()
        classified["collection"] = "prohibited"
        record = article_record(rights_classification=classified)
        with self.assertRaises(NewsContractError):
            validate_news_article(record)

    def test_validated_source_is_deeply_independent_from_input(self):
        original = source_record()
        result = validate_news_source(original)
        result["asset_classes"].append("crypto")
        result["rights_classification"]["storage"] = "prohibited"
        self.assertEqual(original["asset_classes"], ["fx", "metals"])
        self.assertEqual(original["rights_classification"]["storage"], "permitted")



    def test_calendar_rejects_unpermitted_collection_rights(self):
        classified = rights()
        classified["collection"] = "unknown"
        record = calendar_record(rights_classification=classified)
        with self.assertRaises(NewsContractError):
            validate_economic_calendar_event(record)

    def test_calendar_rejects_unpermitted_storage_rights(self):
        record = calendar_record(rights_classification=rights(storage="prohibited"))
        with self.assertRaises(NewsContractError):
            validate_economic_calendar_event(record)



    def test_source_terms_url_requires_a_valid_host(self):
        record = source_record(terms_url="https:///terms")
        with self.assertRaises(NewsContractError):
            validate_news_source(record)

    def test_article_canonical_url_requires_a_valid_host(self):
        record = article_record(canonical_url="https://")
        with self.assertRaises(NewsContractError):
            validate_news_article(record)

    def test_article_revision_one_cannot_supersede_another_revision(self):
        record = article_record(supersedes_revision_id="rev-0")
        with self.assertRaises(NewsContractError):
            validate_news_article(record)

    def test_article_later_revision_requires_superseded_revision(self):
        record = article_record(revision_id="rev-2", revision_sequence=2)
        with self.assertRaises(NewsContractError):
            validate_news_article(record)

    def test_article_revision_cannot_supersede_itself(self):
        record = article_record(
            revision_id="rev-2",
            revision_sequence=2,
            supersedes_revision_id="rev-2",
        )
        with self.assertRaises(NewsContractError):
            validate_news_article(record)

    def test_calendar_later_revision_requires_superseded_revision(self):
        record = calendar_record(revision_id="rev-2", revision_sequence=2)
        with self.assertRaises(NewsContractError):
            validate_economic_calendar_event(record)

    def test_calendar_revision_cannot_supersede_itself(self):
        record = calendar_record(
            revision_id="rev-2",
            revision_sequence=2,
            supersedes_revision_id="rev-2",
        )
        with self.assertRaises(NewsContractError):
            validate_economic_calendar_event(record)


if __name__ == "__main__":
    unittest.main()
