"""Behavioral tests for revision-aware, fail-closed news ingestion."""
import asyncio
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "news-intelligence"))

from ingestion import IngestionError, ingest_batch
from repository import InMemoryNewsRepository
from providers.base import ProviderBatch, ProviderItem
from providers.simulator import FixtureNewsProvider


def item(revision_id="rev-1", sequence=1, published_at="2026-12-27T09:00:00Z",
         headline="Central bank holds rates", body="Policy unchanged.",
         supersedes_revision_id=None):
    value = {
        "kind": "article",
        "provider_item_id": "story-1",
        "revision_id": revision_id,
        "revision_sequence": sequence,
        "source_language": "en",
        "headline": headline,
        "body": body,
        "canonical_url": "https://provider.example/story/1",
        "content_hash": (str(sequence) * 64)[:64],
        "published_at": published_at,
        "provider_updated_at": published_at,
        "rights_classification": {
            "collection": "permitted", "storage": "permitted",
            "internal_research": "unknown", "translation": "unknown", "display": "unknown",
            "redistribution": "prohibited",
        },
    }
    if supersedes_revision_id is not None:
        value["supersedes_revision_id"] = supersedes_revision_id
    return value


class RevisionAwareIngestionTests(unittest.IsolatedAsyncioTestCase):
    async def test_duplicate_delivery_is_idempotent(self):
        repo = InMemoryNewsRepository()
        provider = FixtureNewsProvider("fixture", [item(), item()])
        first = await ingest_batch(provider, repo, None, now=datetime(2026, 12, 28, tzinfo=timezone.utc))
        second = await ingest_batch(provider, repo, first.next_cursor, now=datetime(2026, 12, 28, tzinfo=timezone.utc))
        self.assertEqual(first.inserted, 1)
        self.assertEqual(second.duplicates, 1)
        self.assertEqual(len(await repo.list_revisions()), 1)

    async def test_changed_revision_appends_new_version_without_overwriting_history(self):
        repo = InMemoryNewsRepository()
        provider = FixtureNewsProvider("fixture", [
            item(),
            item("rev-2", 2, "2026-12-27T09:15:00Z", "Corrected headline", "Corrected body.", "rev-1"),
        ])
        report = await ingest_batch(provider, repo, None, now=datetime(2026, 12, 28, tzinfo=timezone.utc))
        revisions = await repo.list_revisions()
        self.assertEqual(report.inserted, 2)
        self.assertEqual([row["revision_id"] for row in revisions], ["rev-1", "rev-2"])
        self.assertEqual(revisions[0]["headline"], "Central bank holds rates")

    async def test_late_arrival_preserves_publication_time_and_records_first_seen(self):
        repo = InMemoryNewsRepository()
        provider = FixtureNewsProvider("fixture", [item(published_at="2026-12-20T09:00:00Z")])
        observed = datetime(2026, 12, 28, 12, tzinfo=timezone.utc)
        report = await ingest_batch(provider, repo, None, now=observed)
        record = (await repo.list_revisions())[0]
        self.assertEqual(record["published_at"], "2026-12-20T09:00:00Z")
        self.assertEqual(record["first_seen_at"], observed.isoformat().replace("+00:00", "Z"))
        self.assertEqual(record["available_at"], record["first_seen_at"])
        self.assertEqual(report.inserted, 1)

    async def test_provider_outage_does_not_delete_records_or_advance_cursor(self):
        repo = InMemoryNewsRepository()
        await repo.seed(item())
        provider = FixtureNewsProvider("fixture", [], fail=True)
        report = await ingest_batch(provider, repo, "cursor-before", now=datetime(2026, 12, 28, tzinfo=timezone.utc))
        self.assertEqual(len(await repo.list_revisions()), 1)
        self.assertEqual(report.status, "provider_unavailable")
        self.assertEqual(report.next_cursor, "cursor-before")

    async def test_batch_provider_identity_must_match_connector_identity(self):
        class MismatchedBatchProvider(FixtureNewsProvider):
            def fetch_updates(self, cursor):
                return ProviderBatch(
                    provider_id="attacker-provider",
                    items=(ProviderItem(kind="article", payload=item()),),
                    next_cursor="attacker-cursor",
                    fetched_at="2026-12-28T00:00:00Z",
                )

        repo = InMemoryNewsRepository()
        provider = MismatchedBatchProvider("fixture", [])
        with self.assertRaises(IngestionError):
            await ingest_batch(
                provider, repo, None,
                now=datetime(2026, 12, 28, tzinfo=timezone.utc),
            )
        self.assertEqual(await repo.list_revisions(), [])
        self.assertIsNone(await repo.get_cursor("fixture"))

    async def test_cursor_advances_only_after_all_valid_records_are_persisted(self):
        repo = InMemoryNewsRepository(fail_on_write_number=1)
        provider = FixtureNewsProvider("fixture", [item()], next_cursor="cursor-after")
        with self.assertRaises(IngestionError):
            await ingest_batch(provider, repo, "cursor-before", now=datetime(2026, 12, 28, tzinfo=timezone.utc))
        # A caller-supplied starting cursor is only committed with the batch.
        self.assertIsNone(await repo.get_cursor("fixture"))

    async def test_malformed_item_is_quarantined_without_blocking_valid_item(self):
        repo = InMemoryNewsRepository()
        provider = FixtureNewsProvider("fixture", [
            {"kind": "article", "provider_item_id": "broken"},
            item(),
        ], next_cursor="cursor-2")
        report = await ingest_batch(provider, repo, None, now=datetime(2026, 12, 28, tzinfo=timezone.utc))
        self.assertEqual(report.inserted, 1)
        self.assertEqual(report.quarantined, 1)
        dead = await repo.list_quarantine()
        self.assertTrue(dead[0]["reason"])
        self.assertEqual(report.next_cursor, "cursor-2")

    async def test_retry_after_partial_persistence_does_not_duplicate_records(self):
        repo = InMemoryNewsRepository(fail_once_on_write_number=2)
        provider = FixtureNewsProvider("fixture", [item(), item("rev-2", 2, "2026-12-27T09:15:00Z", "Corrected", "Corrected.", "rev-1")], next_cursor="cursor-2")
        now = datetime(2026, 12, 28, tzinfo=timezone.utc)
        with self.assertRaises(IngestionError):
            await ingest_batch(provider, repo, None, now=now)
        repo.clear_failures()
        retry = await ingest_batch(provider, repo, None, now=now)
        self.assertEqual(retry.inserted, 2)
        self.assertEqual(retry.duplicates, 0)
        self.assertEqual(len(await repo.list_revisions()), 2)

    async def test_failed_batch_rolls_back_revisions_and_checkpoint_atomically(self):
        repo = InMemoryNewsRepository(fail_on_write_number=2)
        provider = FixtureNewsProvider("fixture", [
            item(),
            item("rev-2", 2, "2026-12-27T09:15:00Z", "Corrected", "Corrected.", "rev-1"),
        ], next_cursor="cursor-after")
        with self.assertRaises(IngestionError):
            await ingest_batch(
                provider, repo, None,
                now=datetime(2026, 12, 28, tzinfo=timezone.utc),
            )
        self.assertEqual(await repo.list_revisions(), [])
        self.assertIsNone(await repo.get_cursor("fixture"))

    async def test_rate_limit_does_not_mark_old_data_fresh(self):
        repo = InMemoryNewsRepository()
        await repo.seed(item())
        provider = FixtureNewsProvider("fixture", [], rate_limited=True)
        report = await ingest_batch(provider, repo, None, now=datetime(2026, 12, 28, tzinfo=timezone.utc))
        health = await repo.get_provider_health("fixture")
        self.assertEqual(report.status, "rate_limited")
        self.assertFalse(health["fresh"])
        self.assertEqual(health["last_successful_fetch_at"], None)


    async def test_revision_requires_existing_latest_predecessor(self):
        repo = InMemoryNewsRepository()
        provider = FixtureNewsProvider("fixture", [
            item("rev-2", 2, "2026-12-27T09:15:00Z", "Corrected", "Corrected.", "rev-1")
        ])
        with self.assertRaises(IngestionError):
            await ingest_batch(
                provider, repo, None,
                now=datetime(2026, 12, 28, tzinfo=timezone.utc),
            )

    async def test_revision_cannot_branch_from_an_older_revision(self):
        repo = InMemoryNewsRepository()
        provider = FixtureNewsProvider("fixture", [
            item(),
            item("rev-2", 2, "2026-12-27T09:15:00Z", "Second", "Second.", "rev-1"),
            item("rev-3", 3, "2026-12-27T09:30:00Z", "Third", "Third.", "rev-1"),
        ])
        with self.assertRaises(IngestionError):
            await ingest_batch(
                provider, repo, None,
                now=datetime(2026, 12, 28, tzinfo=timezone.utc),
            )
        revisions = await repo.list_revisions()
        self.assertEqual(revisions, [])
        self.assertIsNone(await repo.get_cursor("fixture"))


    async def test_quarantine_does_not_persist_exception_message_or_raw_content(self):
        repo = InMemoryNewsRepository()
        payload = {
            "kind": "article",
            "provider_item_id": "unsafe-item",
            "headline": "PRIVATE HEADLINE",
            "body": "PRIVATE RAW BODY",
        }
        await repo.quarantine(ProviderItem(kind="article", payload=payload),
                              ValueError("PRIVATE RAW BODY"))
        serialized = repr(await repo.list_quarantine())
        self.assertNotIn("PRIVATE HEADLINE", serialized)
        self.assertNotIn("PRIVATE RAW BODY", serialized)


if __name__ == "__main__":
    unittest.main()
