"""Behavioral tests for relational/JSONB revision identity integrity."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "news-intelligence"))

from research import PostgresNewsResearchRepository


class FakeConnection:
    def __init__(self, row):
        self.row = row

    async def fetch(self, query, instrument_id):
        return [self.row]


class AcquireContext:
    def __init__(self, connection):
        self.connection = connection

    async def __aenter__(self):
        return self.connection

    async def __aexit__(self, exc_type, exc, tb):
        return False


class FakePool:
    def __init__(self, row):
        self.connection = FakeConnection(row)

    def acquire(self):
        return AcquireContext(self.connection)


def valid_row():
    record = {
        "provider_id": "provider-a",
        "provider_item_id": "story-a",
        "revision_id": "revision-a",
        "revision_sequence": 2,
        "supersedes_revision_id": "revision-prev",
        "content_hash": "a" * 64,
        "published_at": "2026-12-28T08:00:00Z",
        "available_at": "2026-12-28T09:00:00Z",
    }
    return {
        "provider_id": "provider-a",
        "provider_item_id": "story-a",
        "revision_id": "revision-a",
        "revision_sequence": 2,
        "supersedes_revision_id": "revision-prev",
        "content_hash": "a" * 64,
        "record": record,
        "instrument_id": None,
        "relevance_score": None,
        "confidence": None,
        "rationale": None,
        "evidence": None,
        "method_version": None,
        "assessed_at": None,
        "created_at": None,
        "translations": [],
        "impacts": [],
        "reactions": [],
    }


class ResearchIdentityIntegrityTests(unittest.IsolatedAsyncioTestCase):
    async def test_loader_accepts_matching_relational_and_jsonb_identity(self):
        repository = PostgresNewsResearchRepository(FakePool(valid_row()))
        candidates = await repository.list_research_candidates("fx-eurusd")
        self.assertEqual(len(candidates), 1)
        self.assertEqual(candidates[0]["source"]["revision_id"], "revision-a")

    async def test_loader_fails_closed_on_each_relational_jsonb_identity_mismatch(self):
        mismatch_cases = (
            ("provider_id", "provider-forged"),
            ("provider_item_id", "different-story"),
            ("revision_id", "different-revision"),
            ("revision_sequence", 99),
            ("revision_sequence", True),
            ("supersedes_revision_id", "forged-predecessor"),
            ("content_hash", "f" * 64),
        )
        for field, forged_value in mismatch_cases:
            with self.subTest(field=field):
                row = valid_row()
                row["record"] = dict(row["record"])
                row["record"][field] = forged_value
                repository = PostgresNewsResearchRepository(FakePool(row))
                with self.assertRaisesRegex(ValueError, "identity"):
                    await repository.list_research_candidates("fx-eurusd")


if __name__ == "__main__":
    unittest.main()
