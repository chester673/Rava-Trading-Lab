"""Behavioral tests for relational/JSONB identity checks in the read adapter."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "news-intelligence"))

from read_api import NewsReadAccessError, PostgresNewsReadRepository


class FakeConnection:
    def __init__(self, row):
        self.row = row

    async def fetchrow(self, query, *args):
        return self.row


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
    }
    return {
        "provider_id": "provider-a",
        "provider_item_id": "story-a",
        "revision_id": "revision-a",
        "revision_sequence": 2,
        "supersedes_revision_id": "revision-prev",
        "content_hash": "a" * 64,
        "record": record,
    }


class ReadRepositoryIdentityIntegrityTests(unittest.IsolatedAsyncioTestCase):
    async def test_repository_accepts_matching_relational_and_jsonb_identity(self):
        repository = PostgresNewsReadRepository(FakePool(valid_row()))
        result = await repository.get_revision("provider-a", "story-a")
        self.assertEqual(result["revision_id"], "revision-a")

    async def test_repository_rejects_relational_jsonb_identity_mismatch(self):
        mismatch_cases = (
            ("provider_id", "provider-forged"),
            ("provider_item_id", "different-story"),
            ("revision_id", "different-revision"),
            ("revision_sequence", 99),
            ("supersedes_revision_id", "forged-predecessor"),
            ("content_hash", "f" * 64),
        )
        for field, forged_value in mismatch_cases:
            with self.subTest(field=field):
                row = valid_row()
                row["record"] = dict(row["record"])
                row["record"][field] = forged_value
                repository = PostgresNewsReadRepository(FakePool(row))
                with self.assertRaisesRegex(NewsReadAccessError, "identity"):
                    await repository.get_revision("provider-a", "story-a")


if __name__ == "__main__":
    unittest.main()
