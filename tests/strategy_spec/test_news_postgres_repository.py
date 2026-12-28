"""PostgreSQL repository contract tests using an asyncpg-compatible fake."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "news-intelligence"))

from postgres_repository import PostgresNewsRepository, StaleCheckpointError


class FakeTransaction:
    def __init__(self, connection):
        self.connection = connection

    async def __aenter__(self):
        self.connection.events.append("BEGIN")
        return self

    async def __aexit__(self, exc_type, exc, tb):
        self.connection.events.append("ROLLBACK" if exc_type else "COMMIT")
        return False


class FakeConnection:
    def __init__(self, *, cursor=None, existing=None, latest=None):
        self.cursor = cursor
        self.existing = existing
        self.latest = latest
        self.events = []
        self.calls = []

    def transaction(self):
        return FakeTransaction(self)

    async def execute(self, query, *args):
        self.calls.append((query, args))
        self.events.append(query.strip().split()[0].upper())
        return "INSERT 0 1"

    async def fetchrow(self, query, *args):
        self.calls.append((query, args))
        normalized = " ".join(query.lower().split())
        if "for update" in normalized and "provider_state" in normalized:
            return {"cursor": self.cursor}
        if "from rni_news_revisions" in normalized and "content_hash" in normalized:
            return self.existing
        if "from rni_news_revisions" in normalized and "order by revision_sequence" in normalized:
            return self.latest
        return None


class FakeAcquire:
    def __init__(self, connection):
        self.connection = connection

    async def __aenter__(self):
        return self.connection

    async def __aexit__(self, exc_type, exc, tb):
        return False


class FakePool:
    def __init__(self, connection):
        self.connection = connection

    def acquire(self):
        return FakeAcquire(self.connection)


def canonical_record():
    return {
        "provider_id": "fixture",
        "provider_item_id": "story-1",
        "revision_id": "rev-1",
        "revision_sequence": 1,
        "supersedes_revision_id": None,
        "content_hash": "a" * 64,
        "headline": "Example headline",
        "body": "Example body",
    }


class PostgresRepositoryContractTests(unittest.IsolatedAsyncioTestCase):
    async def test_batch_and_checkpoint_share_one_database_transaction(self):
        connection = FakeConnection(cursor=None)
        repository = PostgresNewsRepository(FakePool(connection))
        result = await repository.commit_batch(
            "fixture", [canonical_record()], [], expected_cursor=None,
            next_cursor="cursor-1",
            health={"fresh": True, "last_attempt_at": "2026-12-28T00:00:00Z",
                    "last_successful_fetch_at": "2026-12-28T00:00:00Z",
                    "last_error": None},
        )
        self.assertEqual(result, (True,))
        self.assertEqual(connection.events[0], "BEGIN")
        self.assertEqual(connection.events[-1], "COMMIT")
        sql = " ".join(query.lower() for query, _ in connection.calls)
        self.assertIn("for update", sql)
        self.assertIn("rni_news_revisions", sql)
        self.assertIn("rni_provider_state", sql)

    async def test_stale_checkpoint_aborts_transaction_before_revision_insert(self):
        connection = FakeConnection(cursor="newer-cursor")
        repository = PostgresNewsRepository(FakePool(connection))
        with self.assertRaises(StaleCheckpointError):
            await repository.commit_batch(
                "fixture", [canonical_record()], [], expected_cursor="old-cursor",
                next_cursor="next-cursor", health={"fresh": True},
            )
        self.assertEqual(connection.events[-1], "ROLLBACK")
        self.assertFalse(any("insert into rni_news_revisions" in q.lower()
                             for q, _ in connection.calls))

    async def test_existing_revision_with_same_hash_is_idempotent(self):
        connection = FakeConnection(
            cursor=None, existing={
                "content_hash": "a" * 64,
                "revision_sequence": 1,
                "supersedes_revision_id": None,
            }
        )
        repository = PostgresNewsRepository(FakePool(connection))
        result = await repository.commit_batch(
            "fixture", [canonical_record()], [], expected_cursor=None,
            next_cursor="cursor-1", health={"fresh": True},
        )
        self.assertEqual(result, (False,))
        self.assertFalse(any("insert into rni_news_revisions" in q.lower()
                             for q, _ in connection.calls))

    async def test_existing_revision_with_same_hash_but_conflicting_lineage_is_rejected(self):
        connection = FakeConnection(
            cursor=None,
            existing={
                "content_hash": "a" * 64,
                "revision_sequence": 7,
                "supersedes_revision_id": "unexpected-predecessor",
            },
        )
        repository = PostgresNewsRepository(FakePool(connection))
        with self.assertRaises(ValueError):
            await repository.commit_batch(
                "fixture", [canonical_record()], [], expected_cursor=None,
                next_cursor="cursor-1", health={"fresh": True},
            )
        self.assertEqual(connection.events[-1], "ROLLBACK")

    async def test_existing_revision_with_different_hash_is_rejected(self):
        connection = FakeConnection(
            cursor=None, existing={"content_hash": "b" * 64}
        )
        repository = PostgresNewsRepository(FakePool(connection))
        with self.assertRaises(ValueError):
            await repository.commit_batch(
                "fixture", [canonical_record()], [], expected_cursor=None,
                next_cursor="cursor-1", health={"fresh": True},
            )
        self.assertEqual(connection.events[-1], "ROLLBACK")

    async def test_quarantine_persists_only_safe_metadata(self):
        connection = FakeConnection(cursor=None)
        repository = PostgresNewsRepository(FakePool(connection))
        unsafe = {"kind": "article", "provider_item_id": "bad-1",
                  "headline": "PRIVATE RAW HEADLINE", "body": "PRIVATE RAW BODY"}
        await repository.commit_batch(
            "fixture", [], [(unsafe, ValueError("PRIVATE EXCEPTION DETAIL"))],
            expected_cursor=None, next_cursor="cursor-1", health={"fresh": True},
        )
        quarantine_calls = [
            args for query, args in connection.calls
            if "insert into rni_news_quarantine" in query.lower()
        ]
        self.assertEqual(len(quarantine_calls), 1)
        flattened = repr(quarantine_calls[0])
        self.assertNotIn("PRIVATE RAW HEADLINE", flattened)
        self.assertNotIn("PRIVATE RAW BODY", flattened)
        self.assertNotIn("PRIVATE EXCEPTION DETAIL", flattened)

    def test_migration_enforces_revision_identity_sequence_and_lineage(self):
        migration = (ROOT / "backend/migrations/0001_news_intelligence.sql").read_text()
        normalized = " ".join(migration.lower().split())
        self.assertIn("primary key (provider_id, provider_item_id, revision_id)", normalized)
        self.assertIn("unique (provider_id, provider_item_id, revision_sequence)", normalized)
        self.assertIn("foreign key (provider_id, provider_item_id, supersedes_revision_id)", normalized)
        self.assertIn("references rni_news_revisions", normalized)
        self.assertIn("create table if not exists rni_provider_state", normalized)
        self.assertIn("create table if not exists rni_news_quarantine", normalized)


    async def test_health_rejects_naive_datetime(self):
        from datetime import datetime
        connection = FakeConnection()
        repository = PostgresNewsRepository(FakePool(connection))
        with self.assertRaises(ValueError):
            await repository.record_provider_health(
                "fixture", fresh=False,
                last_attempt_at=datetime(2026, 12, 28, 12, 0, 0),
            )
        self.assertEqual(connection.calls, [])

    async def test_health_requires_boolean_fresh_flag(self):
        connection = FakeConnection()
        repository = PostgresNewsRepository(FakePool(connection))
        with self.assertRaises(ValueError):
            await repository.record_provider_health("fixture", fresh="false")
        self.assertEqual(connection.calls, [])


    async def test_batch_rejects_non_boolean_fresh_before_opening_transaction(self):
        connection = FakeConnection()
        repository = PostgresNewsRepository(FakePool(connection))
        with self.assertRaises(ValueError):
            await repository.commit_batch(
                "fixture", [], [], expected_cursor=None,
                next_cursor="cursor-1", health={"fresh": "false"},
            )
        self.assertEqual(connection.calls, [])

    async def test_health_accepts_timezone_aware_datetime(self):
        from datetime import datetime, timezone
        connection = FakeConnection()
        repository = PostgresNewsRepository(FakePool(connection))
        await repository.record_provider_health(
            "fixture",
            fresh=True,
            last_attempt_at=datetime(2026, 12, 28, 12, 0, tzinfo=timezone.utc),
        )
        self.assertEqual(len(connection.calls), 1)
        self.assertEqual(connection.calls[0][1][2].utcoffset().total_seconds(), 0)


if __name__ == "__main__":
    unittest.main()
