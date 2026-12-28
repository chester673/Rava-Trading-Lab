"""Real PostgreSQL integration tests for RNI persistence.

Set RNI_TEST_DATABASE_URL to enable these tests. The CI workflow provisions an
isolated PostgreSQL service; ordinary local runs safely skip this module.
"""
import asyncio
import os
import sys
import unittest
from pathlib import Path
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "news-intelligence"))

from postgres_repository import PostgresNewsRepository, StaleCheckpointError


DATABASE_URL = os.environ.get("RNI_TEST_DATABASE_URL")


@unittest.skipUnless(DATABASE_URL, "RNI_TEST_DATABASE_URL is not configured")
class PostgresNewsRepositoryIntegrationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        import asyncpg

        self.pool = await asyncpg.create_pool(DATABASE_URL, min_size=1, max_size=4)
        self.repository = PostgresNewsRepository(self.pool)
        migration = (ROOT / "backend/migrations/0001_news_intelligence.sql").read_text()
        async with self.pool.acquire() as connection:
            await connection.execute(migration)
        self.provider_id = f"integration-{uuid4().hex}"

    async def asyncTearDown(self):
        async with self.pool.acquire() as connection:
            await connection.execute(
                "DELETE FROM rni_news_revisions WHERE provider_id = $1",
                self.provider_id,
            )
            await connection.execute(
                "DELETE FROM rni_news_quarantine WHERE provider_id = $1",
                self.provider_id,
            )
            await connection.execute(
                "DELETE FROM rni_provider_state WHERE provider_id = $1",
                self.provider_id,
            )
        await self.pool.close()

    def record(self, item_id, revision_id="rev-1", sequence=1, supersedes=None):
        return {
            "provider_id": self.provider_id,
            "provider_item_id": item_id,
            "revision_id": revision_id,
            "revision_sequence": sequence,
            "supersedes_revision_id": supersedes,
            "content_hash": ("a" if sequence == 1 else "b") * 64,
            "headline": f"Headline {item_id}",
            "body": f"Body {item_id}",
        }

    def health(self):
        return {
            "fresh": True,
            "last_attempt_at": "2026-12-28T00:00:00Z",
            "last_successful_fetch_at": "2026-12-28T00:00:00Z",
            "last_error": None,
        }

    async def test_real_database_commits_revision_and_checkpoint(self):
        result = await self.repository.commit_batch(
            self.provider_id, [self.record("story-1")], [],
            next_cursor="cursor-1", health=self.health(), expected_cursor=None,
        )
        self.assertEqual(result, (True,))
        self.assertEqual(await self.repository.get_cursor(self.provider_id), "cursor-1")
        async with self.pool.acquire() as connection:
            row = await connection.fetchrow(
                """
                SELECT revision_sequence, content_hash
                FROM rni_news_revisions
                WHERE provider_id = $1 AND provider_item_id = $2
                """,
                self.provider_id, "story-1",
            )
        self.assertEqual(row["revision_sequence"], 1)
        self.assertEqual(row["content_hash"], "a" * 64)

    async def test_real_database_rolls_back_revision_and_checkpoint_together(self):
        valid = self.record("story-valid")
        invalid = self.record("story-invalid", sequence=True)
        with self.assertRaises(ValueError):
            await self.repository.commit_batch(
                self.provider_id, [valid, invalid], [],
                next_cursor="must-not-commit", health=self.health(),
                expected_cursor=None,
            )
        self.assertIsNone(await self.repository.get_cursor(self.provider_id))
        async with self.pool.acquire() as connection:
            count = await connection.fetchval(
                "SELECT COUNT(*) FROM rni_news_revisions WHERE provider_id = $1",
                self.provider_id,
            )
        self.assertEqual(count, 0)

    async def test_concurrent_batches_cannot_commit_from_same_checkpoint(self):
        async def commit(item_id, cursor):
            return await self.repository.commit_batch(
                self.provider_id, [self.record(item_id)], [],
                next_cursor=cursor, health=self.health(), expected_cursor=None,
            )

        results = await asyncio.gather(
            commit("story-a", "cursor-a"),
            commit("story-b", "cursor-b"),
            return_exceptions=True,
        )
        successes = [result for result in results if isinstance(result, tuple)]
        stale = [result for result in results if isinstance(result, StaleCheckpointError)]
        self.assertEqual(len(successes), 1)
        self.assertEqual(len(stale), 1)
        self.assertIn(await self.repository.get_cursor(self.provider_id), {"cursor-a", "cursor-b"})
        async with self.pool.acquire() as connection:
            count = await connection.fetchval(
                "SELECT COUNT(*) FROM rni_news_revisions WHERE provider_id = $1",
                self.provider_id,
            )
        self.assertEqual(count, 1)


if __name__ == "__main__":
    unittest.main()
