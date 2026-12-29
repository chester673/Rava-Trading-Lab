"""Tests for exact and least-privilege canonical RNI source resolution."""
import hashlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "news-intelligence"))

from canonical_source_resolver import (
    PostgresCanonicalSourceResolver,
    SourceRevisionIntegrityError,
)


def source_row(**overrides):
    row = {
        "provider_id": "provider-a",
        "provider_item_id": "item-1",
        "source_revision": "revision-1",
        "record_schema_version": "1.0.0",
        "record_provider_id": "provider-a",
        "record_provider_item_id": "item-1",
        "record_source_revision": "revision-1",
        "source_contract_version": "rni-canonical-source-v1",
        "title_text": "  CPI rose 3.2%\n",
        "body_text": "  Inflation remained elevated.\u00a0",
    }
    row.update(overrides)
    return row


class _Acquire:
    def __init__(self, connection):
        self.connection = connection

    async def __aenter__(self):
        return self.connection

    async def __aexit__(self, exc_type, exc, tb):
        return False


class _Connection:
    def __init__(self, row):
        self.row = row
        self.query = None
        self.args = None

    async def fetchrow(self, query, *args):
        self.query = query
        self.args = args
        return self.row


class _Pool:
    def __init__(self, row):
        self.connection = _Connection(row)

    def acquire(self):
        return _Acquire(self.connection)


class CanonicalSourceResolverTests(unittest.IsolatedAsyncioTestCase):
    async def test_resolves_exact_identity_and_independent_exact_utf8_hashes(self):
        row = source_row()
        pool = _Pool(row)
        resolved = await PostgresCanonicalSourceResolver(pool).resolve(
            "provider-a", "item-1", "revision-1"
        )
        self.assertEqual(resolved.title_text, row["title_text"])
        self.assertEqual(resolved.body_text, row["body_text"])
        self.assertEqual(
            resolved.title_sha256,
            hashlib.sha256(row["title_text"].encode("utf-8")).hexdigest(),
        )
        self.assertEqual(
            resolved.body_sha256,
            hashlib.sha256(row["body_text"].encode("utf-8")).hexdigest(),
        )
        self.assertIn("rni_rights_canonical_source_v1", pool.connection.query)
        self.assertNotIn("FROM rni_news_revisions", pool.connection.query)
        self.assertEqual(pool.connection.args, ("provider-a", "item-1", "revision-1"))

    async def test_issuer_protocol_resolves_revision_id_alias(self):
        row = source_row()
        resolved = await PostgresCanonicalSourceResolver(_Pool(row)).get_exact_source_revision(
            "provider-a", "item-1", "revision-1"
        )
        self.assertEqual(resolved.revision_id, "revision-1")
        self.assertEqual(resolved.source_revision, "revision-1")
        self.assertEqual(resolved.title_text, row["title_text"])

    async def test_missing_exact_revision_returns_none(self):
        self.assertIsNone(await PostgresCanonicalSourceResolver(_Pool(None)).resolve(
            "provider-a", "item-1", "missing-revision"
        ))

    async def test_record_identity_mismatch_fails_closed(self):
        with self.assertRaises(SourceRevisionIntegrityError):
            await PostgresCanonicalSourceResolver(
                _Pool(source_row(record_provider_item_id="other-item"))
            ).resolve("provider-a", "item-1", "revision-1")

    async def test_unknown_contract_version_fails_closed(self):
        with self.assertRaises(SourceRevisionIntegrityError):
            await PostgresCanonicalSourceResolver(
                _Pool(source_row(source_contract_version="rni-canonical-source-v2"))
            ).resolve("provider-a", "item-1", "revision-1")

    async def test_missing_title_or_body_fails_closed(self):
        for field in ("title_text", "body_text"):
            row = source_row(**{field: None})
            with self.subTest(field=field):
                with self.assertRaises(SourceRevisionIntegrityError):
                    await PostgresCanonicalSourceResolver(_Pool(row)).resolve(
                        "provider-a", "item-1", "revision-1"
                    )

    async def test_blank_identity_arguments_are_rejected(self):
        resolver = PostgresCanonicalSourceResolver(_Pool(None))
        with self.assertRaises(ValueError):
            await resolver.resolve(" ", "item-1", "revision-1")


class CanonicalSourceResolverPostgresTests(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        import os
        cls.database_url = os.environ.get("RNI_TEST_DATABASE_URL")
        if not cls.database_url:
            raise unittest.SkipTest("RNI_TEST_DATABASE_URL is not configured")

    async def asyncSetUp(self):
        import asyncpg
        from uuid import uuid4

        self.asyncpg = asyncpg
        self.schema = "rni_source_test_" + uuid4().hex
        self.admin = await asyncpg.connect(self.database_url)
        await self.admin.execute(f'CREATE SCHEMA "{self.schema}"')
        self.pool = await asyncpg.create_pool(
            self.database_url,
            min_size=1,
            max_size=3,
            server_settings={"search_path": self.schema},
        )
        for name in (
            "0001_news_intelligence.sql",
            "0009_rni_rights_decision_ledger.sql",
            "0010_rni_canonical_source_view.sql",
        ):
            migration = (ROOT / "backend" / "migrations" / name).read_text(encoding="utf-8")
            async with self.pool.acquire() as connection:
                await connection.execute(migration)

    async def asyncTearDown(self):
        await self.pool.close()
        await self.admin.execute(f'DROP SCHEMA "{self.schema}" CASCADE')
        await self.admin.close()

    async def _insert_source(self):
        record = {
            "schema_version": "1.0.0",
            "provider_id": "provider-db",
            "provider_item_id": "item-db",
            "revision_id": "revision-db-1",
            "headline": "  Gold rises\n",
            "body": "  Exact body with non-breaking space.\u00a0",
        }
        async with self.pool.acquire() as connection:
            await connection.execute(
                """
                INSERT INTO rni_news_revisions (
                    provider_id, provider_item_id, revision_id, revision_sequence,
                    supersedes_revision_id, content_hash, source_contract_version, record
                ) VALUES ($1,$2,$3,1,NULL,$4,$5,$6::jsonb)
                """,
                "provider-db", "item-db", "revision-db-1", "a" * 64,
                "rni-canonical-source-v1", json.dumps(record, ensure_ascii=False),
            )
        return record

    async def test_view_resolves_exact_revision_and_preserves_source_text(self):
        from canonical_source_resolver import PostgresCanonicalSourceResolver

        record = await self._insert_source()
        resolved = await PostgresCanonicalSourceResolver(self.pool, schema=self.schema).resolve(
            "provider-db", "item-db", "revision-db-1"
        )
        self.assertEqual(resolved.title_text, record["headline"])
        self.assertEqual(resolved.body_text, record["body"])
        self.assertEqual(
            resolved.title_sha256,
            hashlib.sha256(record["headline"].encode("utf-8")).hexdigest(),
        )

    async def test_legacy_unversioned_revision_is_not_exposed_for_attestation(self):
        from canonical_source_resolver import PostgresCanonicalSourceResolver

        record = {
            "schema_version": "1.0.0",
            "provider_id": "legacy-provider",
            "provider_item_id": "legacy-item",
            "revision_id": "legacy-revision",
            "headline": "Legacy title",
            "body": "Legacy body",
        }
        async with self.pool.acquire() as connection:
            await connection.execute(
                """
                INSERT INTO rni_news_revisions (
                    provider_id, provider_item_id, revision_id, revision_sequence,
                    supersedes_revision_id, content_hash, source_contract_version, record
                ) VALUES ($1,$2,$3,1,NULL,$4,NULL,$5::jsonb)
                """,
                "legacy-provider", "legacy-item", "legacy-revision", "b" * 64,
                json.dumps(record),
            )
        resolved = await PostgresCanonicalSourceResolver(self.pool, schema=self.schema).resolve(
            "legacy-provider", "legacy-item", "legacy-revision"
        )
        self.assertIsNone(resolved)

    async def test_source_revision_rows_are_immutable_including_truncate(self):
        await self._insert_source()
        async with self.pool.acquire() as connection:
            with self.assertRaises(self.asyncpg.PostgresError):
                await connection.execute(
                    "UPDATE rni_news_revisions SET record = '{}'::jsonb WHERE provider_id = $1",
                    "provider-db",
                )
            with self.assertRaises(self.asyncpg.PostgresError):
                await connection.execute(
                    "DELETE FROM rni_news_revisions WHERE provider_id = $1",
                    "provider-db",
                )
            with self.assertRaises(self.asyncpg.PostgresError):
                await connection.execute("TRUNCATE TABLE rni_news_revisions")

    async def test_source_reader_role_can_read_view_but_not_base_table(self):
        from uuid import uuid4

        await self._insert_source()
        role = "rni_source_reader_" + uuid4().hex
        await self.admin.execute(f'CREATE ROLE "{role}" NOLOGIN')
        try:
            await self.admin.execute(f'GRANT USAGE ON SCHEMA "{self.schema}" TO "{role}"')
            await self.admin.execute(
                f'GRANT SELECT ON "{self.schema}".rni_rights_canonical_source_v1 TO "{role}"'
            )
            async with self.pool.acquire() as connection:
                try:
                    await connection.execute(f'SET ROLE "{role}"')
                    row = await connection.fetchrow(
                        "SELECT title_text FROM rni_rights_canonical_source_v1 "
                        "WHERE provider_id = $1 AND provider_item_id = $2",
                        "provider-db", "item-db",
                    )
                    self.assertEqual(row["title_text"], "  Gold rises\n")
                    with self.assertRaises(self.asyncpg.InsufficientPrivilegeError):
                        await connection.fetchval("SELECT count(*) FROM rni_news_revisions")
                finally:
                    await connection.execute("RESET ROLE")
        finally:
            await self.admin.execute(f'DROP OWNED BY "{role}"')
            await self.admin.execute(f'DROP ROLE "{role}"')


if __name__ == "__main__":
    unittest.main()
