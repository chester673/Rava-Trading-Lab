"""Behavioral tests for immutable RNI rights decision validation."""
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "news-intelligence"))

from rights_decision_store import RightsDecisionRecord, validate_rights_decision


def valid_record(**overrides):
    now = datetime(2026, 12, 29, 3, 0, tzinfo=timezone.utc)
    values = dict(
        decision_id="decision-version-1",
        decision_series_id="decision-series-1",
        provider_id="provider",
        provider_item_id="item-1",
        source_revision="revision-1",
        source_contract_version="rni-canonical-source-v1",
        source_title_hash="a" * 64,
        source_body_hash="b" * 64,
        rights_classification={
            "collection": "permitted", "storage": "permitted",
            "internal_research": "permitted", "translation": "permitted",
            "display": "unknown", "redistribution": "prohibited",
        },
        scope={"action": "translate", "target_language": "fa"},
        authorization_document_ref="urn:license:approved-1",
        approver_id="approver-1",
        issued_at=now,
        expires_at=now + timedelta(hours=1),
        recorded_by="rights-admin",
        correlation_id="corr-1",
    )
    values.update(overrides)
    return RightsDecisionRecord(**values)


class RightsDecisionValidationTests(unittest.TestCase):
    def test_accepts_exact_source_scoped_internal_translation_approval(self):
        validate_rights_decision(valid_record())

    def test_rejects_missing_internal_research_permission(self):
        record = valid_record(rights_classification={
            "collection": "permitted", "storage": "permitted",
            "internal_research": "unknown", "translation": "permitted",
            "display": "unknown", "redistribution": "prohibited",
        })
        with self.assertRaises(PermissionError):
            validate_rights_decision(record)

    def test_rejects_unknown_right_fields_instead_of_ignoring_them(self):
        rights = dict(valid_record().rights_classification)
        rights["commercial_reuse"] = "permitted"
        with self.assertRaises(ValueError):
            validate_rights_decision(valid_record(rights_classification=rights))

    def test_rejects_noncanonical_digest_and_future_contract(self):
        with self.assertRaises(ValueError):
            validate_rights_decision(valid_record(source_title_hash="A" * 64))
        with self.assertRaises(ValueError):
            validate_rights_decision(valid_record(source_contract_version="rni-canonical-source-v2"))

    def test_rejects_naive_or_inverted_validity_window(self):
        now = datetime(2026, 12, 29, 3, 0)
        with self.assertRaises(ValueError):
            validate_rights_decision(valid_record(issued_at=now))
        with self.assertRaises(ValueError):
            validate_rights_decision(valid_record(expires_at=valid_record().issued_at))


if __name__ == "__main__":
    unittest.main()



class RightsDecisionPostgresIntegrationTests(unittest.IsolatedAsyncioTestCase):
    """Exercise the real migration and store against the CI PostgreSQL service."""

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
        self.schema = "rni_test_" + uuid4().hex
        self.admin = await asyncpg.connect(self.database_url)
        await self.admin.execute(f'CREATE SCHEMA "{self.schema}"')
        self.pool = await asyncpg.create_pool(
            self.database_url,
            min_size=1,
            max_size=4,
            server_settings={"search_path": self.schema},
        )
        migration = (
            ROOT / "backend" / "migrations" / "0009_rni_rights_decision_ledger.sql"
        ).read_text(encoding="utf-8")
        async with self.pool.acquire() as connection:
            await connection.execute(migration)

    async def asyncTearDown(self):
        await self.pool.close()
        await self.admin.execute(f'DROP SCHEMA "{self.schema}" CASCADE')
        await self.admin.close()

    async def test_audit_history_rejects_truncate(self):
        async with self.pool.acquire() as connection:
            with self.assertRaises(self.asyncpg.PostgresError):
                await connection.execute("TRUNCATE TABLE rni_rights_decision_events")


class _Gate:
    def __init__(self):
        import asyncio
        self.entered = asyncio.Event()
        self.release = asyncio.Event()


class _FakeTransaction:
    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        return False


class _FakeConnection:
    def __init__(self):
        self.calls = []

    def transaction(self):
        return _FakeTransaction()

    async def execute(self, query, *args):
        self.calls.append((query, args))
        return "INSERT 0 1"

    async def fetchrow(self, query, *args):
        return None


class _BlockingAcquire:
    def __init__(self, gate, connection):
        self.gate = gate
        self.connection = connection

    async def __aenter__(self):
        self.gate.entered.set()
        await self.gate.release.wait()
        return self.connection

    async def __aexit__(self, exc_type, exc, tb):
        return False


class _BlockingPool:
    def __init__(self, gate, connection):
        self.gate = gate
        self.connection = connection

    def acquire(self):
        return _BlockingAcquire(self.gate, self.connection)


class RightsDecisionSnapshotTests(unittest.IsolatedAsyncioTestCase):
    async def test_mutating_input_mappings_after_call_cannot_change_persisted_approval(self):
        import asyncio
        import json
        from rights_decision_store import PostgresRightsDecisionStore

        rights = dict(valid_record().rights_classification)
        scope = dict(valid_record().scope)
        record = valid_record(rights_classification=rights, scope=scope)
        gate = _Gate()
        connection = _FakeConnection()
        store = PostgresRightsDecisionStore(_BlockingPool(gate, connection))

        pending = asyncio.create_task(store.append_decision_version(record))
        await gate.entered.wait()
        rights["translation"] = "prohibited"
        scope["target_language"] = "ru"
        gate.release.set()
        self.assertEqual(await pending, 1)

        insert_args = next(
            args for query, args in connection.calls
            if "INSERT INTO rni_rights_decisions" in query
        )
        persisted_rights = json.loads(insert_args[9])
        persisted_scope = json.loads(insert_args[10])
        self.assertEqual(persisted_rights["translation"], "permitted")
        self.assertEqual(persisted_scope["target_language"], "fa")
