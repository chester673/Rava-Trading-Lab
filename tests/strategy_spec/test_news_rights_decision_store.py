"""Behavioral tests for immutable RNI rights decision validation."""
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "news-intelligence"))

from rights_decision_store import RightsDecisionRecord, validate_rights_decision


def valid_record(**overrides):
    now = datetime.now(timezone.utc)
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
        scope={
            "action": "translate",
            "target_language": "fa",
            "operation_kind": "provider_translation",
        },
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

    def test_accepts_only_explicit_operation_kind_in_signed_scope(self):
        for operation_kind in ("provider_translation", "human_correction"):
            with self.subTest(operation_kind=operation_kind):
                validate_rights_decision(valid_record(
                    scope={
                        "action": "translate",
                        "target_language": "fa",
                        "operation_kind": operation_kind,
                    }
                ))

    def test_rejects_translation_decision_without_operation_kind(self):
        with self.assertRaises(ValueError):
            validate_rights_decision(valid_record(
                scope={"action": "translate", "target_language": "fa"}
            ))

    def test_rejects_unknown_operation_kind(self):
        with self.assertRaises(ValueError):
            validate_rights_decision(valid_record(
                scope={
                    "action": "translate",
                    "target_language": "fa",
                    "operation_kind": "arbitrary",
                }
            ))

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
        self.admin = await asyncpg.connect(self.database_url)
        self.pool = await asyncpg.create_pool(
            self.database_url,
            min_size=1,
            max_size=4,
            server_settings={"search_path": "public"},
        )
        migrations = sorted((ROOT / "backend" / "migrations").glob("*.sql"))
        async with self.pool.acquire() as connection:
            # Migration 0015 evolves the getter's OUT row type. This suite replays
            # the full migration chain per test, so remove the v2 function first.
            await connection.execute(
                "DROP FUNCTION IF EXISTS public.rni_get_translation_provider_operation_v1(TEXT)"
            )
            for migration_path in migrations:
                await connection.execute(migration_path.read_text(encoding="utf-8"))

    async def asyncTearDown(self):
        await self.pool.close()
        await self.admin.execute(
            "DROP TRIGGER IF EXISTS reject_rights_event_insert_trg "
            "ON public.rni_rights_decision_events"
        )
        await self.admin.execute(
            "DROP FUNCTION IF EXISTS public.reject_rights_event_insert()"
        )
        await self.admin.close()

    async def test_audit_history_rejects_truncate(self):
        async with self.pool.acquire() as connection:
            with self.assertRaises(self.asyncpg.PostgresError):
                await connection.execute("TRUNCATE TABLE rni_rights_decision_events")


    async def test_concurrent_versions_are_serialized_and_only_latest_is_current(self):
        import asyncio
        from dataclasses import replace
        from rights_decision_store import PostgresRightsDecisionStore

        store = PostgresRightsDecisionStore(self.pool)
        first = valid_record(
            decision_id="concurrent-version-a",
            decision_series_id="concurrent-series",
            correlation_id="concurrent-a",
        )
        second = replace(
            first,
            decision_id="concurrent-version-b",
            correlation_id="concurrent-b",
        )
        versions = await asyncio.gather(
            store.append_decision_version(first),
            store.append_decision_version(second),
        )
        self.assertEqual(sorted(versions), [1, 2])

        rows = await self.admin.fetch(
            "SELECT decision_id, decision_version FROM public.rni_rights_decisions "
            "WHERE decision_series_id = $1 ORDER BY decision_version",
            "concurrent-series",
        )
        self.assertEqual([row["decision_version"] for row in rows], [1, 2])
        current = await self.admin.fetchrow(
            "SELECT decision_id FROM public.rni_rights_decision_current "
            "WHERE decision_series_id = $1",
            "concurrent-series",
        )
        expected_current = (
            "concurrent-version-a" if versions[0] == 2 else "concurrent-version-b"
        )
        self.assertEqual(current["decision_id"], expected_current)
        self.assertIsNone(await store.get_approved_decision(
            "concurrent-version-b" if expected_current == "concurrent-version-a"
            else "concurrent-version-a"
        ))
        self.assertIsNotNone(await store.get_approved_decision(expected_current))

    async def test_stale_version_cannot_revoke_newer_current_approval(self):
        from dataclasses import replace
        from rights_decision_store import PostgresRightsDecisionStore

        store = PostgresRightsDecisionStore(self.pool)
        first = valid_record(
            decision_id="revoke-version-a",
            decision_series_id="revoke-series",
            correlation_id="revoke-a",
        )
        second = replace(
            first,
            decision_id="revoke-version-b",
            correlation_id="revoke-b",
        )
        self.assertEqual(await store.append_decision_version(first), 1)
        self.assertEqual(await store.append_decision_version(second), 2)
        self.assertFalse(await store.revoke_decision(
            first.decision_id, 1, "security-admin", "stale_version", "revoke-stale"
        ))
        self.assertIsNotNone(await store.get_approved_decision(second.decision_id))
        self.assertTrue(await store.revoke_decision(
            second.decision_id, 2, "security-admin", "source_rights_withdrawn", "revoke-current"
        ))
        self.assertIsNone(await store.get_approved_decision(second.decision_id))

    async def test_event_insert_failure_rolls_back_decision_and_projection(self):
        from rights_decision_store import PostgresRightsDecisionStore

        async with self.pool.acquire() as connection:
            await connection.execute("""
                CREATE FUNCTION reject_rights_event_insert() RETURNS trigger
                LANGUAGE plpgsql AS 'BEGIN RAISE EXCEPTION ''injected audit failure''; END;';
                CREATE TRIGGER reject_rights_event_insert_trg
                BEFORE INSERT ON rni_rights_decision_events
                FOR EACH ROW EXECUTE FUNCTION reject_rights_event_insert();
            """)
        store = PostgresRightsDecisionStore(self.pool)
        record = valid_record(
            decision_id="rollback-version-a",
            decision_series_id="rollback-series",
            correlation_id="rollback-a",
        )
        with self.assertRaises(self.asyncpg.PostgresError):
            await store.append_decision_version(record)
        async with self.pool.acquire() as connection:
            decision_count = await connection.fetchval(
                "SELECT count(*) FROM rni_rights_decisions WHERE decision_series_id = $1",
                "rollback-series",
            )
            current_count = await connection.fetchval(
                "SELECT count(*) FROM rni_rights_decision_current WHERE decision_series_id = $1",
                "rollback-series",
            )
        self.assertEqual(decision_count, 0)
        self.assertEqual(current_count, 0)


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

    async def fetchval(self, query, *args):
        self.calls.append((query, args))
        return 1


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

        function_args = next(
            args for query, args in connection.calls
            if "rni_append_rights_decision_v1" in query
        )
        persisted_rights = json.loads(function_args[8])
        persisted_scope = json.loads(function_args[9])
        self.assertEqual(persisted_rights["translation"], "permitted")
        self.assertEqual(persisted_scope["target_language"], "fa")

class _CaptureQueryConnection:
    def __init__(self):
        self.query = None

    async def fetchrow(self, query, *args):
        self.query = query
        return None


class _CaptureQueryAcquire:
    def __init__(self, connection):
        self.connection = connection

    async def __aenter__(self):
        return self.connection

    async def __aexit__(self, exc_type, exc, tb):
        return False


class _CaptureQueryPool:
    def __init__(self):
        self.connection = _CaptureQueryConnection()

    def acquire(self):
        return _CaptureQueryAcquire(self.connection)


class RightsDecisionQueryQualificationTests(unittest.IsolatedAsyncioTestCase):
    async def test_current_projection_lookup_is_schema_qualified(self):
        from rights_decision_store import PostgresRightsDecisionStore

        pool = _CaptureQueryPool()
        await PostgresRightsDecisionStore(pool).get_approved_decision("decision-1")
        self.assertIn("JOIN public.rni_rights_decision_current", pool.connection.query)
