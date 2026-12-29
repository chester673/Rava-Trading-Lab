"""Real PostgreSQL integration tests for RNI persistence.

Set RNI_TEST_DATABASE_URL to enable these tests. The CI workflow provisions an
isolated PostgreSQL service; ordinary local runs safely skip this module.
"""
import asyncio
import json
import hashlib
import os
import secrets
from urllib.parse import quote, urlsplit, urlunsplit
from datetime import date, datetime, timedelta, timezone
import base64
from decimal import Decimal
import sys
import unittest
from pathlib import Path
from uuid import UUID, uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

_TEST_RIGHTS_SIGNING_KEY = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
_TEST_RIGHTS_PUBLIC_KEY = _TEST_RIGHTS_SIGNING_KEY.public_key().public_bytes(
    Encoding.Raw, PublicFormat.Raw
)


def _test_rights_attestation(provider_id, item_id, revision_id, source_hash, target_language="fa"):
    payload_type = b"application/vnd.in-toto+json"
    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{
            "name": source_subject_name(provider_id, item_id, revision_id),
            "digest": {"sha256": source_hash},
        }],
        "predicateType": "https://ravatronix.dev/attestations/news-rights/v1",
        "predicate": {
            "decision_id": "integration-test-decision",
            "authorization_document_ref": "urn:test:license:translation",
            "scope": {"action": "translate", "target_language": target_language},
            "target_language": target_language,
            "approver_id": "integration-test-approver",
            "issued_at": "2020-01-01T00:00:00Z",
            "expires_at": "2099-01-01T00:00:00Z",
            "rights_classification": {
                "collection": "permitted", "storage": "permitted",
                "internal_research": "permitted", "translation": "permitted",
                "display": "unknown", "redistribution": "prohibited",
            },
        },
    }
    payload = json.dumps(
        statement, sort_keys=True, ensure_ascii=False, separators=(",", ":")
    ).encode("utf-8")
    pae = (
        b"DSSEv1 " + str(len(payload_type)).encode("ascii") + b" "
        + payload_type + b" " + str(len(payload)).encode("ascii") + b" " + payload
    )
    envelope = {
        "payloadType": payload_type.decode("ascii"),
        "payload": base64.b64encode(payload).decode("ascii"),
        "signatures": [{
            "keyid": "integration-test-rights-key",
            "sig": base64.b64encode(_TEST_RIGHTS_SIGNING_KEY.sign(pae)).decode("ascii"),
        }],
    }
    return json.dumps(envelope, sort_keys=True, ensure_ascii=False, separators=(",", ":"))

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "news-intelligence"))

from rights_attestation import source_subject_name
from postgres_repository import PostgresNewsRepository, StaleCheckpointError
from translation import TranslationArtifact
from translation_repository import PostgresTranslationRepository
from source_contract import canonical_source_fields
from translation_v1 import TranslationFieldsArtifact, TranslationFieldsRequest, append_human_correction_fields
from rights_decision_store import RightsDecisionRecord, PostgresRightsDecisionStore
from translation_permit_service import PostgresTranslationPermitService
from translation_repository_v1 import PostgresTranslationV1Repository
from read_api import PostgresNewsReadRepository
from research import NewsResearchQuery, NewsResearchService, PostgresNewsResearchRepository
from canonical_source_resolver import PostgresCanonicalSourceResolver
from rights_authority import RightsAttestationIssuer
from kms_signer_adapter import KmsRightsSigner
from rights_signer import KmsSignatureResponse, TrustedKeyVersion
from rights_attestation import verify_translation_rights_attestation_v2



def _test_rights_attestation_v2(provider_id, item_id, revision_id, title_hash, body_hash, decision_id="integration-v1-decision", operation_kind="provider_translation", issued_at="2020-01-01T00:00:00Z", expires_at="2099-01-01T00:00:00Z", approver_id="integration-v1-approver"):
    payload_type = b"application/vnd.in-toto+json"
    identity = source_subject_name(provider_id, item_id, revision_id)
    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [
            {"name": identity + "/title", "digest": {"sha256": title_hash}},
            {"name": identity + "/body", "digest": {"sha256": body_hash}},
        ],
        "predicateType": "https://ravatronix.dev/attestations/news-rights/v2",
        "predicate": {
            "source_contract_version": "rni-canonical-source-v1",
            "decision_id": decision_id,
            "authorization_document_ref": "urn:test:license:title-body",
            "scope": {"action": "translate", "target_language": "fa", "operation_kind": operation_kind},
            "target_language": "fa",
            "approver_id": approver_id,
            "issued_at": issued_at,
            "expires_at": expires_at,
            "rights_classification": {
                "collection": "permitted", "storage": "permitted",
                "internal_research": "permitted", "translation": "permitted",
                "display": "unknown", "redistribution": "prohibited",
            },
        },
    }
    payload = json.dumps(statement, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    pae = (b"DSSEv1 " + str(len(payload_type)).encode("ascii") + b" "
           + payload_type + b" " + str(len(payload)).encode("ascii") + b" " + payload)
    return {
        "payloadType": payload_type.decode("ascii"),
        "payload": base64.b64encode(payload).decode("ascii"),
        "signatures": [{
            "keyid": "integration-test-rights-key",
            "sig": base64.b64encode(_TEST_RIGHTS_SIGNING_KEY.sign(pae)).decode("ascii"),
        }],
    }


DATABASE_URL = os.environ.get("RNI_TEST_DATABASE_URL")


def _database_url_for_login(login, password):
    parsed = urlsplit(DATABASE_URL)
    host_and_port = parsed.netloc.rsplit("@", 1)[-1]
    authority = f"{quote(login, safe='')}:{quote(password, safe='')}@{host_and_port}"
    return urlunsplit((parsed.scheme, authority, parsed.path, parsed.query, parsed.fragment))


@unittest.skipUnless(DATABASE_URL, "RNI_TEST_DATABASE_URL is not configured")
class PostgresNewsRepositoryIntegrationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        import asyncpg

        self.runtime_pools = []
        self.runtime_login_roles = []
        self.pool = None
        self.addAsyncCleanup(self._cleanup_connections)
        self.pool = await asyncpg.create_pool(DATABASE_URL, min_size=1, max_size=4)
        self.repository = PostgresNewsRepository(self.pool)
        async with self.pool.acquire() as connection:
            # Migration 0015 evolves the getter's OUT row type. This suite replays
            # the full migration chain per test, so remove the v2 function first.
            await connection.execute(
                "DROP FUNCTION IF EXISTS public.rni_get_translation_provider_operation_v1(TEXT)"
            )
            for migration_path in sorted((ROOT / "backend/migrations").glob("*.sql")):
                await connection.execute(migration_path.read_text())
            await connection.execute(
                (ROOT / "backend/ops/rni_translation_roles.sql").read_text()
            )
            await connection.execute(
                (ROOT / "backend/ops/rni_rights_authority_roles.sql").read_text()
            )
            await connection.execute(
                """
                INSERT INTO public.rni_rights_authority_policy
                    (singleton, max_permit_lifetime_seconds, updated_by)
                VALUES (TRUE, 300, 'integration-test')
                ON CONFLICT (singleton) DO UPDATE
                    SET max_permit_lifetime_seconds = EXCLUDED.max_permit_lifetime_seconds,
                        updated_at = clock_timestamp(),
                        updated_by = EXCLUDED.updated_by
                """
            )

        runtime_roles = (
            ("authority", "rni_rights_authority_writer"),
            ("writer", "rni_translation_writer"),
            ("reader", "rni_translation_reader"),
            ("ingestion", "rni_news_ingestion_writer"),
            ("source_reader", "rni_rights_source_reader"),
        )
        suffix = uuid4().hex[:12]
        for service_name, group_role in runtime_roles:
            login_role = f"rni_ci_{service_name}_{suffix}"
            password = secrets.token_urlsafe(32)
            self.runtime_login_roles.append((login_role, group_role, password))
            async with self.pool.acquire() as connection:
                await connection.execute(
                    f"CREATE ROLE {login_role} LOGIN PASSWORD '{password}'"
                )
                await connection.execute(
                    f"GRANT {group_role} TO {login_role} "
                    "WITH INHERIT TRUE, SET FALSE, ADMIN FALSE"
                )
            login_url = _database_url_for_login(login_role, password)
            runtime_pool = await asyncpg.create_pool(
                login_url, min_size=1, max_size=2
            )
            self.runtime_pools.append(runtime_pool)
            setattr(self, f"{service_name}_pool", runtime_pool)

        self.provider_id = f"integration-{uuid4().hex}"

    async def _cleanup_connections(self):
        for runtime_pool in reversed(self.runtime_pools):
            await runtime_pool.close()

        if self.pool is None:
            return

        try:
            async with self.pool.acquire() as connection:
                for login_role, _, _ in self.runtime_login_roles:
                    exists = await connection.fetchval(
                        "SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)",
                        login_role,
                    )
                    if exists:
                        await connection.execute(f"DROP OWNED BY {login_role}")
                        await connection.execute(f"DROP ROLE {login_role}")
        finally:
            await self.pool.close()

    async def asyncTearDown(self):
        async with self.pool.acquire() as connection:
            await connection.execute(
                """
                DELETE FROM rni_news_translations AS t
                 WHERE t.provider_id = $1
                   AND NOT EXISTS (
                       SELECT 1 FROM rni_translation_permits AS p
                        WHERE p.translation_id = t.translation_id
                   )
                """,
                self.provider_id,
            )
            await connection.execute(
                "DELETE FROM rni_news_impact_assessments WHERE provider_id = $1",
                self.provider_id,
            )
            await connection.execute(
                "DELETE FROM rni_news_market_reactions WHERE provider_id = $1",
                self.provider_id,
            )
            await connection.execute(
                "DELETE FROM rni_news_instrument_links WHERE provider_id = $1",
                self.provider_id,
            )
            await connection.execute(
                "DELETE FROM rni_instrument_aliases WHERE instrument_id = $1",
                "metal-xauusd",
            )
            await connection.execute(
                "DELETE FROM rni_instruments WHERE instrument_id = ANY($1::text[])",
                ["metal-xauusd", "impact-fx-eurusd", "impact-guard", "research-fx-eurusd"],
            )
            # Source revisions are append-only; isolated provider IDs remain as test fixtures.
            await connection.execute(
                "DELETE FROM rni_news_quarantine WHERE provider_id = $1",
                self.provider_id,
            )
            await connection.execute(
                "DELETE FROM rni_provider_state WHERE provider_id = $1",
                self.provider_id,
            )
    async def test_runtime_connections_use_independent_login_identities(self):
        import asyncpg

        protected_roles = (
            "rni_schema_owner",
            "rni_rights_authority_writer",
            "rni_translation_writer",
            "rni_translation_reader",
            "rni_news_ingestion_writer",
            "rni_rights_source_reader",
        )
        for pool, (login_role, expected_group, _) in zip(
            self.runtime_pools, self.runtime_login_roles
        ):
            async with pool.acquire() as connection:
                identity = await connection.fetchrow(
                    "SELECT session_user::text AS session_user, current_user::text AS current_user"
                )
                memberships = await connection.fetch(
                    """
                    SELECT granted.rolname AS role_name,
                           membership.inherit_option,
                           membership.set_option,
                           membership.admin_option
                      FROM pg_auth_members AS membership
                      JOIN pg_roles AS granted ON granted.oid = membership.roleid
                      JOIN pg_roles AS member ON member.oid = membership.member
                     WHERE member.rolname = $1
                     ORDER BY granted.rolname
                    """,
                    login_role,
                )
                self.assertEqual(identity["session_user"], login_role)
                self.assertEqual(identity["current_user"], login_role)
                self.assertEqual(len(memberships), 1)
                self.assertEqual(memberships[0]["role_name"], expected_group)
                self.assertTrue(memberships[0]["inherit_option"])
                self.assertFalse(memberships[0]["set_option"])
                self.assertFalse(memberships[0]["admin_option"])

                for protected_role in protected_roles:
                    with self.assertRaises(asyncpg.InsufficientPrivilegeError):
                        await connection.execute(f"SET ROLE {protected_role}")
                    self.assertEqual(
                        await connection.fetchval("SELECT current_user::text"),
                        login_role,
                    )


    async def test_authority_login_appends_metadata_only_rejections_through_restricted_function(self):
        import asyncpg

        event_id = uuid4()
        route_template = "/internal/v1/rights-decisions"
        correlation_id = f"audit-{uuid4().hex}"
        async with self.authority_pool.acquire() as connection:
            identity = await connection.fetchval("SELECT current_user::text")
            self.assertEqual(identity, self.runtime_login_roles[0][0])
            from postgres_rejection_audit import PostgresRejectionAuditSink

            await PostgresRejectionAuditSink(self.authority_pool).append_rejection(
                {
                    "event_id": str(event_id),
                    "route_template": route_template,
                    "http_method": "POST",
                    "http_status": 413,
                    "reason_code": "payload_too_large",
                    "actor_id": "person:integration",
                    "correlation_id": correlation_id,
                }
            )
            with self.assertRaises(asyncpg.InsufficientPrivilegeError):
                await connection.fetchrow(
                    "SELECT * FROM public.rni_security_audit_events WHERE event_id = $1",
                    event_id,
                )
            with self.assertRaises(asyncpg.InsufficientPrivilegeError):
                await connection.execute(
                    "INSERT INTO public.rni_security_audit_events "
                    "(event_id, route_template, http_method, http_status, reason_code, "
                    "actor_id, correlation_id) VALUES ($1,$2,'POST',413,'payload_too_large',"
                    "'person:integration',$3)",
                    uuid4(), route_template, correlation_id,
                )

        async with self.pool.acquire() as connection:
            row = await connection.fetchrow(
                """
                SELECT event_id, route_template, http_method, http_status,
                       reason_code, actor_id, correlation_id
                  FROM public.rni_security_audit_events
                 WHERE event_id = $1
                """,
                event_id,
            )
            self.assertIsNotNone(row)
            self.assertEqual(str(row["event_id"]), str(event_id))
            self.assertEqual(row["route_template"], route_template)
            self.assertEqual(row["http_method"], "POST")
            self.assertEqual(row["http_status"], 413)
            self.assertEqual(row["reason_code"], "payload_too_large")
            self.assertEqual(row["actor_id"], "person:integration")
            self.assertEqual(row["correlation_id"], correlation_id)
            with self.assertRaises(asyncpg.ObjectNotInPrerequisiteStateError):
                await connection.execute(
                    "UPDATE public.rni_security_audit_events "
                    "SET reason_code = 'internal_error' WHERE event_id = $1",
                    event_id,
                )
            with self.assertRaises(asyncpg.ObjectNotInPrerequisiteStateError):
                await connection.execute(
                    "DELETE FROM public.rni_security_audit_events WHERE event_id = $1",
                    event_id,
                )
            with self.assertRaises(asyncpg.ObjectNotInPrerequisiteStateError):
                await connection.execute("TRUNCATE public.rni_security_audit_events")

        async with self.authority_pool.acquire() as connection:
            with self.assertRaises(asyncpg.InvalidParameterValueError):
                await connection.execute(
                    """
                    SELECT public.rni_append_security_audit_rejection_v1(
                        $1::uuid, $2::text, $3::text, $4::integer,
                        $5::text, $6::text, $7::text
                    )
                    """,
                    uuid4(), "/internal/v1/rights-decisions/" + "secret",
                    "POST", 413, "payload_too_large", None, correlation_id,
                )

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

    def translation_repository(self):
        # Legacy non-v1 fixtures use the DBA test connection only. The runtime
        # translation-writer role is intentionally denied direct INSERT.
        return PostgresTranslationRepository(
            self.pool,
            trusted_public_keys={"integration-test-rights-key": _TEST_RIGHTS_PUBLIC_KEY},
        )

    def health(self):
        return {
            "fresh": True,
            "last_attempt_at": "2026-12-28T00:00:00Z",
            "last_successful_fetch_at": "2026-12-28T00:00:00Z",
            "last_error": None,
        }


    async def test_database_decision_source_resolver_and_kms_signer_issue_verified_attestation(self):
        item_id = "story-full-rights-authority-chain"
        source_record = self.record(item_id)
        source_record["schema_version"] = "1.0.0"
        await PostgresNewsRepository(self.ingestion_pool).commit_batch(
            self.provider_id, [source_record], [], next_cursor=None,
            health=self.health(), expected_cursor=None,
        )
        fields = canonical_source_fields(source_record["headline"], source_record["body"])
        now = datetime.now(timezone.utc)
        decision_id = f"decision-{uuid4().hex}"
        decision = RightsDecisionRecord(
            decision_id=decision_id,
            decision_series_id=f"series-{uuid4().hex}",
            provider_id=self.provider_id,
            provider_item_id=item_id,
            source_revision="rev-1",
            source_contract_version="rni-canonical-source-v1",
            source_title_hash=fields.title_sha256,
            source_body_hash=fields.body_sha256,
            rights_classification={
                "collection": "permitted", "storage": "permitted",
                "internal_research": "permitted", "translation": "permitted",
                "display": "unknown", "redistribution": "prohibited",
            },
            scope={"action": "translate", "target_language": "fa", "operation_kind": "provider_translation"},
            authorization_document_ref="urn:test:full-chain-license",
            approver_id="integration-full-chain-approver",
            issued_at=now - timedelta(minutes=1),
            expires_at=now + timedelta(hours=1),
            recorded_by="integration-test",
            correlation_id=f"full-chain-{uuid4().hex}",
        )
        decision_store = PostgresRightsDecisionStore(self.authority_pool)
        await decision_store.append_decision_version(decision)
        source_resolver = PostgresCanonicalSourceResolver(self.source_reader_pool)

        class TestKmsClient:
            async def sign(self, key_version_id, message):
                return KmsSignatureResponse(
                    key_version_id, _TEST_RIGHTS_SIGNING_KEY.sign(message)
                )

        class TestKeyRegistry:
            async def get_key_version(self, key_version_id):
                return TrustedKeyVersion(
                    key_version_id, _TEST_RIGHTS_PUBLIC_KEY, "active", "Ed25519"
                )

        key_version_id = "integration-kms-rights-key-v1"
        signer = KmsRightsSigner(
            TestKmsClient(), TestKeyRegistry(), key_version_id,
            hashlib.sha256(_TEST_RIGHTS_PUBLIC_KEY).hexdigest(),
        )
        issuer = RightsAttestationIssuer(decision_store, source_resolver, signer)
        request = TranslationFieldsRequest(
            source_id=f"{self.provider_id}:{item_id}",
            provider_id=self.provider_id,
            provider_item_id=item_id,
            source_revision="rev-1",
            source_title_hash=fields.title_sha256,
            source_body_hash=fields.body_sha256,
            source_language="en",
            target_language="fa",
        )
        envelope = await issuer.issue_translation_attestation_v2(
            decision_id, request, operation_kind="provider_translation", now=now
        )
        self.assertTrue(verify_translation_rights_attestation_v2(
            envelope, request, {key_version_id: _TEST_RIGHTS_PUBLIC_KEY},
            operation_kind="provider_translation", now=now
        ))

    async def test_canonical_source_resolver_reads_exact_revision_through_source_reader_role(self):
        import asyncpg

        item_id = "story-canonical-source-reader"
        source_record = self.record(item_id)
        source_record["schema_version"] = "1.0.0"
        await PostgresNewsRepository(self.ingestion_pool).commit_batch(
            self.provider_id, [source_record], [], next_cursor=None,
            health=self.health(), expected_cursor=None,
        )
        resolver = PostgresCanonicalSourceResolver(self.source_reader_pool)
        resolved = await resolver.get_exact_source_revision(
            self.provider_id, item_id, "rev-1"
        )
        self.assertIsNotNone(resolved)
        self.assertEqual(resolved.revision_id, "rev-1")
        self.assertEqual(resolved.title_text, f"Headline {item_id}")
        self.assertEqual(resolved.body_text, f"Body {item_id}")
        self.assertEqual(
            await resolver.get_exact_source_revision(self.provider_id, item_id, "rev-missing"),
            None,
        )
        async with self.source_reader_pool.acquire() as connection:
            with self.assertRaises(asyncpg.InsufficientPrivilegeError):
                await connection.fetchval("SELECT COUNT(*) FROM rni_news_revisions")
        async with self.authority_pool.acquire() as connection:
            with self.assertRaises(asyncpg.InsufficientPrivilegeError):
                await connection.fetchval("SELECT COUNT(*) FROM rni_rights_canonical_source_v1")

    async def test_ingestion_role_can_append_but_cannot_mutate_source_history(self):
        import asyncpg

        repository = PostgresNewsRepository(self.ingestion_pool)
        await repository.commit_batch(
            self.provider_id, [self.record("immutable-ingestion-role")], [],
            next_cursor=None, health=self.health(), expected_cursor=None,
        )
        async with self.ingestion_pool.acquire() as connection:
            row = await connection.fetchrow(
                "SELECT source_contract_version FROM rni_news_revisions "
                "WHERE provider_id = $1 AND provider_item_id = $2",
                self.provider_id, "immutable-ingestion-role",
            )
            self.assertEqual(row["source_contract_version"], "rni-canonical-source-v1")
            with self.assertRaises(asyncpg.InsufficientPrivilegeError):
                await connection.execute(
                    "UPDATE rni_news_revisions SET record = '{}'::jsonb "
                    "WHERE provider_id = $1",
                    self.provider_id,
                )
            with self.assertRaises(asyncpg.InsufficientPrivilegeError):
                await connection.execute(
                    "DELETE FROM rni_news_revisions WHERE provider_id = $1",
                    self.provider_id,
                )
            with self.assertRaises(asyncpg.InsufficientPrivilegeError):
                await connection.execute("TRUNCATE TABLE rni_news_revisions")

    async def test_translation_database_roles_separate_private_evidence_from_read_api(self):
        import asyncpg

        async with self.reader_pool.acquire() as connection:
            await connection.fetchval(
                "SELECT COUNT(provider_id) FROM rni_news_translations"
            )
            with self.assertRaises(asyncpg.InsufficientPrivilegeError):
                await connection.fetchval(
                    "SELECT rights_attestation FROM rni_news_translations LIMIT 1"
                )
            with self.assertRaises(asyncpg.InsufficientPrivilegeError):
                await connection.execute(
                    "DELETE FROM rni_news_translations WHERE FALSE"
                )

        async with self.writer_pool.acquire() as connection:
            await connection.fetchval(
                "SELECT rights_attestation FROM rni_news_translations LIMIT 1"
            )
            with self.assertRaises(asyncpg.InsufficientPrivilegeError):
                await connection.execute(
                    "UPDATE rni_news_translations SET translated_text = NULL WHERE FALSE"
                )
            with self.assertRaises(asyncpg.InsufficientPrivilegeError):
                await connection.execute(
                    "DELETE FROM rni_news_translations WHERE FALSE"
                )
            with self.assertRaises(asyncpg.InsufficientPrivilegeError):
                await connection.execute(
                    "INSERT INTO rni_news_translations (translation_id) VALUES ($1)",
                    uuid4(),
                )
            with self.assertRaises(asyncpg.InsufficientPrivilegeError):
                await connection.fetchval(
                    "SELECT permit_id FROM rni_translation_permits LIMIT 1"
                )
            with self.assertRaises(asyncpg.InsufficientPrivilegeError):
                await connection.fetchval(
                    "SELECT operation_id FROM rni_translation_provider_operations LIMIT 1"
                )
            with self.assertRaises(asyncpg.InsufficientPrivilegeError):
                await connection.execute(
                    "UPDATE rni_rights_decision_current SET state = 'revoked' WHERE FALSE"
                )
            with self.assertRaises(asyncpg.InsufficientPrivilegeError):
                await connection.execute(
                    """
                    INSERT INTO rni_rights_decision_events
                        (decision_id, decision_version, event_type, actor_id, reason_code, correlation_id)
                    VALUES ('no-access', 1, 'revoked', 'writer', 'test', 'no-access')
                    """
                )


    async def test_postgres_rejects_malformed_dsse_envelope_even_for_writer_role(self):
        import asyncpg

        await self.repository.commit_batch(
            self.provider_id, [self.record("story-malformed-envelope")], [],
            next_cursor=None, health=self.health(), expected_cursor=None,
        )
        malformed = {
            "payloadType": "application/vnd.in-toto+json",
            "payload": "e30=",
            "signatures": [],
        }
        async with self.pool.acquire() as connection:
            with self.assertRaises(asyncpg.CheckViolationError):
                await connection.execute(
                    """
                    INSERT INTO rni_news_translations (
                        translation_id, idempotency_key, source_id, provider_id,
                        provider_item_id, source_revision, source_text_hash,
                        source_language, target_language, translated_text,
                        engine_id, engine_version, glossary_version, translated_at,
                        quality_status, review_status, revision, rights_attestation
                    )
                    VALUES (
                        $1, $2, $3, $4, $5, 'rev-1', $6, 'en', 'fa', 'ترجمه',
                        'fixture', '1', 'fa-1', $7, 'integrity_passed',
                        'pending', 1, $8::jsonb
                    )
                    """,
                    uuid4(), "b" * 64,
                    f"{self.provider_id}:story-malformed-envelope",
                    self.provider_id, "story-malformed-envelope", "c" * 64,
                    datetime(2026, 12, 29, 1, 0, tzinfo=timezone.utc),
                    json.dumps(malformed),
                )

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


    async def test_read_repository_returns_exact_jsonb_source_and_translation(self):
        await self.repository.commit_batch(
            self.provider_id, [self.record("story-read")], [],
            next_cursor=None, health=self.health(), expected_cursor=None,
        )
        reader = PostgresNewsReadRepository(self.pool)
        source = await reader.get_revision(self.provider_id, "story-read", "rev-1")
        self.assertIsInstance(source, dict)
        self.assertEqual(source["provider_item_id"], "story-read")
        self.assertIsNone(await reader.get_revision(self.provider_id, "story-read", "missing"))

        translation = TranslationArtifact(
            translation_id=str(uuid4()),
            idempotency_key="f" * 64,
            source_id=f"{self.provider_id}:story-read",
            provider_id=self.provider_id,
            provider_item_id="story-read",
            source_revision="rev-1",
            source_text_hash="e" * 64,
            source_language="en",
            target_language="fa",
            translated_text="ترجمهٔ آزمایشی",
            engine_id="fixture-translator",
            engine_version="1.0",
            glossary_version="fa-finance-1.0.0",
            translated_at="2026-12-28T12:00:00Z",
            quality_status="integrity_passed",
            review_status="pending",
            rights_attestation_json=_test_rights_attestation(self.provider_id, "story-read", "rev-1", "e" * 64),
        )
        await self.translation_repository().append_translation(translation)
        rows = await reader.list_translations(self.provider_id, "story-read", "rev-1")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["translated_text"], "ترجمهٔ آزمایشی")
        self.assertEqual(rows[0]["provider_item_id"], "story-read")

    async def test_postgres_research_loader_builds_point_in_time_snapshot(self):
        now = datetime.now(timezone.utc)
        available = now - timedelta(minutes=5)
        published = now - timedelta(minutes=10)
        record = {
            "provider_id": self.provider_id,
            "provider_item_id": "story-research",
            "revision_id": "rev-1",
            "revision_sequence": 1,
            "published_at": published.isoformat().replace("+00:00", "Z"),
            "available_at": available.isoformat().replace("+00:00", "Z"),
            "headline": "Research fixture",
            "content_hash": "a" * 64,
            "rights_classification": {
                "collection": "permitted", "storage": "permitted",
                "internal_research": "permitted",
                "translation": "permitted", "display": "permitted",
                "redistribution": "permitted",
            },
        }
        await self.repository.commit_batch(
            self.provider_id, [record], [], next_cursor=None,
            health=self.health(), expected_cursor=None,
        )
        async with self.pool.acquire() as connection:
            await connection.execute(
                """
                INSERT INTO rni_instruments
                    (instrument_id, asset_class, canonical_code, metadata, valid_from)
                VALUES ($1, 'fx', 'EURUSD', $2::jsonb, $3::date)
                """,
                "research-fx-eurusd", json.dumps({}), date(2020, 1, 1),
            )
            await connection.execute(
                """
                INSERT INTO rni_news_instrument_links
                    (provider_id, provider_item_id, revision_id, news_id,
                     instrument_id, relevance_score, confidence, rationale,
                     evidence, method_version, assessed_at, created_at)
                VALUES ($1, $2, 'rev-1', 'fixture:research', $3, 0.8, 'high',
                        'USD quote exposure', $4::jsonb, '1.0.0', $5, $5)
                """,
                self.provider_id, "story-research", "research-fx-eurusd",
                json.dumps(["quote_currency:USD"]), now - timedelta(minutes=2),
            )
            await connection.execute(
                """
                INSERT INTO rni_news_impact_assessments
                    (assessment_key, provider_id, provider_item_id, revision_id, news_id,
                     instrument_id, direction, impact_score, confidence, horizon_minutes,
                     rule_version, evidence, uncertainty, assessed_at, available_at)
                VALUES ($1, $2, $3, 'rev-1', 'fixture:research', $4, 'bearish',
                        0.8, 'medium', 60, '1.0.0', $5::jsonb, $6::jsonb, $7, $7)
                """,
                "a" * 64, self.provider_id, "story-research", "research-fx-eurusd",
                json.dumps(["currency:USD"]), json.dumps(["heuristic"]),
                now - timedelta(minutes=1),
            )
            await connection.execute(
                """
                INSERT INTO rni_news_market_reactions
                    (provider_id, provider_item_id, revision_id, news_id, instrument_id,
                     event_time, horizon_minutes, measurement_status, direction,
                     baseline_close, observed_close, return_bps, range_bps,
                     market_data_source, market_data_version, bar_count,
                     measured_at, available_at)
                VALUES ($1, $2, 'rev-1', 'fixture:research', $3, $4, 5, 'measured',
                        'bullish', 1.1, 1.101, 9.09, 12.0, 'fixture-market',
                        '1.0', 2, $5, $5)
                """,
                self.provider_id, "story-research", "research-fx-eurusd",
                now - timedelta(minutes=1), now,
            )

        translation = TranslationArtifact(
            translation_id=str(uuid4()),
            idempotency_key="9" * 64,
            source_id=f"{self.provider_id}:story-research",
            provider_id=self.provider_id,
            provider_item_id="story-research",
            source_revision="rev-1",
            source_text_hash="a" * 64,
            source_language="en",
            target_language="fa",
            translated_text="خبر آزمایشی",
            engine_id="fixture",
            engine_version="1",
            glossary_version="fa-1",
            translated_at=now.isoformat().replace("+00:00", "Z"),
            quality_status="integrity_passed",
            review_status="pending",
            rights_attestation_json=_test_rights_attestation(self.provider_id, "story-research", "rev-1", "a" * 64),
        )
        await self.translation_repository().append_translation(translation)

        research_repository = PostgresNewsResearchRepository(self.pool)
        candidates = await research_repository.list_research_candidates("research-fx-eurusd")
        self.assertEqual(len(candidates), 1)
        self.assertEqual(len(candidates[0]["impacts"]), 1, candidates[0]["impacts"])
        self.assertEqual(candidates[0]["impacts"][0]["source_revision"], "rev-1")
        self.assertEqual(candidates[0]["reactions"][0]["source_revision"], "rev-1")
        research = NewsResearchService(research_repository)
        snapshot = await research.get_available_news(
            NewsResearchQuery("research-fx-eurusd", now + timedelta(seconds=2))
        )
        self.assertEqual(len(snapshot.items), 1)
        item = snapshot.items[0]
        self.assertEqual(item["source"]["revision_id"], "rev-1")
        self.assertEqual(item["translation"]["translated_text"], "خبر آزمایشی")
        self.assertEqual(item["impact"]["direction"], "bearish")
        self.assertEqual(len(item["reactions"]), 1)
        self.assertEqual(snapshot.source_coverage[0]["provider_id"], self.provider_id)

        newer_record = {
            **record,
            "revision_id": "rev-2",
            "revision_sequence": 2,
            "supersedes_revision_id": "rev-1",
            "available_at": (now + timedelta(seconds=3)).isoformat().replace("+00:00", "Z"),
            "content_hash": "b" * 64,
            "headline": "New revision without relevance yet",
        }
        await self.repository.commit_batch(
            self.provider_id, [newer_record], [], next_cursor=None,
            health=self.health(), expected_cursor=None,
        )
        latest_snapshot = await research.get_available_news(
            NewsResearchQuery("research-fx-eurusd", now + timedelta(seconds=5))
        )
        self.assertEqual(latest_snapshot.items, ())
        self.assertTrue(any("latest_revision" in item for item in latest_snapshot.limitations))

    async def test_translation_repository_is_idempotent_and_appends_human_revision(self):
        await self.repository.commit_batch(
            self.provider_id, [self.record("story-1")], [],
            next_cursor=None, health=self.health(), expected_cursor=None,
        )
        repository = self.translation_repository()
        first = TranslationArtifact(
            translation_id=str(uuid4()),
            idempotency_key="c" * 64,
            source_id=f"{self.provider_id}:story-1",
            provider_id=self.provider_id,
            provider_item_id="story-1",
            source_revision="rev-1",
            source_text_hash="d" * 64,
            source_language="en",
            target_language="fa",
            translated_text="متن ترجمه‌شده",
            engine_id="fixture-translator",
            engine_version="1.0",
            glossary_version="fa-finance-1.0.0",
            translated_at="2026-12-28T12:00:00Z",
            quality_status="integrity_passed",
            review_status="pending",
            rights_attestation_json=_test_rights_attestation(self.provider_id, "story-1", "rev-1", "d" * 64),
        )
        stored = await repository.append_translation(first)
        self.assertEqual(json.loads(stored.rights_attestation_json), json.loads(first.rights_attestation_json))
        retry = await repository.append_translation(
            TranslationArtifact(**{**first.__dict__, "translation_id": str(uuid4())})
        )
        self.assertEqual(retry.translation_id, stored.translation_id)
        self.assertEqual(json.loads(retry.rights_attestation_json), json.loads(first.rights_attestation_json))

        correction = TranslationArtifact(
            translation_id=str(uuid4()),
            idempotency_key="e" * 64,
            source_id=first.source_id,
            provider_id=first.provider_id,
            provider_item_id=first.provider_item_id,
            source_revision=first.source_revision,
            source_text_hash=first.source_text_hash,
            source_language=first.source_language,
            target_language=first.target_language,
            translated_text="ترجمهٔ اصلاح‌شده",
            engine_id="human-review",
            engine_version="1",
            glossary_version=first.glossary_version,
            translated_at="2026-12-28T12:05:00Z",
            quality_status="integrity_passed",
            review_status="human_reviewed",
            rights_attestation_json=_test_rights_attestation(self.provider_id, "story-1", "rev-1", "d" * 64),
            revision=2,
            supersedes_translation_id=stored.translation_id,
            reviewer_id="reviewer-1",
        )
        appended = await repository.append_translation(correction)
        self.assertEqual(appended.revision, 2)
        self.assertEqual(appended.supersedes_translation_id, stored.translation_id)
        async with self.pool.acquire() as connection:
            count = await connection.fetchval(
                "SELECT COUNT(*) FROM rni_news_translations WHERE source_id = $1",
                first.source_id,
            )
        self.assertEqual(count, 2)

    async def test_translation_artifacts_reject_in_place_updates(self):
        await self.repository.commit_batch(
            self.provider_id, [self.record("story-2")], [],
            next_cursor=None, health=self.health(), expected_cursor=None,
        )
        repository = self.translation_repository()
        artifact = TranslationArtifact(
            translation_id=str(uuid4()),
            idempotency_key="f" * 64,
            source_id=f"{self.provider_id}:story-2",
            provider_id=self.provider_id,
            provider_item_id="story-2",
            source_revision="rev-1",
            source_text_hash="a" * 64,
            source_language="en",
            target_language="fa",
            translated_text="ترجمه",
            engine_id="fixture-translator",
            engine_version="1.0",
            glossary_version="fa-finance-1.0.0",
            translated_at="2026-12-28T12:00:00Z",
            quality_status="integrity_passed",
            review_status="pending",
            rights_attestation_json=_test_rights_attestation(self.provider_id, "story-2", "rev-1", "a" * 64),
        )
        stored = await repository.append_translation(artifact)
        async with self.pool.acquire() as connection:
            with self.assertRaisesRegex(Exception, "append-only"):
                await connection.execute(
                    "UPDATE rni_news_translations SET translated_text = $2 WHERE translation_id = $1",
                    __import__("uuid").UUID(stored.translation_id),
                    "tampered",
                )


    async def test_instrument_migration_persists_effective_dated_alias_and_news_link(self):
        await self.repository.commit_batch(
            self.provider_id, [self.record("story-instrument")], [],
            next_cursor=None, health=self.health(), expected_cursor=None,
        )
        async with self.pool.acquire() as connection:
            await connection.execute(
                """
                INSERT INTO rni_instruments
                    (instrument_id, asset_class, canonical_code, metadata, valid_from)
                VALUES ($1, $2, $3, $4::jsonb, $5::date)
                """,
                "metal-xauusd", "precious_metal", "XAUUSD",
                json.dumps({"commodity": "gold"}), date(2020, 1, 1),
            )
            await connection.execute(
                """
                INSERT INTO rni_instrument_aliases
                    (provider_or_broker, external_symbol, instrument_id, valid_from, valid_to)
                VALUES ($1, $2, $3, $4::date, $5::date)
                """,
                "BrokerA", "GOLD.pro", "metal-xauusd", date(2025, 1, 1), date(2026, 6, 30),
            )
            active = await connection.fetchval(
                """
                SELECT instrument_id FROM rni_instrument_aliases
                WHERE provider_or_broker = $1 AND external_symbol = $2
                  AND valid_from <= DATE '2026-03-01'
                  AND (valid_to IS NULL OR valid_to >= DATE '2026-03-01')
                """,
                "BrokerA", "GOLD.pro",
            )
            expired = await connection.fetchval(
                """
                SELECT instrument_id FROM rni_instrument_aliases
                WHERE provider_or_broker = $1 AND external_symbol = $2
                  AND valid_from <= DATE '2026-12-28'
                  AND (valid_to IS NULL OR valid_to >= DATE '2026-12-28')
                """,
                "BrokerA", "GOLD.pro",
            )
            await connection.execute(
                """
                INSERT INTO rni_news_instrument_links
                    (provider_id, provider_item_id, revision_id, news_id,
                     instrument_id, relevance_score, confidence, rationale,
                     evidence, method_version, assessed_at)
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb, $10, $11::timestamptz)
                """,
                self.provider_id, "story-instrument", "rev-1", "fixture:story-instrument",
                "metal-xauusd", Decimal("0.95"), "high", "commodity_exposure_match",
                json.dumps(["commodity:gold"]), "1.0.0",
                datetime(2026, 12, 28, 12, 0, tzinfo=timezone.utc),
            )
            linked = await connection.fetchrow(
                """
                SELECT instrument_id, relevance_score, evidence
                FROM rni_news_instrument_links
                WHERE provider_id = $1 AND provider_item_id = $2
                """,
                self.provider_id, "story-instrument",
            )
        self.assertEqual(active, "metal-xauusd")
        self.assertIsNone(expired)
        self.assertEqual(linked["instrument_id"], "metal-xauusd")
        self.assertEqual(float(linked["relevance_score"]), 0.95)
        self.assertEqual(json.loads(linked["evidence"]), ["commodity:gold"])


    async def test_impact_assessment_and_observed_reaction_persist_as_separate_records(self):
        await self.repository.commit_batch(
            self.provider_id, [self.record("story-impact")], [],
            next_cursor=None, health=self.health(), expected_cursor=None,
        )
        async with self.pool.acquire() as connection:
            await connection.execute(
                """
                INSERT INTO rni_instruments
                    (instrument_id, asset_class, canonical_code, metadata, valid_from)
                VALUES ($1, $2, $3, $4::jsonb, $5::date)
                """,
                "impact-fx-eurusd", "fx", "EURUSD",
                json.dumps({"base_currency": "EUR", "quote_currency": "USD"}),
                date(2020, 1, 1),
            )
            await connection.execute(
                """
                INSERT INTO rni_news_impact_assessments
                    (assessment_key, provider_id, provider_item_id, revision_id, news_id,
                     instrument_id, direction, impact_score, confidence, horizon_minutes,
                     rule_version, evidence, uncertainty, assessed_at, available_at)
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11,
                        $12::jsonb, $13::jsonb, $14, $15)
                """,
                "a" * 64, self.provider_id, "story-impact", "rev-1", "fixture:story-impact",
                "impact-fx-eurusd", "bearish", Decimal("0.80000"), "medium", 60, "1.0.0",
                json.dumps(["currency:USD", "surprise:100000"]),
                json.dumps(["rule_based_estimate_not_market_observation"]),
                datetime(2026, 12, 28, 10, 1, tzinfo=timezone.utc),
                datetime(2026, 12, 28, 10, 1, tzinfo=timezone.utc),
            )
            await connection.execute(
                """
                INSERT INTO rni_news_market_reactions
                    (provider_id, provider_item_id, revision_id, news_id, instrument_id,
                     event_time, horizon_minutes, measurement_status, direction,
                     baseline_close, observed_close, return_bps, range_bps,
                     spread_before_bps, spread_after_bps, market_data_source,
                     market_data_version, bar_count, measured_at, available_at)
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12,
                        $13, $14, $15, $16, $17, $18, $19, $20)
                """,
                self.provider_id, "story-impact", "rev-1", "fixture:story-impact",
                "impact-fx-eurusd",
                datetime(2026, 12, 28, 10, 0, tzinfo=timezone.utc),
                5, "measured", "bullish",
                Decimal("1.10000"), Decimal("1.10110"), Decimal("10.0000"),
                Decimal("15.0000"), Decimal("2.0"), Decimal("4.0"),
                "fixture-market", "1.0.0", 2,
                datetime(2026, 12, 28, 10, 10, tzinfo=timezone.utc),
                datetime(2026, 12, 28, 10, 10, tzinfo=timezone.utc),
            )
            assessment = await connection.fetchrow(
                """
                SELECT direction, impact_score, evidence, uncertainty
                FROM rni_news_impact_assessments
                WHERE provider_id = $1 AND provider_item_id = $2
                """,
                self.provider_id, "story-impact",
            )
            reaction = await connection.fetchrow(
                """
                SELECT direction, return_bps, measurement_status
                FROM rni_news_market_reactions
                WHERE provider_id = $1 AND provider_item_id = $2
                """,
                self.provider_id, "story-impact",
            )
        self.assertEqual(assessment["direction"], "bearish")
        self.assertEqual(assessment["impact_score"], Decimal("0.80000"))
        self.assertEqual(json.loads(assessment["evidence"]), ["currency:USD", "surprise:100000"])
        self.assertEqual(json.loads(assessment["uncertainty"]), ["rule_based_estimate_not_market_observation"])
        self.assertEqual(reaction["direction"], "bullish")
        self.assertEqual(reaction["return_bps"], Decimal("10.0000"))
        self.assertEqual(reaction["measurement_status"], "measured")

    async def test_impact_records_reject_future_availability_and_in_place_updates(self):
        await self.repository.commit_batch(
            self.provider_id, [self.record("story-impact-guard")], [],
            next_cursor=None, health=self.health(), expected_cursor=None,
        )
        async with self.pool.acquire() as connection:
            await connection.execute(
                """
                INSERT INTO rni_instruments
                    (instrument_id, asset_class, canonical_code, metadata, valid_from)
                VALUES ($1, $2, $3, $4::jsonb, $5::date)
                """,
                "impact-guard", "fx", "EURUSD", json.dumps({}), date(2020, 1, 1),
            )
            with self.assertRaises(Exception):
                await connection.execute(
                    """
                    INSERT INTO rni_news_impact_assessments
                        (assessment_key, provider_id, provider_item_id, revision_id, news_id,
                         direction, impact_score, confidence, horizon_minutes, rule_version,
                         evidence, uncertainty, assessed_at, available_at)
                    VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11::jsonb, $12::jsonb, $13, $14)
                    """,
                    "b" * 64, self.provider_id, "story-impact-guard", "rev-1", "fixture:guard",
                    "unknown", Decimal("0"), "low", 5, "1.0.0",
                    json.dumps(["missing_actual"]), json.dumps(["unknown"]),
                    datetime(2026, 12, 28, 10, 0, tzinfo=timezone.utc),
                    datetime(2026, 12, 28, 10, 1, tzinfo=timezone.utc),
                )
            await connection.execute(
                """
                INSERT INTO rni_news_impact_assessments
                    (assessment_key, provider_id, provider_item_id, revision_id, news_id,
                     direction, impact_score, confidence, horizon_minutes, rule_version,
                     evidence, uncertainty, assessed_at, available_at)
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11::jsonb, $12::jsonb, $13, $14)
                """,
                "b" * 64, self.provider_id, "story-impact-guard", "rev-1", "fixture:guard",
                "unknown", Decimal("0"), "low", 5, "1.0.0",
                json.dumps(["missing_actual"]), json.dumps(["unknown"]),
                datetime(2026, 12, 28, 10, 0, tzinfo=timezone.utc),
                datetime(2026, 12, 28, 10, 0, tzinfo=timezone.utc),
            )
            with self.assertRaises(Exception):
                await connection.execute(
                    """
                    INSERT INTO rni_news_market_reactions
                        (provider_id, provider_item_id, revision_id, news_id, instrument_id,
                         event_time, horizon_minutes, measurement_status, direction,
                         market_data_source, market_data_version, bar_count, measured_at, available_at)
                    VALUES ($1, $2, $3, $4, $5, $6, 5, 'measured', 'unknown',
                            'fixture', '1.0', 0, $7, $8)
                    """,
                    self.provider_id, "story-impact-guard", "rev-1", "fixture:guard",
                    "impact-guard",
                    datetime(2026, 12, 28, 10, 0, tzinfo=timezone.utc),
                    datetime(2026, 12, 28, 10, 5, tzinfo=timezone.utc),
                    datetime(2026, 12, 28, 10, 5, tzinfo=timezone.utc),
                )
            with self.assertRaisesRegex(Exception, "immutable snapshots"):
                await connection.execute(
                    """
                    UPDATE rni_news_impact_assessments SET direction = 'bullish'
                    WHERE assessment_key = $1
                    """,
                    "b" * 64,
                )


    async def test_v1_translation_rejects_incomplete_title_body_pair(self):
        import asyncpg

        item_id = "story-incomplete-title-body"
        source = self.record(item_id)
        await self.repository.commit_batch(
            self.provider_id, [source], [], next_cursor=None,
            health=self.health(), expected_cursor=None,
        )
        fields = canonical_source_fields(source["headline"], source["body"])
        attestation = _test_rights_attestation_v2(
            self.provider_id, item_id, "rev-1",
            fields.title_sha256, fields.body_sha256,
        )
        async with self.pool.acquire() as connection:
            with self.assertRaises(asyncpg.CheckViolationError):
                await connection.execute(
                    """
                    INSERT INTO rni_news_translations (
                        translation_id, idempotency_key, source_id, provider_id,
                        provider_item_id, source_revision, source_text_hash,
                        source_language, target_language, translated_text,
                        engine_id, engine_version, glossary_version, translated_at,
                        quality_status, review_status, revision, rights_attestation,
                        source_contract_version, source_title_hash
                    )
                    VALUES (
                        $1, $2, $3, $4, $5, 'rev-1', NULL, 'en', 'fa', NULL,
                        'fixture', '1', 'fa-1', $6, 'unavailable',
                        'pending', 1, $7::jsonb, 'rni-canonical-source-v1', $8
                    )
                    """,
                    uuid4(), "d" * 64, f"{self.provider_id}:{item_id}",
                    self.provider_id, item_id,
                    datetime(2026, 12, 29, 1, 0, tzinfo=timezone.utc),
                    json.dumps(attestation, sort_keys=True, ensure_ascii=False), fields.title_sha256,
                )


    async def test_security_definer_functions_pin_safe_search_path_and_revoke_public_execute(self):
        expected = {
            "rni_issue_translation_permit",
            "rni_consume_translation_permit",
            "rni_finalize_translation_permit",
            "rni_append_rights_decision_v1",
            "rni_revoke_rights_decision_v1",
            "rni_track_translation_provider_operation_v1",
            "rni_mark_translation_provider_dispatch_v1",
            "rni_get_translation_provider_operation_v1",
        }
        async with self.pool.acquire() as connection:
            rows = await connection.fetch(
                """
                SELECT p.proname, p.proconfig,
                       EXISTS (
                           SELECT 1
                             FROM aclexplode(
                                 COALESCE(p.proacl, acldefault('f', p.proowner))
                             ) AS privilege
                            WHERE privilege.grantee = 0
                              AND privilege.privilege_type = 'EXECUTE'
                       ) AS public_execute
                  FROM pg_proc AS p
                  JOIN pg_namespace AS n ON n.oid = p.pronamespace
                 WHERE n.nspname = 'public'
                   AND p.prosecdef
                   AND p.proname = ANY($1::text[])
                """,
                list(expected),
            )
        self.assertEqual({row["proname"] for row in rows}, expected)
        for row in rows:
            self.assertIn(
                "search_path=pg_catalog, pg_temp",
                row["proconfig"] or [],
                row["proname"],
            )
            self.assertFalse(row["public_execute"], row["proname"])

    async def test_schema_owner_has_no_unneeded_public_schema_create_privilege(self):
        async with self.pool.acquire() as connection:
            self.assertTrue(await connection.fetchval(
                "SELECT has_schema_privilege('rni_schema_owner', 'public', 'USAGE')"
            ))
            self.assertFalse(await connection.fetchval(
                "SELECT has_schema_privilege('rni_schema_owner', 'public', 'CREATE')"
            ))

    async def test_rights_authority_sql_function_rejects_future_issued_decisions(self):
        import asyncpg

        now = datetime.now(timezone.utc)
        record = RightsDecisionRecord(
            decision_id=f"future-issued-{uuid4().hex}",
            decision_series_id=f"future-issued-series-{uuid4().hex}",
            provider_id=self.provider_id,
            provider_item_id="future-issued-item",
            source_revision="rev-1",
            source_contract_version="rni-canonical-source-v1",
            source_title_hash="a" * 64,
            source_body_hash="b" * 64,
            rights_classification={
                "collection": "permitted", "storage": "permitted",
                "internal_research": "permitted", "translation": "permitted",
                "display": "unknown", "redistribution": "prohibited",
            },
            scope={"action": "translate", "target_language": "fa", "operation_kind": "provider_translation"},
            authorization_document_ref="urn:test:license",
            approver_id="integration-approver",
            issued_at=now + timedelta(minutes=5),
            expires_at=now + timedelta(hours=1),
            recorded_by="integration-test",
            correlation_id=f"future-issued-{uuid4().hex}",
        )
        store = PostgresRightsDecisionStore(self.authority_pool)
        with self.assertRaises(asyncpg.PostgresError):
            await store.append_decision_version(record)

        expired = RightsDecisionRecord(
            decision_id=f"expired-issued-{uuid4().hex}",
            decision_series_id=f"expired-issued-series-{uuid4().hex}",
            provider_id=self.provider_id,
            provider_item_id="expired-issued-item",
            source_revision="rev-1",
            source_contract_version="rni-canonical-source-v1",
            source_title_hash="c" * 64,
            source_body_hash="d" * 64,
            rights_classification={
                "collection": "permitted", "storage": "permitted",
                "internal_research": "permitted", "translation": "permitted",
                "display": "unknown", "redistribution": "prohibited",
            },
            scope={"action": "translate", "target_language": "fa", "operation_kind": "provider_translation"},
            authorization_document_ref="urn:test:license",
            approver_id="integration-approver",
            issued_at=now - timedelta(hours=2),
            expires_at=now - timedelta(hours=1),
            recorded_by="integration-test",
            correlation_id=f"expired-issued-{uuid4().hex}",
        )
        with self.assertRaises(asyncpg.PostgresError):
            await store.append_decision_version(expired)

    async def test_rights_authority_sql_function_rejects_null_rights_values(self):
        import asyncpg

        now = datetime.now(timezone.utc)
        record = RightsDecisionRecord(
            decision_id=f"sql-invalid-rights-{uuid4().hex}",
            decision_series_id=f"sql-invalid-series-{uuid4().hex}",
            provider_id=self.provider_id,
            provider_item_id="sql-invalid-rights-item",
            source_revision="rev-1",
            source_contract_version="rni-canonical-source-v1",
            source_title_hash="a" * 64,
            source_body_hash="b" * 64,
            rights_classification={
                "collection": "permitted", "storage": "permitted",
                "internal_research": "permitted", "translation": "permitted",
                "display": None, "redistribution": "prohibited",
            },
            scope={"action": "translate", "target_language": "fa", "operation_kind": "provider_translation"},
            authorization_document_ref="urn:test:license",
            approver_id="integration-approver",
            issued_at=now,
            expires_at=now + timedelta(hours=1),
            recorded_by="integration-test",
            correlation_id=f"invalid-rights-{uuid4().hex}",
        )
        async with self.authority_pool.acquire() as connection:
            with self.assertRaises(asyncpg.PostgresError):
                await connection.fetchval(
                    """
                    SELECT public.rni_append_rights_decision_v1(
                        $1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb,$10::jsonb,
                        $11,$12,$13,$14,$15,$16
                    )
                    """,
                    record.decision_id, record.decision_series_id,
                    record.provider_id, record.provider_item_id, record.source_revision,
                    record.source_contract_version, record.source_title_hash,
                    record.source_body_hash, json.dumps(dict(record.rights_classification)),
                    json.dumps(dict(record.scope)), record.authorization_document_ref,
                    record.approver_id, record.issued_at, record.expires_at,
                    record.recorded_by, record.correlation_id,
                )

            from dataclasses import replace
            missing_kind = replace(
                record,
                decision_id=f"sql-missing-kind-{uuid4().hex}",
                decision_series_id=f"sql-missing-kind-series-{uuid4().hex}",
                rights_classification={
                    "collection": "permitted", "storage": "permitted",
                    "internal_research": "permitted", "translation": "permitted",
                    "display": "unknown", "redistribution": "prohibited",
                },
                scope={"action": "translate", "target_language": "fa"},
                correlation_id=f"missing-kind-{uuid4().hex}",
            )
            with self.assertRaises(asyncpg.PostgresError):
                await connection.fetchval(
                    """
                    SELECT public.rni_append_rights_decision_v1(
                        $1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb,$10::jsonb,
                        $11,$12,$13,$14,$15,$16
                    )
                    """,
                    missing_kind.decision_id, missing_kind.decision_series_id,
                    missing_kind.provider_id, missing_kind.provider_item_id, missing_kind.source_revision,
                    missing_kind.source_contract_version, missing_kind.source_title_hash,
                    missing_kind.source_body_hash, json.dumps(dict(missing_kind.rights_classification)),
                    json.dumps(dict(missing_kind.scope)), missing_kind.authorization_document_ref,
                    missing_kind.approver_id, missing_kind.issued_at, missing_kind.expires_at,
                    missing_kind.recorded_by, missing_kind.correlation_id,
                )


    async def test_rights_authority_role_cannot_mutate_ledger_or_current_projection_directly(self):
        import asyncpg

        async with self.authority_pool.acquire() as connection:
            with self.assertRaises(asyncpg.InsufficientPrivilegeError):
                await connection.execute(
                    "INSERT INTO rni_rights_decisions (decision_id) VALUES ('direct-write-denied')"
                )
            with self.assertRaises(asyncpg.InsufficientPrivilegeError):
                await connection.execute(
                    "UPDATE rni_rights_decision_current SET state = 'approved' WHERE FALSE"
                )
            with self.assertRaises(asyncpg.InsufficientPrivilegeError):
                await connection.execute(
                    """
                    INSERT INTO rni_rights_decision_events
                        (decision_id, decision_version, event_type, actor_id, reason_code, correlation_id)
                    VALUES ('direct-write-denied', 1, 'approved', 'actor', 'reason', 'corr')
                    """
                )

    async def test_rights_authority_role_cannot_write_translations_or_read_permits(self):
        import asyncpg

        async with self.authority_pool.acquire() as connection:
            with self.assertRaises(asyncpg.InsufficientPrivilegeError):
                await connection.execute(
                    "INSERT INTO rni_news_translations (translation_id) VALUES ($1)",
                    uuid4(),
                )
            with self.assertRaises(asyncpg.InsufficientPrivilegeError):
                await connection.fetchval(
                    "SELECT permit_id FROM rni_translation_permits LIMIT 1"
                )

    async def test_v1_writer_persists_independent_fields_and_reader_cannot_read_attestation(self):
        import asyncpg

        item_id = "story-title-body-v1"
        source = self.record(item_id)
        await self.repository.commit_batch(
            self.provider_id, [source], [], next_cursor=None,
            health=self.health(), expected_cursor=None,
        )
        fields = canonical_source_fields(source["headline"], source["body"])
        request = TranslationFieldsRequest(
            source_id=f"{self.provider_id}:{item_id}",
            provider_id=self.provider_id, provider_item_id=item_id,
            source_revision="rev-1",
            source_title_hash=fields.title_sha256,
            source_body_hash=fields.body_sha256,
            source_language="en", target_language="fa",
        )
        decision_id = f"integration-v1-{uuid4().hex}"
        now = datetime.now(timezone.utc)
        issued_at = now - timedelta(minutes=1)
        expires_at = now + timedelta(hours=1)
        envelope = _test_rights_attestation_v2(
            self.provider_id, item_id, "rev-1",
            fields.title_sha256, fields.body_sha256, decision_id=decision_id,
            operation_kind="provider_translation",
            issued_at=issued_at.isoformat().replace("+00:00", "Z"),
            expires_at=expires_at.isoformat().replace("+00:00", "Z"),
        )
        operation_id = hashlib.sha256(
            f"{self.provider_id}:{item_id}:translation-v1".encode("utf-8")
        ).hexdigest()
        decision = RightsDecisionRecord(
            decision_id=decision_id,
            decision_series_id=f"series-{uuid4().hex}",
            provider_id=self.provider_id,
            provider_item_id=item_id,
            source_revision="rev-1",
            source_contract_version="rni-canonical-source-v1",
            source_title_hash=fields.title_sha256,
            source_body_hash=fields.body_sha256,
            rights_classification={
                "collection": "permitted", "storage": "permitted",
                "internal_research": "permitted", "translation": "permitted",
                "display": "unknown", "redistribution": "prohibited",
            },
            scope={"action": "translate", "target_language": "fa", "operation_kind": "provider_translation"},
            authorization_document_ref="urn:test:license:title-body",
            approver_id="integration-v1-approver",
            issued_at=issued_at,
            expires_at=expires_at,
            recorded_by="integration-test",
            correlation_id=f"corr-{uuid4().hex}",
        )
        await PostgresRightsDecisionStore(self.authority_pool).append_decision_version(decision)
        artifact = TranslationFieldsArtifact(
            translation_id=str(uuid4()), idempotency_key=operation_id,
            source_id=request.source_id, provider_id=request.provider_id,
            provider_item_id=request.provider_item_id, source_revision=request.source_revision,
            source_contract_version="rni-canonical-source-v1",
            source_title_hash=fields.title_sha256, source_body_hash=fields.body_sha256,
            source_language="en", target_language="fa",
            translated_title="عنوان ترجمه", translated_body="متن ترجمه",
            engine_id="fixture-v1", engine_version="1", glossary_version="fa-v1",
            translated_at="2026-12-29T04:00:00Z",
            title_quality_status="integrity_passed", body_quality_status="integrity_passed",
            title_review_status="pending", body_review_status="pending",
            rights_attestation_json=json.dumps(envelope, sort_keys=True, ensure_ascii=False),
        )
        repository = PostgresTranslationV1Repository(
            self.writer_pool,
            trusted_public_keys={"integration-test-rights-key": _TEST_RIGHTS_PUBLIC_KEY},
        )
        permit_service = PostgresTranslationPermitService(
            authority_pool=self.authority_pool,
            writer_pool=self.writer_pool,
            trusted_public_keys={"integration-test-rights-key": _TEST_RIGHTS_PUBLIC_KEY},
            max_permit_lifetime_seconds=120,
        )
        permit = await permit_service.issue(
            decision_id, operation_id, request, envelope,
            operation_kind="provider_translation",
            actor_id="integration-rights-authority",
            correlation_id=f"permit-{uuid4().hex}",
        )
        await permit_service.consume(permit, request, envelope, operation_id=operation_id, operation_kind="provider_translation")
        await permit_service.begin_provider_dispatch(operation_id)
        stored = await repository.append_translation_v1(artifact, permit=permit)
        self.assertEqual(stored.source_title_hash, fields.title_sha256)
        self.assertEqual(stored.source_body_hash, fields.body_sha256)
        self.assertEqual(stored.translated_title, "عنوان ترجمه")
        self.assertEqual(stored.translated_body, "متن ترجمه")

        async with self.reader_pool.acquire() as connection:
            row = await connection.fetchrow(
                """
                SELECT source_contract_version, translated_title, translated_body,
                       title_quality_status, body_quality_status
                FROM rni_news_translations
                WHERE translation_id = $1
                """,
                UUID(artifact.translation_id),
            )
            self.assertEqual(row["source_contract_version"], "rni-canonical-source-v1")
            self.assertEqual(row["translated_title"], "عنوان ترجمه")
            self.assertEqual(row["translated_body"], "متن ترجمه")
            with self.assertRaises(asyncpg.InsufficientPrivilegeError):
                await connection.fetchval(
                    "SELECT rights_attestation FROM rni_news_translations WHERE idempotency_key = $1",
                    artifact.idempotency_key,
                )


    async def _build_consumed_v1_permit_fixture(self, item_id, *, ttl=120, consume=True, operation_kind="provider_translation"):
        source = self.record(item_id)
        await self.repository.commit_batch(
            self.provider_id, [source], [], next_cursor=None,
            health=self.health(), expected_cursor=None,
        )
        fields = canonical_source_fields(source["headline"], source["body"])
        request = TranslationFieldsRequest(
            source_id=f"{self.provider_id}:{item_id}",
            provider_id=self.provider_id, provider_item_id=item_id,
            source_revision="rev-1",
            source_title_hash=fields.title_sha256,
            source_body_hash=fields.body_sha256,
            source_language="en", target_language="fa",
        )
        decision_id = f"permit-integration-{uuid4().hex}"
        now = datetime.now(timezone.utc)
        issued_at = now - timedelta(minutes=1)
        expires_at = now + timedelta(hours=1)
        envelope = _test_rights_attestation_v2(
            self.provider_id, item_id, "rev-1",
            fields.title_sha256, fields.body_sha256, decision_id=decision_id,
            operation_kind=operation_kind,
            issued_at=issued_at.isoformat().replace("+00:00", "Z"),
            expires_at=expires_at.isoformat().replace("+00:00", "Z"),
        )
        operation_id = hashlib.sha256(
            f"{self.provider_id}:{item_id}:{uuid4().hex}".encode("utf-8")
        ).hexdigest()
        decision = RightsDecisionRecord(
            decision_id=decision_id,
            decision_series_id=f"series-{uuid4().hex}",
            provider_id=self.provider_id, provider_item_id=item_id,
            source_revision="rev-1",
            source_contract_version="rni-canonical-source-v1",
            source_title_hash=fields.title_sha256,
            source_body_hash=fields.body_sha256,
            rights_classification={
                "collection": "permitted", "storage": "permitted",
                "internal_research": "permitted", "translation": "permitted",
                "display": "unknown", "redistribution": "prohibited",
            },
            scope={"action": "translate", "target_language": "fa", "operation_kind": operation_kind},
            authorization_document_ref="urn:test:license:title-body",
            approver_id="integration-v1-approver",
            issued_at=issued_at,
            expires_at=expires_at,
            recorded_by="integration-test",
            correlation_id=f"decision-{uuid4().hex}",
        )
        await PostgresRightsDecisionStore(self.authority_pool).append_decision_version(decision)
        artifact = TranslationFieldsArtifact(
            translation_id=str(uuid4()), idempotency_key=operation_id,
            source_id=request.source_id, provider_id=request.provider_id,
            provider_item_id=request.provider_item_id, source_revision=request.source_revision,
            source_contract_version="rni-canonical-source-v1",
            source_title_hash=fields.title_sha256, source_body_hash=fields.body_sha256,
            source_language="en", target_language="fa",
            translated_title="عنوان مجاز", translated_body="متن مجاز",
            engine_id="fixture-v1", engine_version="1", glossary_version="fa-v1",
            translated_at=now.isoformat().replace("+00:00", "Z"),
            title_quality_status="integrity_passed", body_quality_status="integrity_passed",
            title_review_status="pending", body_review_status="pending",
            rights_attestation_json=json.dumps(envelope, sort_keys=True, ensure_ascii=False),
        )
        service = PostgresTranslationPermitService(
            authority_pool=self.authority_pool, writer_pool=self.writer_pool,
            trusted_public_keys={"integration-test-rights-key": _TEST_RIGHTS_PUBLIC_KEY},
            max_permit_lifetime_seconds=ttl,
        )
        permit = await service.issue(
            decision_id, operation_id, request, envelope,
            operation_kind=operation_kind, actor_id="integration-rights-authority",
            correlation_id=f"permit-{uuid4().hex}",
        )
        if consume:
            await service.consume(permit, request, envelope, operation_id=operation_id, operation_kind=operation_kind)
        return artifact, permit, decision_id, request, envelope, service, decision

    async def test_provider_operation_ledger_persists_operation_kind(self):
        artifact, permit, _, _, _, _, _ = await self._build_consumed_v1_permit_fixture(
            "story-operation-kind-ledger"
        )
        async with self.pool.acquire() as connection:
            operation_kind = await connection.fetchval(
                """
                SELECT operation_kind
                  FROM public.rni_translation_provider_operations
                 WHERE operation_id = $1
                """,
                artifact.idempotency_key,
            )
        self.assertEqual(operation_kind, "provider_translation")

    async def test_database_permit_issuer_rejects_operation_kind_mismatch_in_signed_payload(self):
        import asyncpg

        item_id = "story-db-signed-kind-mismatch"
        source = self.record(item_id)
        await self.repository.commit_batch(
            self.provider_id, [source], [], next_cursor=None,
            health=self.health(), expected_cursor=None,
        )
        fields = canonical_source_fields(source["headline"], source["body"])
        decision_id = f"db-kind-{uuid4().hex}"
        envelope = _test_rights_attestation_v2(
            self.provider_id, item_id, "rev-1",
            fields.title_sha256, fields.body_sha256, decision_id=decision_id,
            operation_kind="provider_translation",
        )
        envelope_json = json.dumps(envelope, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        digest = hashlib.sha256(envelope_json.encode("utf-8")).hexdigest()
        operation_id = hashlib.sha256(uuid4().bytes).hexdigest()
        async with self.authority_pool.acquire() as connection:
            with self.assertRaises(asyncpg.InsufficientPrivilegeError):
                await connection.fetchrow(
                    """
                    SELECT * FROM public.rni_issue_translation_permit(
                        $1::uuid, $2::text, $3::text, $4::text, $5::text,
                        $6::text, $7::text, $8::text, $9::text, $10::text,
                        $11::text, $12::text, $13::jsonb, $14::integer, $15::text, $16::text
                    )
                    """,
                    uuid4(), decision_id, operation_id, self.provider_id, item_id,
                    "rev-1", fields.title_sha256, fields.body_sha256, "fa",
                    "human_correction", digest, "integration-test-rights-key",
                    envelope_json, 120, "integration-test", f"corr-{uuid4().hex}",
                )
        async with self.pool.acquire() as connection:
            self.assertEqual(
                await connection.fetchval(
                    "SELECT COUNT(*) FROM public.rni_translation_permits WHERE operation_id = $1",
                    operation_id,
                ),
                0,
            )

    async def test_provider_finalization_requires_dispatching_state(self):
        import asyncpg

        artifact, permit, _, _, _, _, _ = await self._build_consumed_v1_permit_fixture(
            "story-provider-finalize-without-dispatch"
        )
        repository = PostgresTranslationV1Repository(
            self.writer_pool,
            trusted_public_keys={"integration-test-rights-key": _TEST_RIGHTS_PUBLIC_KEY},
        )
        with self.assertRaises(asyncpg.InsufficientPrivilegeError):
            await repository.append_translation_v1(artifact, permit=permit)
        async with self.pool.acquire() as connection:
            self.assertEqual(
                await connection.fetchval(
                    "SELECT COUNT(*) FROM public.rni_news_translations WHERE idempotency_key = $1",
                    artifact.idempotency_key,
                ),
                0,
            )
            state = await connection.fetchval(
                "SELECT state FROM public.rni_translation_provider_operations WHERE operation_id = $1",
                artifact.idempotency_key,
            )
        self.assertEqual(state, "claimed")

    async def test_human_correction_finalizes_from_claimed_with_fresh_decision_and_lineage(self):
        import asyncio
        from dataclasses import replace
        from translation_v1 import _correction_key

        item_id = "story-human-correction-finalizes"
        artifact, provider_permit, _, request, _, service, decision = await self._build_consumed_v1_permit_fixture(
            item_id
        )
        self.assertTrue(await service.begin_provider_dispatch(artifact.idempotency_key))
        repository = PostgresTranslationV1Repository(
            self.writer_pool,
            trusted_public_keys={"integration-test-rights-key": _TEST_RIGHTS_PUBLIC_KEY},
        )
        previous = await repository.append_translation_v1(artifact, permit=provider_permit)
        source = self.record(item_id)
        corrected_title = "عنوان بازبینی‌شده"
        corrected_body = "متن بازبینی‌شده"
        correction_key = _correction_key(
            previous, corrected_title, corrected_body, "human-reviewer-1"
        )

        await asyncio.sleep(0.2)
        issued_at = datetime.now(timezone.utc) - timedelta(milliseconds=100)
        expires_at = issued_at + timedelta(hours=1)
        correction_decision = replace(
            decision,
            decision_id=f"correction-{uuid4().hex}",
            approver_id="human-correction-approver",
            scope={
                "action": "translate",
                "target_language": "fa",
                "operation_kind": "human_correction",
            },
            issued_at=issued_at,
            expires_at=expires_at,
            correlation_id=f"correction-decision-{uuid4().hex}",
        )
        await PostgresRightsDecisionStore(self.authority_pool).append_decision_version(
            correction_decision
        )
        correction_envelope = _test_rights_attestation_v2(
            self.provider_id, item_id, "rev-1",
            request.source_title_hash, request.source_body_hash,
            decision_id=correction_decision.decision_id,
            operation_kind="human_correction",
            issued_at=issued_at.isoformat().replace("+00:00", "Z"),
            expires_at=expires_at.isoformat().replace("+00:00", "Z"),
            approver_id="human-correction-approver",
        )
        correction_permit = await service.issue(
            correction_decision.decision_id,
            correction_key,
            request,
            correction_envelope,
            operation_kind="human_correction",
            actor_id="integration-rights-authority",
            correlation_id=f"correction-permit-{uuid4().hex}",
        )
        corrected = await append_human_correction_fields(
            repository,
            previous,
            title_text=source["headline"],
            body_text=source["body"],
            corrected_title=corrected_title,
            corrected_body=corrected_body,
            reviewer_id="human-reviewer-1",
            now=issued_at + timedelta(milliseconds=100),
            rights_attestation=correction_envelope,
            trusted_public_keys={"integration-test-rights-key": _TEST_RIGHTS_PUBLIC_KEY},
            permit_service=service,
            permit=correction_permit,
        )
        status = await service.get_provider_operation_status(correction_key)
        self.assertEqual(corrected.revision, previous.revision + 1)
        self.assertEqual(corrected.reviewer_id, "human-reviewer-1")
        self.assertEqual(status.operation_kind, "human_correction")
        self.assertEqual(status.state, "finalized")

    async def test_human_correction_permit_cannot_claim_provider_dispatch(self):
        artifact, permit, _, _, _, service, _ = await self._build_consumed_v1_permit_fixture(
            "story-human-correction-no-provider-dispatch",
            operation_kind="human_correction",
        )
        with self.assertRaises(PermissionError):
            await service.begin_provider_dispatch(artifact.idempotency_key)
        status = await service.get_provider_operation_status(artifact.idempotency_key)
        self.assertEqual(status.operation_kind, "human_correction")
        self.assertEqual(status.state, "claimed")

    async def test_revocation_after_consume_blocks_translation_finalization(self):
        import asyncpg

        artifact, permit, decision_id, _, _, _, _ = await self._build_consumed_v1_permit_fixture(
            "story-revoked-before-finalize"
        )
        store = PostgresRightsDecisionStore(self.authority_pool)
        self.assertTrue(await store.revoke_decision(
            decision_id, 1, "integration-rights-authority",
            "license_revoked", f"revoke-{uuid4().hex}",
        ))
        repository = PostgresTranslationV1Repository(
            self.writer_pool,
            trusted_public_keys={"integration-test-rights-key": _TEST_RIGHTS_PUBLIC_KEY},
        )
        with self.assertRaises(asyncpg.InsufficientPrivilegeError):
            await repository.append_translation_v1(artifact, permit=permit)
        async with self.pool.acquire() as connection:
            self.assertEqual(
                await connection.fetchval(
                    "SELECT COUNT(*) FROM rni_news_translations WHERE idempotency_key = $1",
                    artifact.idempotency_key,
                ),
                0,
            )
            state = await connection.fetchval(
                "SELECT state FROM rni_translation_permits WHERE permit_id = $1",
                UUID(permit.permit_id),
            )
            self.assertEqual(state, "consumed")

    async def test_finalization_audit_failure_rolls_back_artifact_and_permit_state(self):
        import asyncpg

        artifact, permit, _, _, _, service, _ = await self._build_consumed_v1_permit_fixture(
            "story-permit-audit-rollback"
        )
        await service.begin_provider_dispatch(artifact.idempotency_key)
        async with self.pool.acquire() as connection:
            await connection.execute(
                """
                CREATE FUNCTION reject_permit_finalized_insert()
                RETURNS trigger LANGUAGE plpgsql AS $fn$
                BEGIN
                    IF NEW.event_type = 'permit_finalized' THEN
                        RAISE EXCEPTION 'injected permit audit failure';
                    END IF;
                    RETURN NEW;
                END;
                $fn$
                """
            )
            await connection.execute(
                """
                CREATE TRIGGER reject_permit_finalized_insert_trg
                BEFORE INSERT ON rni_rights_decision_events
                FOR EACH ROW EXECUTE FUNCTION reject_permit_finalized_insert()
                """
            )
        try:
            repository = PostgresTranslationV1Repository(
                self.writer_pool,
                trusted_public_keys={"integration-test-rights-key": _TEST_RIGHTS_PUBLIC_KEY},
            )
            with self.assertRaises(asyncpg.PostgresError):
                await repository.append_translation_v1(artifact, permit=permit)
        finally:
            async with self.pool.acquire() as connection:
                await connection.execute(
                    "DROP TRIGGER IF EXISTS reject_permit_finalized_insert_trg ON rni_rights_decision_events"
                )
                await connection.execute(
                    "DROP FUNCTION IF EXISTS reject_permit_finalized_insert()"
                )
        async with self.pool.acquire() as connection:
            self.assertEqual(
                await connection.fetchval(
                    "SELECT COUNT(*) FROM rni_news_translations WHERE idempotency_key = $1",
                    artifact.idempotency_key,
                ),
                0,
            )
            row = await connection.fetchrow(
                "SELECT state, translation_id FROM rni_translation_permits WHERE permit_id = $1",
                UUID(permit.permit_id),
            )
            self.assertEqual(row["state"], "consumed")
            self.assertIsNone(row["translation_id"])

    async def test_expired_permit_cannot_be_consumed(self):
        import asyncio
        import asyncpg

        artifact, permit, _, request, envelope, service, _ = await self._build_consumed_v1_permit_fixture(
            "story-expired-permit", ttl=1, consume=False
        )
        await asyncio.sleep(1.1)
        with self.assertRaises(asyncpg.InsufficientPrivilegeError):
            await service.consume(
                permit, request, envelope, operation_id=artifact.idempotency_key, operation_kind="provider_translation"
            )
        async with self.pool.acquire() as connection:
            state = await connection.fetchval(
                "SELECT state FROM rni_translation_permits WHERE permit_id = $1",
                UUID(permit.permit_id),
            )
        self.assertEqual(state, "issued")

    async def test_newer_decision_version_invalidates_old_permit(self):
        import asyncpg

        artifact, permit, decision_id, _, _, _, decision = await self._build_consumed_v1_permit_fixture(
            "story-superseded-permit"
        )
        newer = RightsDecisionRecord(
            decision_id=f"replacement-{uuid4().hex}",
            decision_series_id=decision.decision_series_id,
            provider_id=decision.provider_id,
            provider_item_id=decision.provider_item_id,
            source_revision=decision.source_revision,
            source_contract_version=decision.source_contract_version,
            source_title_hash=decision.source_title_hash,
            source_body_hash=decision.source_body_hash,
            rights_classification=dict(decision.rights_classification),
            scope=dict(decision.scope),
            authorization_document_ref=decision.authorization_document_ref,
            approver_id="replacement-approver",
            issued_at=datetime.now(timezone.utc),
            expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
            recorded_by="integration-test",
            correlation_id=f"replacement-{uuid4().hex}",
        )
        await PostgresRightsDecisionStore(self.authority_pool).append_decision_version(newer)
        repository = PostgresTranslationV1Repository(
            self.writer_pool,
            trusted_public_keys={"integration-test-rights-key": _TEST_RIGHTS_PUBLIC_KEY},
        )
        with self.assertRaises(asyncpg.InsufficientPrivilegeError):
            await repository.append_translation_v1(artifact, permit=permit)
        async with self.pool.acquire() as connection:
            self.assertEqual(
                await connection.fetchval(
                    "SELECT COUNT(*) FROM rni_news_translations WHERE idempotency_key = $1",
                    artifact.idempotency_key,
                ),
                0,
            )
            state = await connection.fetchval(
                "SELECT state FROM rni_translation_permits WHERE permit_id = $1",
                UUID(permit.permit_id),
            )
        self.assertEqual(state, "consumed")

    async def test_finalize_commit_linearizes_before_waiting_revocation(self):
        import asyncio
        from rights_attestation import verify_translation_rights_attestation_v2

        artifact, permit, decision_id, request, envelope, service, _ = await self._build_consumed_v1_permit_fixture(
            "story-finalize-before-revoke"
        )
        await service.begin_provider_dispatch(artifact.idempotency_key)
        trusted = {"integration-test-rights-key": _TEST_RIGHTS_PUBLIC_KEY}
        canonical = verify_translation_rights_attestation_v2(envelope, request, trusted, operation_kind="provider_translation")
        envelope_json = json.loads(canonical)
        artifact_payload = {
            "translation_id": artifact.translation_id,
            "idempotency_key": artifact.idempotency_key,
            "source_id": artifact.source_id,
            "provider_id": artifact.provider_id,
            "provider_item_id": artifact.provider_item_id,
            "source_revision": artifact.source_revision,
            "source_contract_version": artifact.source_contract_version,
            "source_title_hash": artifact.source_title_hash,
            "source_body_hash": artifact.source_body_hash,
            "source_language": artifact.source_language,
            "target_language": artifact.target_language,
            "translated_title": artifact.translated_title,
            "translated_body": artifact.translated_body,
            "engine_id": artifact.engine_id,
            "engine_version": artifact.engine_version,
            "glossary_version": artifact.glossary_version,
            "translated_at": artifact.translated_at,
            "title_quality_status": artifact.title_quality_status,
            "body_quality_status": artifact.body_quality_status,
            "title_review_status": artifact.title_review_status,
            "body_review_status": artifact.body_review_status,
            "revision": artifact.revision,
            "supersedes_translation_id": artifact.supersedes_translation_id,
            "reviewer_id": artifact.reviewer_id,
        }
        connection = await self.writer_pool.acquire()
        transaction = connection.transaction()
        await transaction.start()
        committed = False
        try:
            # The SECURITY DEFINER finalizer itself locks the current decision row.
            # Keep its transaction open so revocation must wait behind that lock.
            await connection.fetchval(
                """
                SELECT public.rni_finalize_translation_permit(
                    $1::uuid, $2::text, $3::jsonb, $4::text, $5::jsonb, $6::text, $7::text
                )
                """,
                UUID(permit.permit_id), permit.operation_id,
                json.dumps(artifact_payload, ensure_ascii=False, separators=(",", ":")),
                hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
                json.dumps(envelope_json, ensure_ascii=False, separators=(",", ":")),
                "translation-writer", permit.operation_id,
            )
            revoke_task = asyncio.create_task(
                PostgresRightsDecisionStore(self.authority_pool).revoke_decision(
                    decision_id, 1, "integration-rights-authority",
                    "license_revoked", f"revoke-{uuid4().hex}",
                )
            )
            with self.assertRaises(asyncio.TimeoutError):
                await asyncio.wait_for(asyncio.shield(revoke_task), timeout=0.1)
            await transaction.commit()
            committed = True
            self.assertTrue(await asyncio.wait_for(revoke_task, timeout=2))
        except BaseException:
            if not committed:
                await transaction.rollback()
            raise
        finally:
            await self.writer_pool.release(connection)

        async with self.pool.acquire() as verify:
            row = await verify.fetchrow(
                """
                SELECT p.state, p.translation_id, c.state AS decision_state
                  FROM rni_translation_permits AS p
                  JOIN rni_rights_decision_current AS c ON c.decision_id = p.decision_id
                 WHERE p.permit_id = $1
                """,
                UUID(permit.permit_id),
            )
        self.assertEqual(row["state"], "finalized")
        self.assertIsNotNone(row["translation_id"])
        self.assertEqual(row["decision_state"], "revoked")

    async def test_translation_permit_identity_and_history_are_immutable(self):
        import asyncpg

        _, permit, _, _, _, _, _ = await self._build_consumed_v1_permit_fixture(
            "story-permit-immutable"
        )
        async with self.pool.acquire() as connection:
            with self.assertRaises(asyncpg.PostgresError):
                await connection.execute(
                    "UPDATE rni_translation_permits SET target_language = 'ru' WHERE permit_id = $1",
                    UUID(permit.permit_id),
                )
            with self.assertRaises(asyncpg.PostgresError):
                await connection.execute(
                    "UPDATE rni_translation_permits SET operation_kind = 'human_correction' WHERE permit_id = $1",
                    UUID(permit.permit_id),
                )
            with self.assertRaises(asyncpg.PostgresError):
                await connection.execute(
                    "DELETE FROM rni_translation_permits WHERE permit_id = $1",
                    UUID(permit.permit_id),
                )
            with self.assertRaises(asyncpg.PostgresError):
                await connection.execute("TRUNCATE TABLE rni_translation_permits")

    async def test_concurrent_permit_consumers_have_exactly_one_winner(self):
        import asyncio

        artifact, permit, _, request, envelope, service, _ = await self._build_consumed_v1_permit_fixture(
            "story-concurrent-permit-consume", consume=False
        )
        results = await asyncio.gather(
            service.consume(permit, request, envelope, operation_id=artifact.idempotency_key, operation_kind="provider_translation"),
            service.consume(permit, request, envelope, operation_id=artifact.idempotency_key, operation_kind="provider_translation"),
            return_exceptions=True,
        )
        self.assertEqual(sum(result is True for result in results), 1)
        self.assertEqual(sum(isinstance(result, PermissionError) for result in results), 1)
        async with self.pool.acquire() as connection:
            state = await connection.fetchval(
                "SELECT state FROM rni_translation_permits WHERE permit_id = $1",
                UUID(permit.permit_id),
            )
        self.assertEqual(state, "consumed")
        operation = await service.get_provider_operation_status(artifact.idempotency_key)
        self.assertIsNotNone(operation)
        self.assertEqual(operation.state, "claimed")
        self.assertEqual(operation.permit_id, permit.permit_id)
        self.assertIsNone(operation.finalized_translation_id)
        self.assertTrue(await service.begin_provider_dispatch(artifact.idempotency_key))
        dispatched = await service.get_provider_operation_status(artifact.idempotency_key)
        self.assertEqual(dispatched.state, "dispatching")
        with self.assertRaises(PermissionError):
            await service.begin_provider_dispatch(artifact.idempotency_key)

    async def test_revocation_before_provider_dispatch_blocks_dispatch_claim(self):
        artifact, permit, decision_id, _, _, service, _ = await self._build_consumed_v1_permit_fixture(
            "story-revoked-before-provider-dispatch"
        )
        revoked = await PostgresRightsDecisionStore(self.authority_pool).revoke_decision(
            decision_id, permit.decision_version,
            "integration-rights-authority", "pre_dispatch_revocation",
            f"revoke-{uuid4().hex}",
        )
        self.assertTrue(revoked)
        with self.assertRaises(PermissionError):
            await service.begin_provider_dispatch(artifact.idempotency_key)
        status = await service.get_provider_operation_status(artifact.idempotency_key)
        self.assertEqual(status.state, "claimed")

    async def test_translation_writer_uses_status_function_without_table_read_access(self):
        import asyncpg

        artifact, permit, _, request, envelope, service, _ = await self._build_consumed_v1_permit_fixture(
            "story-provider-operation-status"
        )
        status = await service.get_provider_operation_status(artifact.idempotency_key)
        self.assertEqual(status.state, "claimed")
        self.assertTrue(await service.begin_provider_dispatch(artifact.idempotency_key))
        status = await service.get_provider_operation_status(artifact.idempotency_key)
        self.assertEqual(status.state, "dispatching")
        async with self.writer_pool.acquire() as connection:
            with self.assertRaises(asyncpg.InsufficientPrivilegeError):
                await connection.fetchrow(
                    "SELECT permit_id FROM public.rni_translation_permits LIMIT 1"
                )
            with self.assertRaises(asyncpg.InsufficientPrivilegeError):
                await connection.fetchrow(
                    "SELECT * FROM public.rni_translation_provider_operations WHERE operation_id = $1",
                    artifact.idempotency_key,
                )
            with self.assertRaises(asyncpg.InsufficientPrivilegeError):
                await connection.execute(
                    "UPDATE public.rni_translation_provider_operations SET state = 'finalized' WHERE operation_id = $1",
                    artifact.idempotency_key,
                )
            with self.assertRaises(asyncpg.InsufficientPrivilegeError):
                await connection.execute(
                    "UPDATE public.rni_translation_provider_operations SET operation_kind = 'human_correction' WHERE operation_id = $1",
                    artifact.idempotency_key,
                )
            with self.assertRaises(asyncpg.InsufficientPrivilegeError):
                await connection.execute(
                    "DELETE FROM public.rni_translation_provider_operations WHERE operation_id = $1",
                    artifact.idempotency_key,
                )

    async def test_same_operation_retry_is_idempotent_but_conflicting_artifact_is_rejected(self):
        import asyncpg
        from dataclasses import replace

        artifact, permit, decision_id, request, envelope, service, _ = await self._build_consumed_v1_permit_fixture(
            "story-idempotent-permit-retry"
        )
        retry_permit = await service.issue(
            decision_id, artifact.idempotency_key, request, envelope,
            operation_kind="provider_translation", actor_id="integration-rights-authority",
            correlation_id=f"retry-{uuid4().hex}",
        )
        self.assertEqual(retry_permit.permit_id, permit.permit_id)
        # Re-issuing the same operation is idempotent, but a second consume
        # must not look like a fresh authorization to call the provider.
        with self.assertRaises(PermissionError):
            await service.consume(
                retry_permit, request, envelope, operation_id=artifact.idempotency_key, operation_kind="provider_translation"
            )

        repository = PostgresTranslationV1Repository(
            self.writer_pool,
            trusted_public_keys={"integration-test-rights-key": _TEST_RIGHTS_PUBLIC_KEY},
        )
        self.assertTrue(await service.begin_provider_dispatch(artifact.idempotency_key))
        await repository.append_translation_v1(artifact, permit=permit)
        operation = await service.get_provider_operation_status(artifact.idempotency_key)
        self.assertEqual(operation.state, "finalized")
        self.assertEqual(operation.finalized_translation_id, artifact.translation_id)
        conflicting = replace(artifact, translated_body="محتوای متفاوت")
        with self.assertRaises(asyncpg.UniqueViolationError):
            await repository.append_translation_v1(conflicting, permit=permit)

        conflicting_identity = replace(artifact, translation_id=str(uuid4()))
        with self.assertRaises(asyncpg.UniqueViolationError):
            await repository.append_translation_v1(conflicting_identity, permit=permit)

        async with self.pool.acquire() as connection:
            row = await connection.fetchrow(
                "SELECT translated_body FROM rni_news_translations WHERE idempotency_key = $1",
                artifact.idempotency_key,
            )
        self.assertEqual(row["translated_body"], artifact.translated_body)

    async def test_v1_database_rejects_field_review_without_reviewer_identity(self):
        import asyncpg

        item_id = "story-reviewer-required-v1"
        source = self.record(item_id)
        await self.repository.commit_batch(
            self.provider_id, [source], [], next_cursor=None,
            health=self.health(), expected_cursor=None,
        )
        fields = canonical_source_fields(source["headline"], source["body"])
        attestation = _test_rights_attestation_v2(
            self.provider_id, item_id, "rev-1",
            fields.title_sha256, fields.body_sha256,
        )
        async with self.pool.acquire() as connection:
            with self.assertRaises(asyncpg.CheckViolationError):
                await connection.execute(
                    """
                    INSERT INTO rni_news_translations (
                        translation_id, idempotency_key, source_id, provider_id,
                        provider_item_id, source_revision, source_text_hash,
                        source_language, target_language, translated_text,
                        engine_id, engine_version, glossary_version, translated_at,
                        quality_status, review_status, revision, reviewer_id,
                        rights_attestation, source_contract_version,
                        source_title_hash, source_body_hash, translated_title,
                        translated_body, title_quality_status, body_quality_status,
                        title_review_status, body_review_status
                    )
                    VALUES (
                        $1,$2,$3,$4,$5,'rev-1',NULL,'en','fa',NULL,
                        'fixture','1','fa-v1',$6,'integrity_passed','pending',1,NULL,
                        $7::jsonb,'rni-canonical-source-v1',$8,$9,'عنوان ترجمه',
                        'متن ترجمه','integrity_passed','integrity_passed',
                        'human_reviewed','pending'
                    )
                    """,
                    uuid4(), "9" * 64, f"{self.provider_id}:{item_id}",
                    self.provider_id, item_id,
                    datetime(2026, 12, 29, 1, 0, tzinfo=timezone.utc),
                    json.dumps(attestation, sort_keys=True, ensure_ascii=False),
                    fields.title_sha256, fields.body_sha256,
                )


if __name__ == "__main__":
    unittest.main()
