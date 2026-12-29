"""Unit tests for exact, single-use, operation-bound translation permits."""
import base64
import hashlib
import json
import sys
import unittest
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "news-intelligence"))

from translation_permit_service import PostgresTranslationPermitService, TranslationPermit
from translation_v1 import TranslationFieldsRequest


class _Connection:
    def __init__(self, *, row=None, value=True):
        self.row = row
        self.value = value
        self.calls = []

    async def fetchrow(self, query, *args):
        self.calls.append(("fetchrow", query, args))
        return self.row

    async def fetchval(self, query, *args):
        self.calls.append(("fetchval", query, args))
        return self.value


class _Pool:
    def __init__(self, *, row=None, value=True):
        self.connection = _Connection(row=row, value=value)
        self.acquire_calls = 0

    @asynccontextmanager
    async def acquire(self):
        self.acquire_calls += 1
        yield self.connection


class TranslationPermitServiceTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.private = Ed25519PrivateKey.generate()
        self.public = self.private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.keys = {"permit-test-key": self.public}
        self.now = datetime.now(timezone.utc)
        self.request = TranslationFieldsRequest(
            source_id="provider:item",
            provider_id="provider",
            provider_item_id="item",
            source_revision="revision-1",
            source_title_hash=hashlib.sha256(b"exact title").hexdigest(),
            source_body_hash=hashlib.sha256(b"exact body").hexdigest(),
            source_language="en",
            target_language="fa",
        )
        self.envelope = self._attestation()
        self.operation_id = "a" * 64

    def _attestation(self, *, decision_id="decision-1", title_hash=None, version=2, operation_kind="provider_translation"):
        identity = base64.urlsafe_b64encode(json.dumps(
            ["provider", "item", "revision-1"], separators=(",", ":")
        ).encode()).decode().rstrip("=")
        now = self.now
        statement = {
            "_type": "https://in-toto.io/Statement/v1",
            "subject": [
                {"name": f"rni://source/{identity}/title",
                 "digest": {"sha256": title_hash or self.request.source_title_hash}},
                {"name": f"rni://source/{identity}/body",
                 "digest": {"sha256": self.request.source_body_hash}},
            ],
            "predicateType": ("https://ravatronix.dev/attestations/news-rights/v2" if version == 2 else "https://ravatronix.dev/attestations/news-rights/v1"),
            "predicate": {
                "source_contract_version": "rni-canonical-source-v1",
                "decision_id": decision_id,
                "authorization_document_ref": "urn:license:permit-test",
                "scope": ({"action": "translate", "target_language": "fa", "operation_kind": operation_kind} if version == 2 else {"action": "translate", "target_language": "fa"}),
                "approver_id": "permit-approver",
                "issued_at": (now.replace(microsecond=0)).isoformat().replace("+00:00", "Z"),
                "expires_at": (now.replace(microsecond=0).replace(year=now.year + 1)).isoformat().replace("+00:00", "Z"),
                "rights_classification": {
                    "collection": "permitted", "storage": "permitted",
                    "internal_research": "permitted", "translation": "permitted",
                    "display": "unknown", "redistribution": "prohibited",
                },
                "target_language": "fa",
            },
        }
        payload_type = b"application/vnd.in-toto+json"
        payload = json.dumps(statement, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()
        pae = b"DSSEv1 " + str(len(payload_type)).encode() + b" " + payload_type + b" " + str(len(payload)).encode() + b" " + payload
        return {
            "payloadType": payload_type.decode(),
            "payload": base64.b64encode(payload).decode(),
            "signatures": [{
                "keyid": "permit-test-key",
                "sig": base64.b64encode(self.private.sign(pae)).decode(),
            }],
        }

    def _service(self, *, authority=None, writer=None, ttl=120):
        row = {
            "permit_id": uuid4(),
            "decision_version": 3,
            "expires_at": self.now,
        }
        authority = authority or _Pool(row=row)
        writer = writer or _Pool(value=True)
        return (
            PostgresTranslationPermitService(
                authority_pool=authority,
                writer_pool=writer,
                trusted_public_keys=self.keys,
                max_permit_lifetime_seconds=ttl,
            ),
            authority,
            writer,
        )

    async def test_issue_creates_permit_bound_to_exact_decision_operation_and_hashes(self):
        service, authority, _ = self._service()
        permit = await service.issue(
            "decision-1", self.operation_id, self.request, self.envelope,
            operation_kind="provider_translation", actor_id="rights-authority", correlation_id="corr-1",
        )
        self.assertIsInstance(permit, TranslationPermit)
        self.assertEqual(permit.operation_id, self.operation_id)
        self.assertEqual(permit.decision_id, "decision-1")
        call = authority.connection.calls[0]
        self.assertIn("rni_issue_translation_permit", call[1])
        self.assertIn(self.request.source_title_hash, call[2])
        self.assertIn(self.request.source_body_hash, call[2])
        self.assertIn(self.operation_id, call[2])

    async def test_new_permits_reject_legacy_v1_attestations(self):
        authority = _Pool(row={})
        service, _, _ = self._service(authority=authority)
        with self.assertRaises(PermissionError):
            await service.issue(
                "decision-1", self.operation_id, self.request, self._attestation(version=1),
                operation_kind="provider_translation", actor_id="rights-authority", correlation_id="legacy-v1",
            )
        self.assertEqual(authority.acquire_calls, 0)

    async def test_issue_rejects_operation_kind_mismatch_before_database_access(self):
        authority = _Pool(row={})
        service, _, _ = self._service(authority=authority)
        with self.assertRaises(PermissionError):
            await service.issue(
                "decision-1", self.operation_id, self.request, self.envelope,
                operation_kind="human_correction",
                actor_id="rights-authority", correlation_id="wrong-kind",
            )
        self.assertEqual(authority.acquire_calls, 0)

    async def test_invalid_attestation_is_rejected_before_permit_database_access(self):
        authority = _Pool(row={})
        service, _, _ = self._service(authority=authority)
        bad = dict(self.envelope)
        bad["signatures"] = [{"keyid": "unknown", "sig": "AA=="}]
        with self.assertRaises(PermissionError):
            await service.issue(
                "decision-1", self.operation_id, self.request, bad,
                operation_kind="provider_translation", actor_id="rights-authority", correlation_id="corr-2",
            )
        self.assertEqual(authority.acquire_calls, 0)

    async def test_decision_id_mismatch_is_rejected_before_database_access(self):
        authority = _Pool(row={})
        service, _, _ = self._service(authority=authority)
        with self.assertRaises(PermissionError):
            await service.issue(
                "different-decision", self.operation_id, self.request, self.envelope,
                operation_kind="provider_translation", actor_id="rights-authority", correlation_id="corr-3",
            )
        self.assertEqual(authority.acquire_calls, 0)

    async def test_noncanonical_operation_id_and_invalid_ttl_are_rejected(self):
        authority = _Pool(row={})
        with self.assertRaises(ValueError):
            self._service(authority=authority, ttl=0)
        service, _, _ = self._service(authority=authority)
        with self.assertRaises(ValueError):
            await service.issue(
                "decision-1", "not-an-idempotency-key", self.request, self.envelope,
                operation_kind="provider_translation", actor_id="rights-authority", correlation_id="corr-4",
            )
        self.assertEqual(authority.acquire_calls, 0)

    async def test_consume_binds_exact_permit_operation_source_hashes_and_envelope(self):
        service, _, writer = self._service()
        permit = TranslationPermit(
            str(uuid4()), self.operation_id, "decision-1", 3, self.now, "provider_translation"
        )
        result = await service.consume(permit, self.request, self.envelope, operation_id=self.operation_id, operation_kind="provider_translation")
        self.assertTrue(result)
        call = writer.connection.calls[0]
        self.assertIn("rni_consume_translation_permit", call[1])
        self.assertEqual(str(call[2][0]), permit.permit_id)
        self.assertIn(self.request.source_title_hash, call[2])
        self.assertIn(self.request.source_body_hash, call[2])

    async def test_consume_rejects_database_replay_signal(self):
        writer = _Pool(value=False)
        service, _, _ = self._service(writer=writer)
        permit = TranslationPermit(
            str(uuid4()), self.operation_id, "decision-1", 3, self.now, "provider_translation"
        )
        with self.assertRaises(PermissionError):
            await service.consume(
                permit, self.request, self.envelope, operation_id=self.operation_id, operation_kind="provider_translation"
            )
        self.assertEqual(writer.acquire_calls, 1)

    async def test_provider_dispatch_claim_is_one_time_and_fail_closed(self):
        writer = _Pool(value=True)
        service, _, _ = self._service(writer=writer)
        self.assertTrue(await service.begin_provider_dispatch(self.operation_id))
        self.assertIn("rni_mark_translation_provider_dispatch_v1", writer.connection.calls[0][1])

        denied_writer = _Pool(value=False)
        denied_service, _, _ = self._service(writer=denied_writer)
        with self.assertRaises(PermissionError):
            await denied_service.begin_provider_dispatch(self.operation_id)

    async def test_provider_dispatch_claim_rejects_invalid_id_before_database_access(self):
        writer = _Pool(value=True)
        service, _, _ = self._service(writer=writer)
        with self.assertRaises(ValueError):
            await service.begin_provider_dispatch("bad-id")
        self.assertEqual(writer.acquire_calls, 0)

    async def test_provider_operation_status_is_read_only_metadata_and_validated(self):
        created = datetime.now(timezone.utc)
        writer = _Pool(row={
            "operation_id": self.operation_id,
            "permit_id": uuid4(),
            "provider_id": "provider",
            "provider_item_id": "item",
            "source_revision": "revision-1",
            "source_title_hash": self.request.source_title_hash,
            "source_body_hash": self.request.source_body_hash,
            "target_language": "fa",
            "operation_kind": "provider_translation",
            "state": "dispatching",
            "created_at": created,
            "updated_at": created,
            "finalized_translation_id": None,
        })
        service, _, _ = self._service(writer=writer)
        status = await service.get_provider_operation_status(self.operation_id)
        self.assertEqual(status.state, "dispatching")
        self.assertEqual(status.operation_id, self.operation_id)
        self.assertIsNone(status.finalized_translation_id)
        self.assertIn("rni_get_translation_provider_operation_v1", writer.connection.calls[0][1])

    async def test_provider_operation_status_rejects_invalid_id_before_database_access(self):
        writer = _Pool(row=None)
        service, _, _ = self._service(writer=writer)
        with self.assertRaises(ValueError):
            await service.get_provider_operation_status("not-an-operation-id")
        self.assertEqual(writer.acquire_calls, 0)

    async def test_provider_operation_status_returns_none_when_no_dispatch_was_claimed(self):
        writer = _Pool(row=None)
        service, _, _ = self._service(writer=writer)
        self.assertIsNone(await service.get_provider_operation_status(self.operation_id))
        self.assertEqual(writer.acquire_calls, 1)

    async def test_consume_rejects_operation_mismatch_before_database_access(self):
        writer = _Pool(value=True)
        service, _, _ = self._service(writer=writer)
        permit = TranslationPermit(
            str(uuid4()), "b" * 64, "decision-1", 3, self.now, "provider_translation"
        )
        with self.assertRaises(PermissionError):
            await service.consume(permit, self.request, self.envelope, operation_id=self.operation_id, operation_kind="provider_translation")
        self.assertEqual(writer.acquire_calls, 0)

    async def test_consume_rejects_operation_kind_mismatch_before_database_access(self):
        writer = _Pool(value=True)
        service, _, _ = self._service(writer=writer)
        permit = TranslationPermit(
            str(uuid4()), self.operation_id, "decision-1", 3, self.now,
            "provider_translation",
        )
        with self.assertRaises(PermissionError):
            await service.consume(
                permit, self.request, self.envelope,
                operation_id=self.operation_id, operation_kind="human_correction",
            )
        self.assertEqual(writer.acquire_calls, 0)

    async def test_consume_rejects_invalid_attestation_before_database_access(self):
        writer = _Pool(value=True)
        service, _, _ = self._service(writer=writer)
        permit = TranslationPermit(
            str(uuid4()), self.operation_id, "decision-1", 3, self.now, "provider_translation"
        )
        bad = dict(self.envelope)
        bad["payload"] = "e30="
        with self.assertRaises(PermissionError):
            await service.consume(permit, self.request, bad, operation_id=self.operation_id, operation_kind="provider_translation")
        self.assertEqual(writer.acquire_calls, 0)


if __name__ == "__main__":
    unittest.main()
