"""Behavioral tests for field-separated RNI translation orchestration."""
import base64
import hashlib
import json
import sys
import unittest
from datetime import datetime, timezone, timedelta
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "news-intelligence"))

from glossary import Glossary
from translation_v1 import (TranslationFieldsRequest, TranslationPair, translate_fields, append_human_correction_fields, _key, _correction_key)
from translation_permit_service import TranslationPermit


class Provider:
    engine_id = "fixture-v1"
    engine_version = "1.0"
    def __init__(self, result): self.result, self.calls, self.operation_ids = result, [], []
    async def translate_fields(self, request, title_text, body_text, glossary, *, operation_id):
        self.calls.append((title_text, body_text))
        self.operation_ids.append(operation_id)
        return self.result


class Repository:
    def __init__(self): self.items = {}
    async def get_translation_v1(self, key): return self.items.get(key)
    async def append_translation_v1(self, artifact, *, permit=None):
        self.items[artifact.idempotency_key] = artifact
        return artifact


class PermitService:
    def __init__(self):
        self.calls = []
        self.dispatch_calls = []

    async def consume(self, permit, request, envelope, *, operation_id, operation_kind, correlation_id=None):
        self.calls.append((permit, request, envelope, operation_kind, correlation_id))
        return True

    async def begin_provider_dispatch(self, operation_id):
        self.dispatch_calls.append(operation_id)
        return True


class TranslationV1Tests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.now = datetime(2026, 12, 29, 4, 0, tzinfo=timezone.utc)
        self.title = "CPI rose 3.2%"
        self.body = "USD inflation remained elevated at 3.2%."
        self.request = TranslationFieldsRequest(
            source_id="provider:story", provider_id="provider",
            provider_item_id="story", source_revision="rev-1",
            source_title_hash=hashlib.sha256(self.title.encode()).hexdigest(),
            source_body_hash=hashlib.sha256(self.body.encode()).hexdigest(),
            source_language="en", target_language="fa",
        )
        self.key = Ed25519PrivateKey.generate()
        self.public = self.key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.trusted = {"test-key": self.public}
        self.glossary = Glossary(version="fa-v1", terms={})
        self.permit_service = PermitService()

    def permit_for_translation(self, provider, request=None, decision_id="decision-42"):
        request = request or self.request
        operation_id = _key(request, provider.engine_id, provider.engine_version, self.glossary.version)
        return TranslationPermit(
            permit_id="00000000-0000-4000-8000-000000000001",
            operation_id=operation_id,
            decision_id=decision_id,
            decision_version=1,
            expires_at=self.now + timedelta(minutes=5),
            operation_kind="provider_translation",
        )

    def permit_for_correction(self, previous, corrected_title, corrected_body, reviewer_id, decision_id="decision-43"):
        operation_id = _correction_key(previous, corrected_title, corrected_body, reviewer_id)
        return TranslationPermit(
            permit_id="00000000-0000-4000-8000-000000000002",
            operation_id=operation_id,
            decision_id=decision_id,
            decision_version=1,
            expires_at=self.now + timedelta(minutes=5),
            operation_kind="human_correction",
        )

    def attestation(self, decision_id="decision-42", issued_at=None, operation_kind="provider_translation"):
        token = base64.urlsafe_b64encode(json.dumps(
            ["provider", "story", "rev-1"], separators=(",", ":")
        ).encode()).decode().rstrip("=")
        now = self.now
        statement = {
            "_type": "https://in-toto.io/Statement/v1",
            "subject": [
                {"name": f"rni://source/{token}/title", "digest":{"sha256":self.request.source_title_hash}},
                {"name": f"rni://source/{token}/body", "digest":{"sha256":self.request.source_body_hash}},
            ],
            "predicateType": "https://ravatronix.dev/attestations/news-rights/v2",
            "predicate": {
                "source_contract_version":"rni-canonical-source-v1",
                "decision_id":decision_id,"authorization_document_ref":"urn:license:1",
                "scope":{"action":"translate","target_language":"fa","operation_kind":operation_kind},"target_language":"fa",
                "approver_id":"reviewer",
                "issued_at":(issued_at or (now-timedelta(minutes=1))).isoformat().replace("+00:00","Z"),
                "expires_at":(now+timedelta(hours=1)).isoformat().replace("+00:00","Z"),
                "rights_classification":{"collection":"permitted","storage":"permitted",
                    "internal_research":"permitted","translation":"permitted",
                    "display":"unknown","redistribution":"prohibited"},
            },
        }
        payload_type=b"application/vnd.in-toto+json"
        payload=json.dumps(statement,sort_keys=True,ensure_ascii=False,separators=(",",":")).encode()
        pae=b"DSSEv1 "+str(len(payload_type)).encode()+b" "+payload_type+b" "+str(len(payload)).encode()+b" "+payload
        return {"payloadType":payload_type.decode(),"payload":base64.b64encode(payload).decode(),
                "signatures":[{"keyid":"test-key","sig":base64.b64encode(self.key.sign(pae)).decode()}]}

    async def test_missing_single_use_permit_blocks_provider_before_call(self):
        provider = Provider(TranslationPair("عنوان", "متن"))
        with self.assertRaises(PermissionError):
            await translate_fields(
                self.request, self.title, self.body, provider, self.glossary, Repository(),
                translation_permitted=True, rights_attestation=self.attestation(),
                trusted_public_keys=self.trusted, now=self.now,
            )
        self.assertEqual(provider.calls, [])

    async def test_provider_receives_title_and_body_as_separate_exact_arguments(self):
        provider=Provider(TranslationPair("شاخص قیمت 3.2%", "تورم USD برابر 3.2% باقی ماند."))
        repo=Repository()
        artifact=await translate_fields(
            self.request,self.title,self.body,provider,self.glossary,repo,
            translation_permitted=True,rights_attestation=self.attestation(),
            trusted_public_keys=self.trusted,now=self.now,
            permit_service=self.permit_service,permit=self.permit_for_translation(provider),
        )
        self.assertEqual(provider.calls,[(self.title,self.body)])
        self.assertEqual(provider.operation_ids,[self.permit_service.calls[0][0].operation_id])
        self.assertEqual(self.permit_service.dispatch_calls,[self.permit_service.calls[0][0].operation_id])
        self.assertEqual(artifact.translated_title,provider.result.translated_title)
        self.assertEqual(artifact.translated_body,provider.result.translated_body)

    async def test_partial_provider_result_is_unavailable_not_partial_success(self):
        provider=Provider(TranslationPair("عنوان ترجمه شده",""))
        artifact=await translate_fields(
            self.request,self.title,self.body,provider,self.glossary,Repository(),
            translation_permitted=True,rights_attestation=self.attestation(),
            trusted_public_keys=self.trusted,now=self.now,
            permit_service=self.permit_service,permit=self.permit_for_translation(provider),
        )
        self.assertIsNone(artifact.translated_title)
        self.assertIsNone(artifact.translated_body)
        self.assertEqual(artifact.title_quality_status,"unavailable")
        self.assertEqual(artifact.body_quality_status,"unavailable")

    async def test_failed_dispatch_claim_blocks_provider_invocation(self):
        class RevokedPermitService(PermitService):
            async def begin_provider_dispatch(inner_self, operation_id):
                raise PermissionError("rights were revoked before dispatch")

        provider = Provider(TranslationPair("عنوان", "متن"))
        with self.assertRaises(PermissionError):
            await translate_fields(
                self.request, self.title, self.body, provider, self.glossary, Repository(),
                translation_permitted=True, rights_attestation=self.attestation(),
                trusted_public_keys=self.trusted, now=self.now,
                permit_service=RevokedPermitService(),
                permit=self.permit_for_translation(provider),
            )
        self.assertEqual(provider.calls, [])

    async def test_ambiguous_provider_exception_is_not_persisted_as_unavailable(self):
        class TimeoutProvider(Provider):
            async def translate_fields(inner_self, request, title_text, body_text, glossary, *, operation_id):
                inner_self.calls.append((title_text, body_text))
                inner_self.operation_ids.append(operation_id)
                raise TimeoutError("provider outcome may be unknown after dispatch")

        provider = TimeoutProvider(None)
        repository = Repository()
        with self.assertRaises(TimeoutError):
            await translate_fields(
                self.request, self.title, self.body, provider, self.glossary, repository,
                translation_permitted=True, rights_attestation=self.attestation(),
                trusted_public_keys=self.trusted, now=self.now,
                permit_service=self.permit_service,
                permit=self.permit_for_translation(provider),
            )
        self.assertEqual(provider.calls, [(self.title, self.body)])
        self.assertEqual(provider.operation_ids, [self.permit_service.calls[0][0].operation_id])
        self.assertEqual(self.permit_service.dispatch_calls, [self.permit_service.calls[0][0].operation_id])
        self.assertEqual(len(self.permit_service.calls), 1)
        self.assertEqual(repository.items, {})

    async def test_source_title_or_body_mutation_is_rejected_before_provider_call(self):
        provider=Provider(TranslationPair("عنوان 3.2%","متن USD 3.2%"))
        with self.assertRaises(ValueError):
            await translate_fields(
                self.request,"Changed title",self.body,provider,self.glossary,Repository(),
                translation_permitted=True,rights_attestation=self.attestation(),
                trusted_public_keys=self.trusted,now=self.now,
            )
        self.assertEqual(provider.calls,[])


    async def test_human_correction_requires_fresh_two_field_rights_and_preserves_lineage(self):
        repo=Repository()
        provider=Provider(TranslationPair("CPI 3.2%","USD inflation 3.2%"))
        previous=await translate_fields(
            self.request,self.title,self.body,provider,self.glossary,repo,
            translation_permitted=True,rights_attestation=self.attestation(),
            trusted_public_keys=self.trusted,now=self.now,
            permit_service=self.permit_service,permit=self.permit_for_translation(provider),
        )
        corrected=await append_human_correction_fields(
            repo,previous,title_text=self.title,body_text=self.body,
            corrected_title="CPI revised 3.2%",
            corrected_body="USD inflation remained at 3.2%.",
            reviewer_id="reviewer-1",now=self.now+timedelta(seconds=2),
            rights_attestation=self.attestation(
                "decision-43", self.now+timedelta(seconds=1), operation_kind="human_correction"
            ),
            trusted_public_keys=self.trusted, glossary=self.glossary,
            permit_service=self.permit_service,
            permit=self.permit_for_correction(
                previous, "CPI revised 3.2%", "USD inflation remained at 3.2%.", "reviewer-1"
            ),
        )
        self.assertEqual(corrected.revision,2)
        self.assertEqual(corrected.supersedes_translation_id,previous.translation_id)
        self.assertEqual(corrected.title_review_status,"human_reviewed")
        self.assertEqual(corrected.body_review_status,"human_reviewed")

    async def test_human_correction_cannot_inherit_prior_attestation(self):
        previous=await translate_fields(
            self.request,self.title,self.body,
            Provider(TranslationPair("CPI 3.2%","USD inflation 3.2%")),
            self.glossary,Repository(),translation_permitted=True,
            rights_attestation=self.attestation(),trusted_public_keys=self.trusted,now=self.now,
            permit_service=self.permit_service,
            permit=self.permit_for_translation(Provider(TranslationPair("CPI 3.2%","USD inflation 3.2%"))),
        )
        with self.assertRaises(PermissionError):
            await append_human_correction_fields(
                Repository(),previous,title_text=self.title,body_text=self.body,
                corrected_title="CPI revised 3.2%",
                corrected_body="USD inflation remained at 3.2%.",
                reviewer_id="reviewer-1",now=self.now,
                rights_attestation=None,trusted_public_keys=self.trusted,
                glossary=self.glossary,
            )


    async def test_human_correction_rejects_reuse_of_same_approved_decision(self):
        previous=await translate_fields(
            self.request,self.title,self.body,
            Provider(TranslationPair("CPI 3.2%","USD inflation 3.2%")),
            self.glossary,Repository(),translation_permitted=True,
            rights_attestation=self.attestation(),trusted_public_keys=self.trusted,now=self.now,
            permit_service=self.permit_service,
            permit=self.permit_for_translation(Provider(TranslationPair("CPI 3.2%","USD inflation 3.2%"))),
        )
        with self.assertRaises(PermissionError):
            await append_human_correction_fields(
                Repository(),previous,title_text=self.title,body_text=self.body,
                corrected_title="CPI revised 3.2%",
                corrected_body="USD inflation remained at 3.2%.",
                reviewer_id="reviewer-1",now=self.now+timedelta(seconds=2),
                rights_attestation=self.attestation(operation_kind="human_correction"),
                trusted_public_keys=self.trusted,glossary=self.glossary,
            )


if __name__ == "__main__":
    unittest.main()
