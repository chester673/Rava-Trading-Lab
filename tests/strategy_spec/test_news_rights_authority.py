"""Behavioral tests for the independent RNI rights-attestation issuer."""
import base64
import hashlib
import json
import sys
import unittest
from dataclasses import dataclass
from datetime import datetime, timezone, timedelta
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "news-intelligence"))

from rights_attestation import source_subject_name, verify_translation_rights_attestation
from rights_authority import RightsAttestationIssuer, RightsSignature
from translation import TranslationRequest


@dataclass(frozen=True)
class ApprovedDecision:
    decision_id: str
    approval_status: str
    provider_id: str
    provider_item_id: str
    source_revision: str
    source_text_hash: str
    authorization_document_ref: str
    approver_id: str
    issued_at: str
    expires_at: str
    scope: dict
    rights_classification: dict


@dataclass(frozen=True)
class CanonicalSourceRevision:
    provider_id: str
    provider_item_id: str
    revision_id: str
    source_text: str


class FakeDecisionStore:
    def __init__(self, decision):
        self.decision = decision
        self.calls = []

    async def get_approved_decision(self, decision_id):
        self.calls.append(decision_id)
        if self.decision and self.decision.decision_id == decision_id:
            return self.decision
        return None


class FakeSourceResolver:
    def __init__(self, source):
        self.source = source
        self.calls = []

    async def get_exact_source_revision(self, provider_id, provider_item_id, revision_id):
        self.calls.append((provider_id, provider_item_id, revision_id))
        return self.source


class Ed25519TestSigner:
    def __init__(self):
        self.private_key = Ed25519PrivateKey.generate()
        self.public_key = self.private_key.public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw
        )
        self.calls = []

    async def sign_dsse_pae(self, message):
        self.calls.append(message)
        return RightsSignature("test-authority-key", self.private_key.sign(message))


class RightsAttestationIssuerTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.now = datetime(2026, 12, 29, 2, 0, tzinfo=timezone.utc)
        self.source_text = "Federal Reserve raised rates by 0.25%."
        self.source_hash = hashlib.sha256(self.source_text.encode("utf-8")).hexdigest()
        self.request = TranslationRequest(
            source_id="provider:item-1",
            provider_id="provider",
            provider_item_id="item-1",
            source_revision="rev-7",
            source_text_hash=self.source_hash,
            source_language="en",
            target_language="fa",
        )
        self.decision = ApprovedDecision(
            decision_id="decision-2026-001",
            approval_status="approved",
            provider_id="provider",
            provider_item_id="item-1",
            source_revision="rev-7",
            source_text_hash=self.source_hash,
            authorization_document_ref="urn:license:approved:001",
            approver_id="rights-approver-7",
            issued_at=(self.now - timedelta(minutes=1)).isoformat().replace("+00:00", "Z"),
            expires_at=(self.now + timedelta(hours=1)).isoformat().replace("+00:00", "Z"),
            scope={"action": "translate", "target_language": "fa"},
            rights_classification={
                "collection": "permitted", "storage": "permitted",
                "internal_research": "permitted", "translation": "permitted",
                "display": "unknown", "redistribution": "prohibited",
            },
        )
        self.store = FakeDecisionStore(self.decision)
        self.source = FakeSourceResolver(CanonicalSourceRevision(
            "provider", "item-1", "rev-7", self.source_text
        ))
        self.signer = Ed25519TestSigner()
        self.issuer = RightsAttestationIssuer(self.store, self.source, self.signer)
        self.trusted_keys = {"test-authority-key": self.signer.public_key}

    async def test_issuer_resolves_exact_source_and_emits_verifiable_dsse(self):
        envelope = await self.issuer.issue_translation_attestation(
            self.decision.decision_id, self.request, now=self.now
        )
        canonical = verify_translation_rights_attestation(
            envelope, self.request, self.trusted_keys, now=self.now
        )
        self.assertEqual(json.loads(canonical), envelope)
        self.assertEqual(self.store.calls, [self.decision.decision_id])
        self.assertEqual(self.source.calls, [("provider", "item-1", "rev-7")])
        self.assertEqual(len(self.signer.calls), 1)
        statement = json.loads(base64.b64decode(envelope["payload"]))
        self.assertEqual(
            statement["subject"][0]["name"],
            source_subject_name("provider", "item-1", "rev-7"),
        )

    async def test_issuer_refuses_caller_hash_not_matching_canonical_source(self):
        wrong_request = TranslationRequest(
            source_id=self.request.source_id,
            provider_id=self.request.provider_id,
            provider_item_id=self.request.provider_item_id,
            source_revision=self.request.source_revision,
            source_text_hash="0" * 64,
            source_language="en",
            target_language="fa",
        )
        with self.assertRaises(PermissionError):
            await self.issuer.issue_translation_attestation(
                self.decision.decision_id, wrong_request, now=self.now
            )
        self.assertEqual(self.signer.calls, [])

        altered_source = FakeSourceResolver(CanonicalSourceRevision(
            "provider", "item-1", "rev-7", "A different canonical source body."
        ))
        altered_issuer = RightsAttestationIssuer(self.store, altered_source, self.signer)
        with self.assertRaises(PermissionError):
            await altered_issuer.issue_translation_attestation(
                self.decision.decision_id, self.request, now=self.now
            )
        self.assertEqual(altered_source.calls, [("provider", "item-1", "rev-7")])
        self.assertEqual(self.signer.calls, [])

    async def test_issuer_refuses_decision_for_different_source_revision(self):
        wrong_decision = ApprovedDecision(**{
            **self.decision.__dict__, "source_revision": "rev-other"
        })
        issuer = RightsAttestationIssuer(
            FakeDecisionStore(wrong_decision), self.source, self.signer
        )
        with self.assertRaises(PermissionError):
            await issuer.issue_translation_attestation(
                wrong_decision.decision_id, self.request, now=self.now
            )
        self.assertEqual(self.signer.calls, [])


    async def test_issuer_never_signs_when_internal_translation_rights_are_not_permitted(self):
        for right in ("collection", "storage", "internal_research", "translation"):
            rights = dict(self.decision.rights_classification)
            rights[right] = "unknown"
            decision = ApprovedDecision(**{
                **self.decision.__dict__,
                "rights_classification": rights,
            })
            issuer = RightsAttestationIssuer(
                FakeDecisionStore(decision), self.source, self.signer
            )
            with self.subTest(right=right):
                with self.assertRaises(PermissionError):
                    await issuer.issue_translation_attestation(
                        decision.decision_id, self.request, now=self.now
                    )
        self.assertEqual(self.signer.calls, [])

    async def test_issuer_rejects_target_language_scope_mismatch(self):
        decision = ApprovedDecision(**{
            **self.decision.__dict__,
            "scope": {"action": "translate", "target_language": "de"},
        })
        issuer = RightsAttestationIssuer(
            FakeDecisionStore(decision), self.source, self.signer
        )
        with self.assertRaises(PermissionError):
            await issuer.issue_translation_attestation(
                decision.decision_id, self.request, now=self.now
            )
        self.assertEqual(self.signer.calls, [])

    async def test_issuer_refuses_unapproved_or_expired_decisions(self):
        for status, expiry in (
            ("pending", self.decision.expires_at),
            ("approved", (self.now - timedelta(seconds=1)).isoformat().replace("+00:00", "Z")),
        ):
            decision = ApprovedDecision(**{
                **self.decision.__dict__,
                "approval_status": status,
                "expires_at": expiry,
            })
            issuer = RightsAttestationIssuer(
                FakeDecisionStore(decision), self.source, self.signer
            )
            with self.subTest(status=status, expiry=expiry):
                with self.assertRaises(PermissionError):
                    await issuer.issue_translation_attestation(
                        decision.decision_id, self.request, now=self.now
                    )
        self.assertEqual(self.signer.calls, [])


if __name__ == "__main__":
    unittest.main()
