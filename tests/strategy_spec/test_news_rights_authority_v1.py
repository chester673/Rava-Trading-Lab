"""Issuer tests proving title/body are resolved and hashed independently before signing."""
import hashlib
import sys
import unittest
from dataclasses import dataclass
from datetime import datetime, timezone, timedelta
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "news-intelligence"))

from rights_authority import RightsAttestationIssuer, RightsSignature
from rights_attestation import verify_translation_rights_attestation_v1
from source_contract import canonical_source_fields


@dataclass
class Decision:
    decision_id: str
    approval_status: str
    provider_id: str
    provider_item_id: str
    source_revision: str
    source_contract_version: str
    source_title_hash: str
    source_body_hash: str
    authorization_document_ref: str
    approver_id: str
    issued_at: str
    expires_at: str
    scope: dict
    rights_classification: dict


@dataclass
class Source:
    provider_id: str
    provider_item_id: str
    revision_id: str
    title_text: str
    body_text: str
    source_contract_version: str = "rni-canonical-source-v1"


class Store:
    def __init__(self, decision): self.decision = decision
    async def get_approved_decision(self, decision_id): return self.decision if decision_id == self.decision.decision_id else None


class Resolver:
    def __init__(self, source): self.source = source
    async def get_exact_source_revision(self, provider_id, provider_item_id, revision_id): return self.source


class Signer:
    def __init__(self):
        self.key = Ed25519PrivateKey.generate()
        self.calls = 0
    async def sign_dsse_pae(self, message):
        self.calls += 1
        return RightsSignature("v1-test-key", self.key.sign(message))


class RightsAuthorityV1Tests(unittest.IsolatedAsyncioTestCase):
    async def test_issuer_recomputes_both_exact_fields_before_signing(self):
        now = datetime(2026, 12, 29, 3, 0, tzinfo=timezone.utc)
        title, body = "  CPI rose 3.2%", "USD inflation remains elevated.\u00a0"
        fields = canonical_source_fields(title, body)
        source = Source("provider", "story", "rev-1", title, body)
        decision = Decision(
            "decision-1", "approved", "provider", "story", "rev-1",
            "rni-canonical-source-v1", fields.title_sha256, fields.body_sha256, "urn:license:1", "approver-1",
            (now-timedelta(minutes=1)).isoformat().replace("+00:00", "Z"),
            (now+timedelta(hours=1)).isoformat().replace("+00:00", "Z"),
            {"action": "translate", "target_language": "fa"},
            {"collection":"permitted","storage":"permitted","internal_research":"permitted",
             "translation":"permitted","display":"unknown","redistribution":"prohibited"},
        )
        request = type("Request", (), {
            "provider_id":"provider", "provider_item_id":"story", "source_revision":"rev-1",
            "source_title_hash":fields.title_sha256, "source_body_hash":fields.body_sha256,
            "target_language":"fa",
        })()
        signer = Signer()
        issuer = RightsAttestationIssuer(Store(decision), Resolver(source), signer)
        envelope = await issuer.issue_translation_attestation_v1("decision-1", request, now=now)
        public = signer.key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        verified = verify_translation_rights_attestation_v1(
            envelope, request, {"v1-test-key": public}, now=now
        )
        self.assertTrue(verified)
        self.assertEqual(signer.calls, 1)

    async def test_issuer_refuses_changed_body_without_signing(self):
        now = datetime(2026, 12, 29, 3, 0, tzinfo=timezone.utc)
        fields = canonical_source_fields("Title", "Approved body")
        decision = Decision(
            "decision-1", "approved", "provider", "story", "rev-1",
            "rni-canonical-source-v1", fields.title_sha256, fields.body_sha256,
            "urn:license:1", "approver-1",
            (now-timedelta(minutes=1)).isoformat().replace("+00:00", "Z"),
            (now+timedelta(hours=1)).isoformat().replace("+00:00", "Z"),
            {"action":"translate","target_language":"fa"},
            {"collection":"permitted","storage":"permitted","internal_research":"permitted",
             "translation":"permitted","display":"unknown","redistribution":"prohibited"},
        )
        request = type("Request", (), {
            "provider_id":"provider", "provider_item_id":"story", "source_revision":"rev-1",
            "source_title_hash":fields.title_sha256, "source_body_hash":fields.body_sha256,
            "target_language":"fa",
        })()
        signer = Signer()
        source = Source("provider", "story", "rev-1", "Title", "Changed body")
        issuer = RightsAttestationIssuer(Store(decision), Resolver(source), signer)
        with self.assertRaises(PermissionError):
            await issuer.issue_translation_attestation_v1("decision-1", request, now=now)
        self.assertEqual(signer.calls, 0)


    async def test_issuer_rejects_source_with_unapproved_contract_marker(self):
        now = datetime(2026, 12, 29, 3, 0, tzinfo=timezone.utc)
        fields = canonical_source_fields("Title", "Approved body")
        decision = Decision(
            "decision-1", "approved", "provider", "story", "rev-1",
            "rni-canonical-source-v1", fields.title_sha256, fields.body_sha256,
            "urn:license:1", "approver-1",
            (now-timedelta(minutes=1)).isoformat().replace("+00:00", "Z"),
            (now+timedelta(hours=1)).isoformat().replace("+00:00", "Z"),
            {"action":"translate","target_language":"fa"},
            {"collection":"permitted","storage":"permitted","internal_research":"permitted",
             "translation":"permitted","display":"unknown","redistribution":"prohibited"},
        )
        request = type("Request", (), {
            "provider_id":"provider", "provider_item_id":"story", "source_revision":"rev-1",
            "source_title_hash":fields.title_sha256, "source_body_hash":fields.body_sha256,
            "target_language":"fa",
        })()
        signer = Signer()
        source = Source(
            "provider", "story", "rev-1", "Title", "Approved body",
            source_contract_version="legacy-unmarked",
        )
        issuer = RightsAttestationIssuer(Store(decision), Resolver(source), signer)
        with self.assertRaises(PermissionError):
            await issuer.issue_translation_attestation_v1("decision-1", request, now=now)
        self.assertEqual(signer.calls, 0)



if __name__ == "__main__":
    unittest.main()
