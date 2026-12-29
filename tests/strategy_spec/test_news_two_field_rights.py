"""Two-subject DSSE verification tests for the RNI title/body contract."""
import base64
import hashlib
import json
import sys
import unittest
from datetime import datetime, timezone, timedelta
from pathlib import Path
from types import SimpleNamespace

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "news-intelligence"))

from rights_attestation import verify_translation_rights_attestation_v1


def make_request(title, body):
    return SimpleNamespace(
        provider_id="fixture-provider",
        provider_item_id="story-42",
        source_revision="rev-9",
        source_title_hash=hashlib.sha256(title.encode("utf-8")).hexdigest(),
        source_body_hash=hashlib.sha256(body.encode("utf-8")).hexdigest(),
        target_language="fa",
    )


class TwoFieldRightsAttestationTests(unittest.TestCase):
    def setUp(self):
        self.now = datetime(2026, 12, 29, 3, 0, tzinfo=timezone.utc)
        self.key = Ed25519PrivateKey.generate()
        self.public_keys = {
            "test-key": self.key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        }

    def envelope(self, request):
        identity = base64.urlsafe_b64encode(json.dumps(
            [request.provider_id, request.provider_item_id, request.source_revision],
            ensure_ascii=False, separators=(",", ":"),
        ).encode("utf-8")).decode("ascii").rstrip("=")
        statement = {
            "_type": "https://in-toto.io/Statement/v1",
            "subject": [
                {"name": f"rni://source/{identity}/title", "digest": {"sha256": request.source_title_hash}},
                {"name": f"rni://source/{identity}/body", "digest": {"sha256": request.source_body_hash}},
            ],
            "predicateType": "https://ravatronix.dev/attestations/news-rights/v1",
            "predicate": {
                "source_contract_version": "rni-canonical-source-v1",
                "decision_id": "decision-42",
                "authorization_document_ref": "urn:license:42",
                "scope": {"action": "translate", "target_language": "fa"},
                "target_language": "fa",
                "approver_id": "reviewer-42",
                "issued_at": (self.now - timedelta(minutes=1)).isoformat().replace("+00:00", "Z"),
                "expires_at": (self.now + timedelta(hours=1)).isoformat().replace("+00:00", "Z"),
                "rights_classification": {
                    "collection": "permitted", "storage": "permitted",
                    "internal_research": "permitted", "translation": "permitted",
                    "display": "unknown", "redistribution": "prohibited",
                },
            },
        }
        payload_type = b"application/vnd.in-toto+json"
        payload = json.dumps(statement, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        pae = b"DSSEv1 " + str(len(payload_type)).encode() + b" " + payload_type + b" " + str(len(payload)).encode() + b" " + payload
        return {
            "payloadType": payload_type.decode(),
            "payload": base64.b64encode(payload).decode(),
            "signatures": [{"keyid": "test-key", "sig": base64.b64encode(self.key.sign(pae)).decode()}],
        }

    def test_verifier_accepts_exact_two_field_identity_and_hashes(self):
        request = make_request("CPI rose 3.2%", "USD inflation remains elevated.")
        canonical = verify_translation_rights_attestation_v1(
            self.envelope(request), request, self.public_keys, now=self.now
        )
        envelope = json.loads(canonical)
        statement = json.loads(base64.b64decode(envelope["payload"]))
        self.assertEqual(statement["predicate"]["source_contract_version"], "rni-canonical-source-v1")

    def test_verifier_rejects_changed_title_or_body_hash(self):
        request = make_request("CPI rose 3.2%", "USD inflation remains elevated.")
        envelope = self.envelope(request)
        wrong = SimpleNamespace(**{**request.__dict__, "source_title_hash": "0" * 64})
        with self.assertRaises(PermissionError):
            verify_translation_rights_attestation_v1(
                envelope, wrong, self.public_keys, now=self.now
            )


if __name__ == "__main__":
    unittest.main()
