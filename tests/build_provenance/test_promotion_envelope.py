from __future__ import annotations

import copy
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from scripts.release.promotion import (  # noqa: E402
    envelope_digest,
    payload_digest,
    sign_payload,
    verify_signature,
)


def _payload() -> dict:
    now = datetime.now(timezone.utc).replace(microsecond=0)
    return {
        "schema": "rava.promotion-envelope/v1",
        "promotion_id": str(uuid.uuid4()),
        "sequence": 1,
        "target": {"environment": "production", "os": "linux", "architecture": "x86_64"},
        "repository": {
            "repository_id": "1514120608",
            "repository": "chester673/Rava-Trading-Lab",
            "source_commit": "0123456789abcdef0123456789abcdef01234567",
        },
        "release_id": "rava-test-release-001",
        "digests": {
            "manifest_sha256": "a" * 64,
            "bundle_sha256": "b" * 64,
            "verification_report_sha256": "c" * 64,
            "verifier_sha256": "d" * 64,
            "verification_policy_sha256": "e" * 64,
            "trust_policy_sha256": "f" * 64,
        },
        "trust_epoch": 1,
        "issued_at_utc": now.isoformat().replace("+00:00", "Z"),
        "expires_at_utc": (now + timedelta(hours=2)).isoformat().replace("+00:00", "Z"),
        "previous_envelope_sha256": None,
        "key_id": "operator-ed25519-2026-01",
        "algorithm": "Ed25519",
    }


def _keys() -> tuple[bytes, bytes]:
    private = Ed25519PrivateKey.generate()
    private_pem = private.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_pem = private.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return private_pem, public_pem


def test_detached_ed25519_signature_verifies_and_binds_full_envelope() -> None:
    payload = _payload()
    private, public = _keys()
    signature = sign_payload(payload, private)
    digest = verify_signature(payload, signature, public)
    assert len(signature) == 64
    assert digest == envelope_digest(payload, signature)
    assert len(payload_digest(payload)) == 64


def test_signature_rejects_payload_tampering() -> None:
    payload = _payload()
    private, public = _keys()
    signature = sign_payload(payload, private)
    altered = copy.deepcopy(payload)
    altered["release_id"] = "attacker-release"
    with pytest.raises(ValueError, match="signature verification failed"):
        verify_signature(altered, signature, public)


def test_signature_rejects_signature_tampering() -> None:
    payload = _payload()
    private, public = _keys()
    signature = bytearray(sign_payload(payload, private))
    signature[0] ^= 1
    with pytest.raises(ValueError, match="signature verification failed"):
        verify_signature(payload, bytes(signature), public)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("sequence", 0),
        ("sequence", True),
        ("trust_epoch", 0),
        ("algorithm", "RSA"),
        ("key_id", ""),
        ("previous_envelope_sha256", "not-a-digest"),
        ("issued_at_utc", "2026-12-31T12:00:00+00:00"),
    ],
)
def test_payload_rejects_invalid_security_fields(field: str, value: object) -> None:
    payload = _payload()
    payload[field] = value
    private, _ = _keys()
    with pytest.raises(ValueError):
        sign_payload(payload, private)


def test_payload_rejects_unknown_fields_and_wrong_repository() -> None:
    payload = _payload()
    payload["unreviewed"] = True
    private, _ = _keys()
    with pytest.raises(ValueError, match="unrecognized"):
        sign_payload(payload, private)
    payload = _payload()
    payload["repository"]["repository_id"] = "999"
    with pytest.raises(ValueError, match="repository identity"):
        sign_payload(payload, private)


def test_envelope_digest_rejects_wrong_signature_length() -> None:
    with pytest.raises(ValueError, match="64 bytes"):
        envelope_digest(_payload(), b"short")
