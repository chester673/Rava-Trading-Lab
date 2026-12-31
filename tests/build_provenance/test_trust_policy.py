from __future__ import annotations

import base64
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

from scripts.release.canonical_json import canonicalize, sha256_hex
from scripts.release.promotion import sign_payload
from scripts.release.trust_policy import (
    VerifiedTrustPolicy,
    authorize_operator_key,
    verify_promotion_with_policy,
    verify_signed_policy,
)


def _key_pair() -> tuple[Ed25519PrivateKey, bytes, bytes]:
    key = Ed25519PrivateKey.generate()
    private_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    public_pem = key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    raw_public = key.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    return key, private_pem, raw_public


def _policy(raw_public: bytes) -> dict:
    return {
        "schema": "rava.trust-policy/v1",
        "policy_id": "rava-production-trust",
        "version": 1,
        "trust_epoch": 1,
        "repository": {
            "repository_id": "1514120608",
            "repository": "chester673/Rava-Trading-Lab",
        },
        "operator_keys": [{
            "key_id": "operator-key-1",
            "algorithm": "Ed25519",
            "public_key": base64.urlsafe_b64encode(raw_public).decode("ascii").rstrip("="),
            "status": "active",
            "valid_from_utc": "2026-01-01T00:00:00Z",
            "valid_until_utc": "2028-01-01T00:00:00Z",
            "allowed_environments": ["production"],
            "allowed_targets": [{"os": "linux", "architecture": "x86_64"}],
        }],
        "attestation": {
            "required_status": "verified_online",
            "required_predicate_type": "https://slsa.dev/provenance/v1",
            "require_repository_identity_match": True,
            "require_commit_match": True,
            "require_subject_digest_match": True,
            "max_age_seconds": 86_400,
        },
        "promotion": {
            "require_monotonic_sequence": True,
            "require_previous_envelope_digest": True,
            "allow_sequence_gaps": False,
            "allow_expired_envelopes": False,
        },
        "verifier": {
            "allowed_binary_sha256": ["d" * 64],
            "allowed_policy_sha256": ["e" * 64],
        },
    }


def _verified_policy(policy: dict):
    anchor = Ed25519PrivateKey.generate()
    anchor_pem = anchor.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    signature = anchor.sign(b"RAVA-TRUST-POLICY-V1\x00" + canonicalize(policy))
    return verify_signed_policy(
        canonicalize(policy),
        signature,
        anchor_pem,
        expected_policy_id="rava-production-trust",
        minimum_trust_epoch=1,
    )


def _promotion(verified_policy, private_pem: bytes) -> tuple[dict, bytes]:
    now = datetime.now(timezone.utc).replace(microsecond=0)
    policy_digest = verified_policy.sha256
    payload = {
        "schema": "rava.promotion-envelope/v1",
        "promotion_id": str(uuid.uuid4()),
        "sequence": 1,
        "target": {"environment": "production", "os": "linux", "architecture": "x86_64"},
        "repository": {
            "repository_id": "1514120608",
            "repository": "chester673/Rava-Trading-Lab",
            "source_commit": "0123456789abcdef0123456789abcdef01234567",
        },
        "release_id": "release-1",
        "digests": {
            "manifest_sha256": "a" * 64,
            "bundle_sha256": "b" * 64,
            "verification_report_sha256": "c" * 64,
            "verifier_sha256": "d" * 64,
            "verification_policy_sha256": "e" * 64,
            "trust_policy_sha256": policy_digest,
        },
        "trust_epoch": 1,
        "issued_at_utc": now.isoformat().replace("+00:00", "Z"),
        "expires_at_utc": (now + timedelta(hours=1)).isoformat().replace("+00:00", "Z"),
        "previous_envelope_sha256": None,
        "key_id": "operator-key-1",
        "algorithm": "Ed25519",
    }
    return payload, sign_payload(payload, private_pem)


def test_signed_policy_requires_external_trust_anchor_and_monotonic_epoch() -> None:
    anchor, _, _ = _key_pair()
    policy_signing, _, raw = _key_pair()
    policy = _policy(raw)
    canonical = canonicalize(policy)
    signature = policy_signing.sign(b"RAVA-TRUST-POLICY-V1\x00" + canonical)
    anchor_pem = anchor.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    with pytest.raises(ValueError, match="signature verification failed"):
        verify_signed_policy(canonical, signature, anchor_pem, expected_policy_id="rava-production-trust", minimum_trust_epoch=1)

    policy_signature = anchor.sign(b"RAVA-TRUST-POLICY-V1\x00" + canonical)
    checked = verify_signed_policy(canonical, policy_signature, anchor_pem, expected_policy_id="rava-production-trust", minimum_trust_epoch=1)
    assert checked.document == policy
    assert len(checked.sha256) == 64
    with pytest.raises(ValueError, match="rollback"):
        verify_signed_policy(canonical, policy_signature, anchor_pem, expected_policy_id="rava-production-trust", minimum_trust_epoch=2)


def test_operator_key_scope_and_status_are_enforced() -> None:
    _, _, raw = _key_pair()
    policy = _policy(raw)
    issued = "2026-12-31T12:00:00Z"
    target = {"environment": "production", "os": "linux", "architecture": "x86_64"}
    assert len(authorize_operator_key(policy, "operator-key-1", target, issued)) == 32
    with pytest.raises(ValueError, match="environment"):
        authorize_operator_key(policy, "operator-key-1", {**target, "environment": "staging"}, issued)
    policy["operator_keys"][0]["status"] = "retired"
    with pytest.raises(ValueError, match="not active"):
        authorize_operator_key(policy, "operator-key-1", target, issued)


def test_promotion_requires_current_policy_epoch_and_trusted_key() -> None:
    _, private_pem, raw = _key_pair()
    policy = _policy(raw)
    verified_policy = _verified_policy(policy)
    payload, signature = _promotion(verified_policy, private_pem)
    digest = verify_promotion_with_policy(payload, signature, verified_policy, now_utc=datetime.now(timezone.utc))
    assert len(digest) == 64
    stale = copy.deepcopy(payload)
    stale["trust_epoch"] = 2
    with pytest.raises(ValueError, match="Trust Epoch"):
        verify_promotion_with_policy(stale, signature, verified_policy, now_utc=datetime.now(timezone.utc))


def test_promotion_rejects_untrusted_verifier_digest() -> None:
    _, private_pem, raw = _key_pair()
    policy = _policy(raw)
    verified_policy = _verified_policy(policy)
    payload, _ = _promotion(verified_policy, private_pem)
    payload["digests"]["verifier_sha256"] = "f" * 64
    signature = sign_payload(payload, private_pem)
    with pytest.raises(ValueError, match="verifier digest"):
        verify_promotion_with_policy(payload, signature, verified_policy, now_utc=datetime.now(timezone.utc))


def test_promotion_verifier_rejects_unverified_policy_objects() -> None:
    _, private_pem, raw = _key_pair()
    policy = _policy(raw)
    verified_policy = _verified_policy(policy)
    payload, signature = _promotion(verified_policy, private_pem)
    with pytest.raises(ValueError, match="verified against an external Trust Anchor"):
        verify_promotion_with_policy(payload, signature, policy, now_utc=datetime.now(timezone.utc))


def test_verified_policy_cannot_be_constructed_without_verification_proof() -> None:
    with pytest.raises(ValueError, match="must come from verify_signed_policy"):
        VerifiedTrustPolicy(document={}, sha256="a" * 64, _verification_token=None)
