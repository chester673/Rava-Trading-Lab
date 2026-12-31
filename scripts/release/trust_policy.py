"""Independent Trust Policy v1 verification and Operator-key authorization."""
from __future__ import annotations

import base64
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from scripts.release.canonical_json import canonicalize, parse_json_bytes, sha256_hex
from scripts.release.promotion import validate_payload, verify_signature

SCHEMA = "rava.trust-policy/v1"
DOMAIN = b"RAVA-TRUST-POLICY-V1\x00"
HEX64 = re.compile(r"^[0-9a-f]{64}$")
UTC_TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$")


def _parse_time(value: Any, field: str) -> datetime:
    if not isinstance(value, str) or not UTC_TIMESTAMP.fullmatch(value):
        raise ValueError(f"{field} must be an RFC 3339 UTC timestamp")
    try:
        return datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise ValueError(f"{field} is malformed") from exc


def _decode_public_key(value: Any) -> bytes:
    if not isinstance(value, str) or not value or "=" in value:
        raise ValueError("Operator public key must be unpadded base64url")
    try:
        raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (ValueError, base64.binascii.Error) as exc:
        raise ValueError("Operator public key is malformed base64url") from exc
    if len(raw) != 32 or base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=") != value:
        raise ValueError("Operator public key must be canonical 32-byte base64url")
    return raw


def validate_policy(policy: Any) -> None:
    fields = {
        "schema", "policy_id", "version", "trust_epoch", "repository",
        "operator_keys", "attestation", "promotion", "verifier",
    }
    if not isinstance(policy, dict) or set(policy) != fields:
        raise ValueError("Trust Policy has missing or unrecognized fields")
    if policy["schema"] != SCHEMA:
        raise ValueError("unsupported Trust Policy schema")
    if not isinstance(policy["policy_id"], str) or not policy["policy_id"]:
        raise ValueError("policy_id must be non-empty")
    if type(policy["version"]) is not int or policy["version"] < 1:
        raise ValueError("policy version must be a positive integer")
    if type(policy["trust_epoch"]) is not int or policy["trust_epoch"] < 1:
        raise ValueError("trust_epoch must be a positive integer")
    repository = policy["repository"]
    if repository != {
        "repository_id": "1514120608",
        "repository": "chester673/Rava-Trading-Lab",
    }:
        raise ValueError("Trust Policy repository identity mismatch")
    keys = policy["operator_keys"]
    if not isinstance(keys, list) or not keys:
        raise ValueError("Trust Policy must contain at least one Operator key")
    seen: set[str] = set()
    for key in keys:
        if not isinstance(key, dict) or set(key) != {
            "key_id", "algorithm", "public_key", "status", "valid_from_utc",
            "valid_until_utc", "allowed_environments", "allowed_targets",
        }:
            raise ValueError("Operator key record is incomplete or has unknown fields")
        key_id = key["key_id"]
        if not isinstance(key_id, str) or not key_id or key_id in seen:
            raise ValueError("Operator key IDs must be unique non-empty strings")
        seen.add(key_id)
        if key["algorithm"] != "Ed25519" or key["status"] not in {"active", "retired", "revoked"}:
            raise ValueError("unsupported Operator key algorithm or status")
        _decode_public_key(key["public_key"])
        start = _parse_time(key["valid_from_utc"], "valid_from_utc")
        end = _parse_time(key["valid_until_utc"], "valid_until_utc")
        if end <= start:
            raise ValueError("Operator key validity interval is empty")
        environments = key["allowed_environments"]
        if not isinstance(environments, list) or not environments or any(not isinstance(v, str) or not v for v in environments):
            raise ValueError("Operator key must have allowed environments")
        targets = key["allowed_targets"]
        if not isinstance(targets, list) or not targets:
            raise ValueError("Operator key must have allowed targets")
        for target in targets:
            if not isinstance(target, dict) or set(target) != {"os", "architecture"}:
                raise ValueError("Operator key target scope is malformed")
            if any(not isinstance(v, str) or not v for v in target.values()):
                raise ValueError("Operator key target values must be non-empty")
    attestation = policy["attestation"]
    if not isinstance(attestation, dict) or attestation != {
        "required_status": "verified_online",
        "required_predicate_type": "https://slsa.dev/provenance/v1",
        "require_repository_identity_match": True,
        "require_commit_match": True,
        "require_subject_digest_match": True,
        "max_age_seconds": 86_400,
    }:
        raise ValueError("Trust Policy attestation requirements are not the approved v1 contract")
    promotion = policy["promotion"]
    if not isinstance(promotion, dict) or promotion != {
        "require_monotonic_sequence": True,
        "require_previous_envelope_digest": True,
        "allow_sequence_gaps": False,
        "allow_expired_envelopes": False,
    }:
        raise ValueError("Trust Policy promotion rules are not the approved v1 contract")
    verifier = policy["verifier"]
    if not isinstance(verifier, dict) or set(verifier) != {
        "allowed_binary_sha256", "allowed_policy_sha256"
    }:
        raise ValueError("Trust Policy verifier constraints are malformed")
    for name, values in verifier.items():
        if not isinstance(values, list) or not values:
            raise ValueError(f"{name} must be a non-empty digest list")
        if any(not isinstance(value, str) or not HEX64.fullmatch(value) for value in values):
            raise ValueError(f"{name} contains an invalid SHA-256 digest")
        if len(values) != len(set(values)):
            raise ValueError(f"{name} contains duplicate digests")


_VERIFIED_POLICY_TOKEN = object()


@dataclass(frozen=True)
class VerifiedTrustPolicy:
    """Trust Policy whose canonical bytes passed an external Trust Anchor signature check."""

    document: dict[str, Any]
    sha256: str
    _verification_token: object = field(repr=False, compare=False)

    def __post_init__(self) -> None:
        if self._verification_token is not _VERIFIED_POLICY_TOKEN:
            raise ValueError("VerifiedTrustPolicy instances must come from verify_signed_policy")


def verify_signed_policy(
    policy_bytes: bytes,
    signature: bytes,
    anchor_public_key_pem: bytes,
    *,
    expected_policy_id: str,
    minimum_trust_epoch: int,
) -> VerifiedTrustPolicy:
    policy = parse_json_bytes(policy_bytes)
    validate_policy(policy)
    canonical = canonicalize(policy)
    if canonical != policy_bytes:
        raise ValueError("Trust Policy bytes are not canonical RFC 8785 JSON")
    if policy["policy_id"] != expected_policy_id:
        raise ValueError("Trust Policy ID does not match the configured trust anchor")
    if policy["trust_epoch"] < minimum_trust_epoch:
        raise ValueError("Trust Policy rollback detected")
    if len(signature) != 64:
        raise ValueError("Trust Policy Ed25519 signature must be exactly 64 bytes")
    anchor = serialization.load_pem_public_key(anchor_public_key_pem)
    if not isinstance(anchor, Ed25519PublicKey):
        raise ValueError("Trust Anchor must be an Ed25519 public key")
    try:
        anchor.verify(signature, DOMAIN + canonical)
    except InvalidSignature as exc:
        raise ValueError("Trust Policy signature verification failed") from exc
    return VerifiedTrustPolicy(document=policy, sha256=sha256_hex(canonical), _verification_token=_VERIFIED_POLICY_TOKEN)


def authorize_operator_key(
    policy: dict[str, Any],
    key_id: str,
    target: dict[str, str],
    issued_at_utc: str,
) -> bytes:
    validate_policy(policy)
    issued = _parse_time(issued_at_utc, "issued_at_utc")
    matching = [key for key in policy["operator_keys"] if key["key_id"] == key_id]
    if len(matching) != 1:
        raise ValueError("Operator key is not trusted")
    key = matching[0]
    if key["status"] != "active":
        raise ValueError("Operator key is not active for new promotions")
    if not (_parse_time(key["valid_from_utc"], "valid_from_utc") <= issued < _parse_time(key["valid_until_utc"], "valid_until_utc")):
        raise ValueError("promotion was issued outside the Operator key validity interval")
    if target.get("environment") not in key["allowed_environments"]:
        raise ValueError("Operator key is not authorized for this environment")
    target_scope = {"os": target.get("os"), "architecture": target.get("architecture")}
    if target_scope not in key["allowed_targets"]:
        raise ValueError("Operator key is not authorized for this target")
    return _decode_public_key(key["public_key"])


def verify_promotion_with_policy(
    payload: dict[str, Any],
    signature: bytes,
    verified_policy: VerifiedTrustPolicy,
    *,
    now_utc: datetime,
    allowed_clock_skew_seconds: int = 60,
    maximum_validity_seconds: int = 86_400,
) -> str:
    validate_payload(payload)
    if not isinstance(verified_policy, VerifiedTrustPolicy):
        raise ValueError("a Trust Policy must be verified against an external Trust Anchor first")
    policy = verified_policy.document
    validate_policy(policy)
    if verified_policy.sha256 != sha256_hex(canonicalize(policy)):
        raise ValueError("verified Trust Policy object integrity check failed")
    if payload["trust_epoch"] != policy["trust_epoch"]:
        raise ValueError("promotion Trust Epoch does not match current policy")
    if payload["digests"]["trust_policy_sha256"] != verified_policy.sha256:
        raise ValueError("promotion is bound to a different Trust Policy digest")
    if payload["digests"]["verifier_sha256"] not in policy["verifier"]["allowed_binary_sha256"]:
        raise ValueError("promotion verifier digest is not trusted")
    if payload["digests"]["verification_policy_sha256"] not in policy["verifier"]["allowed_policy_sha256"]:
        raise ValueError("promotion verifier policy digest is not trusted")
    target = payload["target"]
    public_raw = authorize_operator_key(policy, payload["key_id"], target, payload["issued_at_utc"])
    public_pem = Ed25519PublicKey.from_public_bytes(public_raw).public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    digest = verify_signature(payload, signature, public_pem)
    issued = _parse_time(payload["issued_at_utc"], "issued_at_utc")
    expires = _parse_time(payload["expires_at_utc"], "expires_at_utc")
    if (
        type(allowed_clock_skew_seconds) is not int
        or allowed_clock_skew_seconds < 0
        or type(maximum_validity_seconds) is not int
        or maximum_validity_seconds < 1
    ):
        raise ValueError("clock skew and maximum validity settings must be non-negative bounded integers")
    if now_utc.tzinfo is None or now_utc.utcoffset() is None:
        raise ValueError("current time must be timezone-aware")
    now = now_utc.astimezone(timezone.utc)
    if issued.timestamp() > now.timestamp() + allowed_clock_skew_seconds:
        raise ValueError("promotion issue time is too far in the future")
    if expires <= now:
        raise ValueError("promotion envelope has expired")
    if (expires - issued).total_seconds() > maximum_validity_seconds:
        raise ValueError("promotion validity interval exceeds policy maximum")
    if payload["repository"]["repository_id"] != policy["repository"]["repository_id"]:
        raise ValueError("promotion repository does not match Trust Policy")
    return digest
