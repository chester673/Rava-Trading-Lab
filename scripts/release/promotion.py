"""Strict Promotion Envelope v1 validation and detached Ed25519 signatures."""
from __future__ import annotations

import hashlib
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from scripts.release.canonical_json import canonicalize, sha256_hex

SCHEMA = "rava.promotion-envelope/v1"
DOMAIN = b"RAVA-PROMOTION-ENVELOPE-V1\x00"
HEX64 = re.compile(r"^[0-9a-f]{64}$")
COMMIT = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
UTC_TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$")


def _timestamp(value: Any, field: str) -> datetime:
    if not isinstance(value, str) or not UTC_TIMESTAMP.fullmatch(value):
        raise ValueError(f"{field} must be a normalized RFC 3339 UTC timestamp ending in Z")
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise ValueError(f"{field} is not a valid timestamp") from exc
    if parsed.utcoffset() != timezone.utc.utcoffset(parsed):
        raise ValueError(f"{field} must be UTC")
    return parsed


def validate_payload(payload: Any) -> None:
    expected = {
        "schema", "promotion_id", "sequence", "target", "repository",
        "release_id", "digests", "trust_epoch", "issued_at_utc",
        "expires_at_utc", "previous_envelope_sha256", "key_id", "algorithm",
    }
    if not isinstance(payload, dict) or set(payload) != expected:
        raise ValueError("promotion payload has missing or unrecognized fields")
    if payload["schema"] != SCHEMA:
        raise ValueError("unsupported promotion envelope schema")
    try:
        parsed_id = uuid.UUID(payload["promotion_id"])
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError("promotion_id must be a UUIDv4") from exc
    if parsed_id.version != 4 or str(parsed_id) != payload["promotion_id"]:
        raise ValueError("promotion_id must be a canonical lowercase UUIDv4")
    if type(payload["sequence"]) is not int or payload["sequence"] < 1:
        raise ValueError("promotion sequence must be a positive integer")
    if type(payload["trust_epoch"]) is not int or payload["trust_epoch"] < 1:
        raise ValueError("trust_epoch must be a positive integer")
    target = payload["target"]
    if not isinstance(target, dict) or set(target) != {"environment", "os", "architecture"}:
        raise ValueError("promotion target is incomplete or has unknown fields")
    if any(not isinstance(v, str) or not v or v.strip() != v for v in target.values()):
        raise ValueError("promotion target values must be non-empty canonical strings")
    repository = payload["repository"]
    if not isinstance(repository, dict) or set(repository) != {"repository_id", "repository", "source_commit"}:
        raise ValueError("promotion repository identity is malformed")
    if repository["repository_id"] != "1514120608" or repository["repository"] != "chester673/Rava-Trading-Lab":
        raise ValueError("promotion repository identity mismatch")
    if not isinstance(repository["source_commit"], str) or not COMMIT.fullmatch(repository["source_commit"]):
        raise ValueError("promotion source_commit must be a full lowercase Git object ID")
    if not isinstance(payload["release_id"], str) or not payload["release_id"]:
        raise ValueError("release_id must be non-empty")
    digest_names = {
        "manifest_sha256", "bundle_sha256", "verification_report_sha256",
        "verifier_sha256", "verification_policy_sha256", "trust_policy_sha256",
    }
    digests = payload["digests"]
    if not isinstance(digests, dict) or set(digests) != digest_names:
        raise ValueError("promotion digest set is incomplete or has unknown fields")
    for name, value in digests.items():
        if not isinstance(value, str) or not HEX64.fullmatch(value):
            raise ValueError(f"{name} must be a lowercase SHA-256 digest")
    previous = payload["previous_envelope_sha256"]
    if previous is not None and (not isinstance(previous, str) or not HEX64.fullmatch(previous)):
        raise ValueError("previous_envelope_sha256 must be null or a lowercase SHA-256 digest")
    if not isinstance(payload["key_id"], str) or not payload["key_id"] or payload["key_id"].strip() != payload["key_id"]:
        raise ValueError("key_id must be a non-empty canonical string")
    if payload["algorithm"] != "Ed25519":
        raise ValueError("only Ed25519 is accepted")
    issued = _timestamp(payload["issued_at_utc"], "issued_at_utc")
    expires = _timestamp(payload["expires_at_utc"], "expires_at_utc")
    if expires <= issued:
        raise ValueError("expires_at_utc must be later than issued_at_utc")


def signing_bytes(payload: dict[str, Any]) -> bytes:
    validate_payload(payload)
    return DOMAIN + canonicalize(payload)


def payload_digest(payload: dict[str, Any]) -> str:
    return sha256_hex(canonicalize(payload))


def envelope_digest(payload: dict[str, Any], signature: bytes) -> str:
    if not isinstance(signature, bytes) or len(signature) != 64:
        raise ValueError("Ed25519 signature must be exactly 64 bytes")
    return sha256_hex(DOMAIN + canonicalize(payload) + signature)


def sign_payload(payload: dict[str, Any], private_key_pem: bytes, password: bytes | None = None) -> bytes:
    validate_payload(payload)
    key = serialization.load_pem_private_key(private_key_pem, password=password)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("promotion signing key must be Ed25519")
    return key.sign(DOMAIN + canonicalize(payload))


def verify_signature(payload: dict[str, Any], signature: bytes, public_key_pem: bytes) -> str:
    validate_payload(payload)
    if not isinstance(signature, bytes) or len(signature) != 64:
        raise ValueError("Ed25519 signature must be exactly 64 bytes")
    key = serialization.load_pem_public_key(public_key_pem)
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("promotion verification key must be Ed25519")
    try:
        key.verify(signature, DOMAIN + canonicalize(payload))
    except InvalidSignature as exc:
        raise ValueError("promotion envelope signature verification failed") from exc
    return envelope_digest(payload, signature)


def load_public_key(path: Path) -> bytes:
    key = serialization.load_pem_public_key(path.read_bytes())
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("trust policy key must be Ed25519")
    return key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
