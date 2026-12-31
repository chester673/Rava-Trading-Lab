"""Externally signed anti-rollback checkpoints for Promotion Journal state."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from scripts.release.canonical_json import canonicalize, sha256_hex
from scripts.release.journal import PromotionJournal

SCHEMA = "rava.promotion-checkpoint/v1"
DOMAIN = b"RAVA-PROMOTION-CHECKPOINT-V1\x00"
HEX64 = re.compile(r"^[0-9a-f]{64}$")


_VERIFIED_CHECKPOINT_TOKEN = object()


@dataclass(frozen=True)
class VerifiedCheckpoint:
    document: dict[str, Any]
    digest: str
    payload_sha256: str
    _verification_token: object = field(repr=False, compare=False)

    def __post_init__(self) -> None:
        if self._verification_token is not _VERIFIED_CHECKPOINT_TOKEN:
            raise CheckpointError("VerifiedCheckpoint instances must come from verify_checkpoint")


class CheckpointError(ValueError):
    """The external anti-rollback checkpoint is invalid or inconsistent."""


def _validate(payload: Any) -> None:
    expected = {
        "schema", "target_key", "sequence", "last_envelope_digest",
        "active_release_id", "last_event_digest", "trust_epoch", "issued_at_utc",
    }
    if not isinstance(payload, dict) or set(payload) != expected:
        raise CheckpointError("checkpoint payload has missing or unknown fields")
    if payload["schema"] != SCHEMA:
        raise CheckpointError("unsupported checkpoint schema")
    if not isinstance(payload["target_key"], str) or not HEX64.fullmatch(payload["target_key"]):
        raise CheckpointError("checkpoint target key is invalid")
    if type(payload["sequence"]) is not int or payload["sequence"] < 1:
        raise CheckpointError("checkpoint sequence must be a positive integer")
    if type(payload["trust_epoch"]) is not int or payload["trust_epoch"] < 1:
        raise CheckpointError("checkpoint trust epoch must be a positive integer")
    for field in ("last_envelope_digest", "last_event_digest"):
        if not isinstance(payload[field], str) or not HEX64.fullmatch(payload[field]):
            raise CheckpointError(f"checkpoint {field} is invalid")
    if not isinstance(payload["active_release_id"], str) or not payload["active_release_id"]:
        raise CheckpointError("checkpoint requires an active release")
    issued = payload["issued_at_utc"]
    if not isinstance(issued, str) or not issued.endswith("Z"):
        raise CheckpointError("checkpoint timestamp must be UTC RFC 3339")
    try:
        datetime.fromisoformat(issued[:-1] + "+00:00")
    except ValueError as exc:
        raise CheckpointError("checkpoint timestamp is malformed") from exc


def create_checkpoint(
    journal: PromotionJournal,
    target_key: str,
    *,
    trust_epoch: int,
    issued_at_utc: str,
    private_key_pem: bytes,
) -> tuple[dict[str, Any], bytes]:
    head = journal.head(target_key)
    if head is None or head["active_release_id"] is None:
        raise CheckpointError("cannot checkpoint a target without an active release")
    last_event = journal.last_event_digest_for_target(target_key)
    if last_event is None:
        raise CheckpointError("target has no journal event evidence")
    payload = {
        "schema": SCHEMA,
        "target_key": target_key,
        "sequence": head["last_sequence"],
        "last_envelope_digest": head["last_envelope_digest"],
        "active_release_id": head["active_release_id"],
        "last_event_digest": last_event,
        "trust_epoch": trust_epoch,
        "issued_at_utc": issued_at_utc,
    }
    _validate(payload)
    key = serialization.load_pem_private_key(private_key_pem, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise CheckpointError("checkpoint signing key must be Ed25519")
    signature = key.sign(DOMAIN + canonicalize(payload))
    return payload, signature


def verify_checkpoint(
    payload: dict[str, Any],
    signature: bytes,
    anchor_public_key_pem: bytes,
    *,
    expected_target_key: str,
    minimum_trust_epoch: int,
    now_utc: datetime,
    maximum_age_seconds: int = 86_400,
    allowed_clock_skew_seconds: int = 60,
) -> VerifiedCheckpoint:
    _validate(payload)
    if payload["target_key"] != expected_target_key:
        raise CheckpointError("checkpoint target does not match the local deployment")
    if payload["trust_epoch"] < minimum_trust_epoch:
        raise CheckpointError("checkpoint trust epoch rollback detected")
    if (
        type(maximum_age_seconds) is not int
        or maximum_age_seconds < 1
        or type(allowed_clock_skew_seconds) is not int
        or allowed_clock_skew_seconds < 0
    ):
        raise CheckpointError("checkpoint freshness policy is invalid")
    if now_utc.tzinfo is None or now_utc.utcoffset() is None:
        raise CheckpointError("checkpoint verification requires a timezone-aware clock")
    issued = datetime.fromisoformat(payload["issued_at_utc"][:-1] + "+00:00")
    now = now_utc.astimezone(timezone.utc)
    if issued > now + timedelta(seconds=allowed_clock_skew_seconds):
        raise CheckpointError("checkpoint timestamp is too far in the future")
    if now - issued > timedelta(seconds=maximum_age_seconds):
        raise CheckpointError("checkpoint is stale")
    if not isinstance(signature, bytes) or len(signature) != 64:
        raise CheckpointError("checkpoint signature must be exactly 64 bytes")
    key = serialization.load_pem_public_key(anchor_public_key_pem)
    if not isinstance(key, Ed25519PublicKey):
        raise CheckpointError("checkpoint Trust Anchor must be Ed25519")
    try:
        key.verify(signature, DOMAIN + canonicalize(payload))
    except InvalidSignature as exc:
        raise CheckpointError("checkpoint signature verification failed") from exc
    digest = sha256_hex(DOMAIN + canonicalize(payload) + signature)
    return VerifiedCheckpoint(
        document=payload,
        digest=digest,
        payload_sha256=sha256_hex(canonicalize(payload)),
        _verification_token=_VERIFIED_CHECKPOINT_TOKEN,
    )


def reconcile_checkpoint(journal: PromotionJournal, verified_checkpoint: VerifiedCheckpoint) -> None:
    """Require exact agreement with the externally anchored target head."""
    if not isinstance(verified_checkpoint, VerifiedCheckpoint):
        raise CheckpointError("checkpoint must be verified against an external Trust Anchor first")
    payload = verified_checkpoint.document
    _validate(payload)
    if verified_checkpoint.payload_sha256 != sha256_hex(canonicalize(payload)):
        raise CheckpointError("verified checkpoint payload was modified after signature verification")
    head = journal.head(payload["target_key"])
    if head is None:
        raise CheckpointError("local Promotion Journal is older than the external checkpoint")
    local_event = journal.last_event_digest_for_target(payload["target_key"])
    expected = (
        head["last_sequence"],
        head["last_envelope_digest"],
        head["active_release_id"],
        local_event,
    )
    checkpoint = (
        payload["sequence"],
        payload["last_envelope_digest"],
        payload["active_release_id"],
        payload["last_event_digest"],
    )
    if expected != checkpoint:
        raise CheckpointError("local Promotion Journal differs from the external anti-rollback checkpoint")
