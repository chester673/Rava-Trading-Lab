"""Externally signed anti-rollback checkpoints for Promotion Journal state."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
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
    signature: bytes = field(repr=False)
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


def _verified_payload(verified_checkpoint: VerifiedCheckpoint) -> dict[str, Any]:
    """Revalidate the complete immutable verification evidence at each use."""
    if not isinstance(verified_checkpoint, VerifiedCheckpoint):
        raise CheckpointError("checkpoint must be verified against an external Trust Anchor first")
    payload = verified_checkpoint.document
    _validate(payload)
    signature = verified_checkpoint.signature
    if not isinstance(signature, bytes) or len(signature) != 64:
        raise CheckpointError("verified checkpoint signature evidence is invalid")
    canonical_payload = canonicalize(payload)
    if verified_checkpoint.payload_sha256 != sha256_hex(canonical_payload):
        raise CheckpointError("verified checkpoint payload was modified after signature verification")
    expected_digest = sha256_hex(DOMAIN + canonical_payload + signature)
    if (
        not isinstance(verified_checkpoint.digest, str)
        or not HEX64.fullmatch(verified_checkpoint.digest)
        or verified_checkpoint.digest != expected_digest
    ):
        raise CheckpointError("verified checkpoint record digest was modified after signature verification")
    return payload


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
        raise CheckpointError("cannot checkpoint a target without a confirmed active release")
    current_operation = journal.operation_at(target_key, head["last_sequence"])
    if current_operation is None or current_operation["state"] not in {"ACTIVE", "ROLLBACK_COMPLETED"}:
        raise CheckpointError("checkpoint can advance only from a completed activation or rollback")
    if current_operation["envelope_digest"] != head["last_envelope_digest"]:
        raise CheckpointError("journal head digest does not match its latest operation")
    if current_operation["state"] == "ACTIVE" and current_operation["release_id"] != head["active_release_id"]:
        raise CheckpointError("active journal head does not match the completed promotion")
    if not journal.verify_event_chain():
        raise CheckpointError("cannot checkpoint an invalid Promotion Journal event chain")
    last_event = journal.last_event_digest_for_target(target_key)
    expected_event = journal.event_digest_for(current_operation["promotion_id"], current_operation["state"])
    if last_event is None or last_event != expected_event:
        raise CheckpointError("latest target event does not match the completed promotion state")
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


def verify_checkpoint_signature(
    payload: dict[str, Any],
    signature: bytes,
    anchor_public_key_pem: bytes,
    *,
    expected_target_key: str,
    minimum_trust_epoch: int,
) -> VerifiedCheckpoint:
    """Verify checkpoint schema, target, trust epoch, signature and record digest.

    Freshness is deliberately separate so a transparency envelope can first
    prove inclusion and advance its durable log pin before applying freshness.
    """
    _validate(payload)
    if payload["target_key"] != expected_target_key:
        raise CheckpointError("checkpoint target does not match the local deployment")
    if type(minimum_trust_epoch) is not int or minimum_trust_epoch < 1:
        raise CheckpointError("minimum trust epoch is invalid")
    if payload["trust_epoch"] < minimum_trust_epoch:
        raise CheckpointError("checkpoint trust epoch rollback detected")
    if not isinstance(signature, bytes) or len(signature) != 64:
        raise CheckpointError("checkpoint signature must be exactly 64 bytes")
    try:
        key = serialization.load_pem_public_key(anchor_public_key_pem)
    except (TypeError, ValueError, UnsupportedAlgorithm) as exc:
        raise CheckpointError("checkpoint Trust Anchor public key is malformed or unsupported") from exc
    if not isinstance(key, Ed25519PublicKey):
        raise CheckpointError("checkpoint Trust Anchor must be Ed25519")
    try:
        key.verify(signature, DOMAIN + canonicalize(payload))
    except InvalidSignature as exc:
        raise CheckpointError("checkpoint signature verification failed") from exc
    digest = sha256_hex(DOMAIN + canonicalize(payload) + signature)
    return VerifiedCheckpoint(
        document=payload,
        signature=signature,
        digest=digest,
        payload_sha256=sha256_hex(canonicalize(payload)),
        _verification_token=_VERIFIED_CHECKPOINT_TOKEN,
    )


def validate_checkpoint_freshness(
    verified_checkpoint: VerifiedCheckpoint,
    *,
    now_utc: datetime,
    maximum_age_seconds: int = 86_400,
    allowed_clock_skew_seconds: int = 60,
) -> None:
    """Apply time policy to a checkpoint whose signature has already been verified."""
    payload = _verified_payload(verified_checkpoint)
    if (
        type(maximum_age_seconds) is not int
        or maximum_age_seconds < 1
        or type(allowed_clock_skew_seconds) is not int
        or allowed_clock_skew_seconds < 0
    ):
        raise CheckpointError("checkpoint freshness policy is invalid")
    if not isinstance(now_utc, datetime) or now_utc.tzinfo is None or now_utc.utcoffset() is None:
        raise CheckpointError("checkpoint verification requires a timezone-aware clock")
    issued = datetime.fromisoformat(payload["issued_at_utc"][:-1] + "+00:00")
    now = now_utc.astimezone(timezone.utc)
    if issued > now + timedelta(seconds=allowed_clock_skew_seconds):
        raise CheckpointError("checkpoint timestamp is too far in the future")
    if now - issued > timedelta(seconds=maximum_age_seconds):
        raise CheckpointError("checkpoint is stale")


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
    verified = verify_checkpoint_signature(
        payload,
        signature,
        anchor_public_key_pem,
        expected_target_key=expected_target_key,
        minimum_trust_epoch=minimum_trust_epoch,
    )
    validate_checkpoint_freshness(
        verified,
        now_utc=now_utc,
        maximum_age_seconds=maximum_age_seconds,
        allowed_clock_skew_seconds=allowed_clock_skew_seconds,
    )
    return verified


def reconcile_checkpoint(journal: PromotionJournal, verified_checkpoint: VerifiedCheckpoint) -> None:
    """Require exact agreement with the externally anchored target head."""
    payload = _verified_payload(verified_checkpoint)
    head = journal.head(payload["target_key"])
    if head is None:
        raise CheckpointError("local Promotion Journal is older than the external checkpoint")
    if not journal.verify_event_chain():
        raise CheckpointError("local Promotion Journal event chain is invalid")

    anchored_operation = journal.operation_at(payload["target_key"], payload["sequence"])
    if (
        anchored_operation is None
        or anchored_operation["envelope_digest"] != payload["last_envelope_digest"]
        or anchored_operation["state"] not in {"ACTIVE", "ROLLBACK_COMPLETED"}
    ):
        raise CheckpointError("checkpoint does not identify a completed local promotion")
    anchored_active_event = journal.event_digest_for(anchored_operation["promotion_id"], "ACTIVE")
    if anchored_operation["state"] == "ACTIVE":
        if anchored_operation["release_id"] != payload["active_release_id"]:
            raise CheckpointError("checkpoint active release differs from the anchored promotion")
        if anchored_active_event != payload["last_event_digest"]:
            raise CheckpointError("checkpoint active event does not match the anchored promotion")
    else:
        # A rolled-back promotion consumes its sequence but preserves the previous
        # active release. Its final event is the rollback completion event.
        rollback_event = journal.event_digest_for(anchored_operation["promotion_id"], "ROLLBACK_COMPLETED")
        if rollback_event != payload["last_event_digest"]:
            raise CheckpointError("checkpoint rollback event does not match the anchored promotion")
        activation_requests = [
            event["payload"].get("details", {})
            for event in journal.event_history(anchored_operation["promotion_id"])
            if event["event_type"] == "ACTIVATION_REQUESTED"
        ]
        if (
            len(activation_requests) != 1
            or activation_requests[0].get("expected_previous_release_id") != payload["active_release_id"]
        ):
            raise CheckpointError("checkpoint does not identify the preserved previous release")

    if head["last_sequence"] == payload["sequence"]:
        local_event = journal.last_event_digest_for_target(payload["target_key"])
        if (
            head["last_envelope_digest"] != payload["last_envelope_digest"]
            or head["active_release_id"] != payload["active_release_id"]
            or local_event != payload["last_event_digest"]
        ):
            raise CheckpointError("local Promotion Journal differs from the external anti-rollback checkpoint")
        return

    # Permit exactly one locally accepted successor beyond the externally anchored
    # active/rolled-back state. This is the crash-recovery window: it may be pending
    # installation or activation, but it must not have become active yet.
    if head["last_sequence"] != payload["sequence"] + 1:
        raise CheckpointError("local Promotion Journal is more than one promotion ahead of its checkpoint")
    pending = journal.operation_at(payload["target_key"], head["last_sequence"])
    if (
        pending is None
        or pending["envelope_digest"] != head["last_envelope_digest"]
        or head["active_release_id"] != payload["active_release_id"]
        or pending["state"] not in {
            "ACCEPTED", "STAGING_CREATED", "ARTIFACTS_VERIFIED",
            "FILES_INSTALLED", "RUNTIME_VALIDATED", "ACTIVATION_REQUESTED",
            "ACTIVATING", "ACTIVATION_FAILED", "ROLLBACK_COMPLETED", "RECOVERY_REQUIRED",
        }
    ):
        raise CheckpointError("local successor is not a single recoverable promotion beyond the checkpoint")

def require_checkpoint_allows_promotion(
    journal: PromotionJournal,
    verified_checkpoint: VerifiedCheckpoint,
    promotion_id: str,
) -> None:
    """Do not accept a new promotion while a different successor is uncheckpointed."""
    payload = _verified_payload(verified_checkpoint)
    if not isinstance(promotion_id, str) or not promotion_id:
        raise CheckpointError("promotion ID is invalid")
    head = journal.head(payload["target_key"])
    if head is None:
        raise CheckpointError("local Promotion Journal is older than the external checkpoint")
    if head["last_sequence"] == payload["sequence"]:
        return
    if head["last_sequence"] != payload["sequence"] + 1:
        raise CheckpointError("local Promotion Journal is more than one promotion ahead of its checkpoint")
    successor = journal.operation_at(payload["target_key"], head["last_sequence"])
    if successor is None or successor["promotion_id"] != promotion_id:
        raise CheckpointError(
            "external checkpoint must be refreshed before accepting a different promotion"
        )
