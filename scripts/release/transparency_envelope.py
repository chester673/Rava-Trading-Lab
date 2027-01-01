"""Strict proof-envelope parsing and ordered transparency verification."""
from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from scripts.release.canonical_json import parse_json_bytes
from scripts.release.checkpoint import (
    CheckpointError,
    VerifiedCheckpoint,
    reconcile_checkpoint,
    require_checkpoint_allows_promotion,
    validate_checkpoint_freshness,
    verify_checkpoint_signature,
)
from scripts.release.transparency import (
    TransparencyError,
    VerifiedTreeHead,
    checkpoint_record_leaf_hash,
    verify_inclusion_proof,
    verify_signed_tree_head,
)
from scripts.release.transparency_pin import (
    TransparencyPin,
    TransparencyPinError,
    TransparencyPinStore,
)

_ENVELOPE_SCHEMA = "rava.transparency-proof-envelope/v1"
_MAX_ENVELOPE_BYTES = 262_144
_MAX_PROOF_NODES = 64
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_VERIFIED_ENVELOPE_TOKEN = object()


class TransparencyEnvelopeError(ValueError):
    """A transparency proof envelope is malformed or fails verification."""


@dataclass(frozen=True)
class VerifiedTransparencyEnvelope:
    """Opaque result produced only after proof, pin and freshness verification."""

    checkpoint: VerifiedCheckpoint = field(repr=False)
    tree_head: VerifiedTreeHead = field(repr=False)
    pin: TransparencyPin
    pin_store: TransparencyPinStore = field(repr=False, compare=False)
    leaf_index: int
    _token: object = field(repr=False, compare=False)

    def __post_init__(self) -> None:
        if self._token is not _VERIFIED_ENVELOPE_TOKEN:
            raise TransparencyEnvelopeError(
                "verified transparency envelope must come from verify_transparency_envelope"
            )


def _decode_signature(value: Any, field_name: str) -> bytes:
    if not isinstance(value, str) or len(value) > 128:
        raise TransparencyEnvelopeError(f"{field_name} must be canonical base64")
    try:
        decoded = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise TransparencyEnvelopeError(f"{field_name} must be canonical base64") from exc
    if len(decoded) != 64 or base64.b64encode(decoded).decode("ascii") != value:
        raise TransparencyEnvelopeError(f"{field_name} must encode exactly 64 canonical bytes")
    return decoded


def _decode_proof(value: Any, field_name: str) -> tuple[bytes, ...]:
    if not isinstance(value, list) or len(value) > _MAX_PROOF_NODES:
        raise TransparencyEnvelopeError(f"{field_name} must be a bounded array of SHA-256 hashes")
    decoded: list[bytes] = []
    for item in value:
        if not isinstance(item, str) or not _HEX64.fullmatch(item):
            raise TransparencyEnvelopeError(f"{field_name} contains a malformed SHA-256 hash")
        decoded.append(bytes.fromhex(item))
    return tuple(decoded)


def verify_transparency_envelope(
    envelope_bytes: bytes,
    *,
    checkpoint_anchor_public_key_pem: bytes,
    expected_target_key: str,
    minimum_trust_epoch: int,
    log_public_key_pem: bytes,
    expected_log_id: str,
    pin_store: TransparencyPinStore,
    now_utc: datetime,
    checkpoint_maximum_age_seconds: int = 86_400,
    tree_head_maximum_age_seconds: int = 86_400,
    allowed_clock_skew_seconds: int = 60,
    maximum_envelope_bytes: int = _MAX_ENVELOPE_BYTES,
) -> VerifiedTransparencyEnvelope:
    """Verify a bounded envelope, advance the durable pin, then apply checkpoint freshness.

    The pin store must already be bootstrapped from an independently authenticated
    tree head. A stale checkpoint may still advance a valid transparency pin; it
    cannot proceed to Journal reconciliation or promotion.
    """
    if not isinstance(pin_store, TransparencyPinStore):
        raise TransparencyEnvelopeError("a configured durable transparency pin store is required")
    if type(maximum_envelope_bytes) is not int or not 1 <= maximum_envelope_bytes <= _MAX_ENVELOPE_BYTES:
        raise TransparencyEnvelopeError("transparency envelope size policy is invalid")
    if type(checkpoint_maximum_age_seconds) is not int or checkpoint_maximum_age_seconds < 1:
        raise TransparencyEnvelopeError("checkpoint freshness policy is invalid")
    if type(allowed_clock_skew_seconds) is not int or allowed_clock_skew_seconds < 0:
        raise TransparencyEnvelopeError("checkpoint clock-skew policy is invalid")
    if not isinstance(now_utc, datetime) or now_utc.tzinfo is None or now_utc.utcoffset() is None:
        raise TransparencyEnvelopeError("transparency verification requires a timezone-aware clock")
    try:
        envelope = parse_json_bytes(envelope_bytes, max_bytes=maximum_envelope_bytes)
    except (TypeError, ValueError) as exc:
        raise TransparencyEnvelopeError("transparency proof envelope is invalid JSON") from exc

    expected_fields = {
        "schema", "checkpoint", "tree_head", "leaf_index",
        "inclusion_proof", "consistency_proof",
    }
    if not isinstance(envelope, dict) or set(envelope) != expected_fields:
        raise TransparencyEnvelopeError("transparency proof envelope has missing or unknown fields")
    if envelope["schema"] != _ENVELOPE_SCHEMA:
        raise TransparencyEnvelopeError("unsupported transparency proof-envelope schema")
    checkpoint_doc = envelope["checkpoint"]
    tree_head_doc = envelope["tree_head"]
    if (
        not isinstance(checkpoint_doc, dict)
        or set(checkpoint_doc) != {"payload", "signature_base64"}
        or not isinstance(checkpoint_doc["payload"], dict)
    ):
        raise TransparencyEnvelopeError("checkpoint record in proof envelope is malformed")
    if (
        not isinstance(tree_head_doc, dict)
        or set(tree_head_doc) != {"document", "signature_base64"}
        or not isinstance(tree_head_doc["document"], dict)
    ):
        raise TransparencyEnvelopeError("signed tree head in proof envelope is malformed")
    leaf_index = envelope["leaf_index"]
    if type(leaf_index) is not int or leaf_index < 0:
        raise TransparencyEnvelopeError("transparency leaf index must be a non-negative integer")

    checkpoint_signature = _decode_signature(
        checkpoint_doc["signature_base64"], "checkpoint signature"
    )
    tree_head_signature = _decode_signature(
        tree_head_doc["signature_base64"], "tree-head signature"
    )
    inclusion_proof = _decode_proof(envelope["inclusion_proof"], "inclusion proof")
    consistency_proof = _decode_proof(envelope["consistency_proof"], "consistency proof")

    try:
        verified_checkpoint = verify_checkpoint_signature(
            checkpoint_doc["payload"],
            checkpoint_signature,
            checkpoint_anchor_public_key_pem,
            expected_target_key=expected_target_key,
            minimum_trust_epoch=minimum_trust_epoch,
        )
        verified_tree_head = verify_signed_tree_head(
            tree_head_doc["document"],
            tree_head_signature,
            log_public_key_pem,
            expected_log_id=expected_log_id,
            now_utc=now_utc,
            maximum_age_seconds=tree_head_maximum_age_seconds,
            allowed_clock_skew_seconds=allowed_clock_skew_seconds,
        )
        if leaf_index >= verified_tree_head.tree_size:
            raise TransparencyEnvelopeError("transparency leaf index is outside the signed tree")
        leaf_hash = checkpoint_record_leaf_hash(
            payload=verified_checkpoint.document,
            signature=verified_checkpoint.signature,
            target_key=expected_target_key,
            record_digest=verified_checkpoint.digest,
        )
        if not verify_inclusion_proof(
            leaf_hash=leaf_hash,
            leaf_index=leaf_index,
            tree_size=verified_tree_head.tree_size,
            proof=inclusion_proof,
            expected_root=verified_tree_head.root_hash,
        ):
            raise TransparencyEnvelopeError("checkpoint inclusion proof is invalid")
        pin = pin_store.advance(verified_tree_head, consistency_proof)
        validate_checkpoint_freshness(
            verified_checkpoint,
            now_utc=now_utc,
            maximum_age_seconds=checkpoint_maximum_age_seconds,
            allowed_clock_skew_seconds=allowed_clock_skew_seconds,
        )
    except TransparencyEnvelopeError:
        raise
    except (CheckpointError, TransparencyError, TransparencyPinError, TypeError, ValueError) as exc:
        raise TransparencyEnvelopeError(str(exc)) from exc

    return VerifiedTransparencyEnvelope(
        checkpoint=verified_checkpoint,
        tree_head=verified_tree_head,
        pin=pin,
        pin_store=pin_store,
        leaf_index=leaf_index,
        _token=_VERIFIED_ENVELOPE_TOKEN,
    )


def reconcile_transparency_checkpoint(
    journal: Any,
    verified_envelope: VerifiedTransparencyEnvelope,
    *,
    now_utc: datetime,
    maximum_age_seconds: int = 86_400,
    allowed_clock_skew_seconds: int = 60,
) -> None:
    """Apply freshness and Journal reconciliation only to opaque verified evidence."""
    if not isinstance(verified_envelope, VerifiedTransparencyEnvelope):
        raise TransparencyEnvelopeError("a verified transparency envelope is required")
    def _reconcile_under_pin_lock() -> None:
        validate_checkpoint_freshness(
            verified_envelope.checkpoint,
            now_utc=now_utc,
            maximum_age_seconds=maximum_age_seconds,
            allowed_clock_skew_seconds=allowed_clock_skew_seconds,
        )
        reconcile_checkpoint(journal, verified_envelope.checkpoint)

    try:
        verified_envelope.pin_store.run_if_current(
            verified_envelope.pin, _reconcile_under_pin_lock
        )
    except TransparencyPinError as exc:
        if "pin changed" in str(exc):
            raise TransparencyEnvelopeError("verified transparency envelope is no longer bound to the current durable pin") from exc
        raise TransparencyEnvelopeError("transparency pin could not be locked") from exc


def require_transparency_checkpoint_allows_promotion(
    journal: Any,
    verified_envelope: VerifiedTransparencyEnvelope,
    promotion_id: str,
    *,
    now_utc: datetime,
    maximum_age_seconds: int = 86_400,
    allowed_clock_skew_seconds: int = 60,
) -> None:
    """Gate promotion using the same verified, fresh transparency checkpoint."""
    if not isinstance(verified_envelope, VerifiedTransparencyEnvelope):
        raise TransparencyEnvelopeError("a verified transparency envelope is required")
    def _promotion_gate_under_pin_lock() -> None:
        validate_checkpoint_freshness(
            verified_envelope.checkpoint,
            now_utc=now_utc,
            maximum_age_seconds=maximum_age_seconds,
            allowed_clock_skew_seconds=allowed_clock_skew_seconds,
        )
        require_checkpoint_allows_promotion(
            journal, verified_envelope.checkpoint, promotion_id
        )

    try:
        verified_envelope.pin_store.run_if_current(
            verified_envelope.pin, _promotion_gate_under_pin_lock
        )
    except TransparencyPinError as exc:
        if "pin changed" in str(exc):
            raise TransparencyEnvelopeError("verified transparency envelope is no longer bound to the current durable pin") from exc
        raise TransparencyEnvelopeError("transparency pin could not be locked") from exc


def accept_transparency_promotion(
    journal: Any,
    verified_envelope: VerifiedTransparencyEnvelope,
    payload: dict[str, Any],
    promotion_envelope_digest: str,
    *,
    now_utc: datetime,
    maximum_age_seconds: int = 86_400,
    allowed_clock_skew_seconds: int = 60,
) -> str:
    """Reconcile, gate and accept one promotion under a single current-pin lock.

    The pin lock is acquired before any Journal operation. The callback is
    intentionally short: it performs only freshness, reconciliation, the
    promotion gate and the Journal's idempotent acceptance transaction.
    """
    if not isinstance(verified_envelope, VerifiedTransparencyEnvelope):
        raise TransparencyEnvelopeError("a verified transparency envelope is required")
    try:
        expected_target_key = journal.target_key(payload)
        if verified_envelope.checkpoint.document.get("target_key") != expected_target_key:
            raise TransparencyEnvelopeError(
                "verified transparency checkpoint does not match the promotion target"
            )

        def _accept_under_pin_lock() -> str:
            validate_checkpoint_freshness(
                verified_envelope.checkpoint,
                now_utc=now_utc,
                maximum_age_seconds=maximum_age_seconds,
                allowed_clock_skew_seconds=allowed_clock_skew_seconds,
            )
            reconcile_checkpoint(journal, verified_envelope.checkpoint)
            require_checkpoint_allows_promotion(
                journal, verified_envelope.checkpoint, payload["promotion_id"]
            )
            result = journal.accept(payload, promotion_envelope_digest)
            if journal.operation(payload["promotion_id"]) is None:
                raise TransparencyEnvelopeError(
                    "accepted promotion is missing from the local journal"
                )
            return result

        return verified_envelope.pin_store.run_if_current(
            verified_envelope.pin, _accept_under_pin_lock
        )
    except TransparencyPinError as exc:
        if "pin changed" in str(exc):
            raise TransparencyEnvelopeError(
                "verified transparency envelope is no longer bound to the current durable pin"
            ) from exc
        raise TransparencyEnvelopeError(
            "transparency pin could not be locked for promotion acceptance"
        ) from exc
