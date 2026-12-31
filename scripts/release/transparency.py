"""RFC 6962 Merkle proofs and signed transparency tree-head primitives."""
from __future__ import annotations

import base64
import hashlib
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from scripts.release.canonical_json import canonicalize, sha256_hex
from scripts.release.checkpoint import DOMAIN as CHECKPOINT_DOMAIN


_HASH_SIZE = hashlib.sha256().digest_size
_MAX_PROOF_NODES = 64
_TREE_HEAD_SCHEMA = "rava.transparency-tree-head/v1"
_TREE_HEAD_DOMAIN = b"RAVA-TRANSPARENCY-TREE-HEAD-V1\x00"
_LEAF_SCHEMA = "rava.transparency-checkpoint-leaf/v1"
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_TREE_HEAD_TOKEN = object()


class TransparencyError(ValueError):
    """Malformed or unauthenticated transparency evidence."""


@dataclass(frozen=True)
class VerifiedTreeHead:
    """Opaque evidence returned only after successful signed tree-head validation."""

    log_id: str
    log_key_sha256: str
    tree_size: int
    root_hash: bytes
    sth_timestamp_utc: str
    statement_sha256: str
    _token: object = field(repr=False, compare=False)

    def __post_init__(self) -> None:
        if self._token is not _TREE_HEAD_TOKEN:
            raise TransparencyError("VerifiedTreeHead must come from verify_signed_tree_head")
        if not isinstance(self.log_key_sha256, str) or not _HEX64.fullmatch(self.log_key_sha256):
            raise TransparencyError("verified tree head has an invalid log-key fingerprint")


def merkle_leaf_hash(leaf: bytes) -> bytes:
    """Hash a raw, canonically encoded leaf using RFC 6962 domain separation."""
    if not isinstance(leaf, bytes):
        raise TypeError("Merkle leaf must be bytes")
    return hashlib.sha256(b"\x00" + leaf).digest()


def merkle_node_hash(left: bytes, right: bytes) -> bytes:
    """Hash two 32-byte child hashes using RFC 6962 node domain separation."""
    if not _valid_hash(left) or not _valid_hash(right):
        raise ValueError("Merkle child hashes must each be exactly 32 bytes")
    return hashlib.sha256(b"\x01" + left + right).digest()


def _valid_hash(value: object) -> bool:
    return isinstance(value, bytes) and len(value) == _HASH_SIZE


def _valid_proof(proof: object) -> bool:
    return (
        isinstance(proof, (tuple, list))
        and len(proof) <= _MAX_PROOF_NODES
        and all(_valid_hash(item) for item in proof)
    )


def verify_inclusion_proof(
    *,
    leaf_hash: bytes,
    leaf_index: int,
    tree_size: int,
    proof: Sequence[bytes],
    expected_root: bytes,
) -> bool:
    """Verify an inclusion path for a leaf in the stated RFC 6962 tree."""
    if (
        not _valid_hash(leaf_hash)
        or not _valid_hash(expected_root)
        or type(leaf_index) is not int
        or type(tree_size) is not int
        or tree_size < 1
        or leaf_index < 0
        or leaf_index >= tree_size
        or not _valid_proof(proof)
    ):
        return False

    fn = leaf_index
    sn = tree_size - 1
    calculated = leaf_hash
    for sibling in proof:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            calculated = merkle_node_hash(sibling, calculated)
            while fn != 0 and (fn & 1) == 0:
                fn >>= 1
                sn >>= 1
        else:
            calculated = merkle_node_hash(calculated, sibling)
        fn >>= 1
        sn >>= 1

    return sn == 0 and calculated == expected_root


def verify_consistency_proof(
    *,
    old_tree_size: int,
    new_tree_size: int,
    old_root: bytes,
    new_root: bytes,
    proof: Sequence[bytes],
) -> bool:
    """Verify that the old tree is an unchanged prefix of the new tree.

    A zero-sized bootstrap tree is deliberately not accepted: bootstrap requires
    a separately authenticated initial pin. Equal-size heads require identical
    roots and an empty proof.
    """
    if (
        type(old_tree_size) is not int
        or type(new_tree_size) is not int
        or old_tree_size < 1
        or new_tree_size < old_tree_size
        or not _valid_hash(old_root)
        or not _valid_hash(new_root)
        or not _valid_proof(proof)
    ):
        return False

    if old_tree_size == new_tree_size:
        return len(proof) == 0 and old_root == new_root

    fn = old_tree_size - 1
    sn = new_tree_size - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1

    proof_index = 0
    if fn == 0:
        first = old_root
        second = old_root
    else:
        if not proof:
            return False
        first = proof[0]
        second = proof[0]
        proof_index = 1

    for sibling in proof[proof_index:]:
        if sn == 0:
            return False
        if (fn & 1) or fn == sn:
            first = merkle_node_hash(sibling, first)
            second = merkle_node_hash(sibling, second)
            while fn != 0 and (fn & 1) == 0:
                fn >>= 1
                sn >>= 1
        else:
            second = merkle_node_hash(second, sibling)
        fn >>= 1
        sn >>= 1

    return first == old_root and second == new_root and sn == 0


def checkpoint_record_leaf_hash(
    *,
    payload: dict[str, Any],
    signature: bytes,
    target_key: str,
    record_digest: str,
) -> bytes:
    """Bind the complete signed checkpoint record into one versioned log leaf."""
    if not isinstance(payload, dict) or payload.get("target_key") != target_key:
        raise TransparencyError("checkpoint leaf target does not match its signed payload")
    if not isinstance(signature, bytes) or len(signature) != 64:
        raise TransparencyError("checkpoint leaf signature must be exactly 64 bytes")
    if not isinstance(record_digest, str) or not _HEX64.fullmatch(record_digest):
        raise TransparencyError("checkpoint leaf record digest is malformed")
    expected_digest = sha256_hex(CHECKPOINT_DOMAIN + canonicalize(payload) + signature)
    if record_digest != expected_digest:
        raise TransparencyError("checkpoint leaf record digest does not bind its payload and signature")

    leaf_document = {
        "schema": _LEAF_SCHEMA,
        "target_key": target_key,
        "payload": payload,
        "signature_base64": base64.b64encode(signature).decode("ascii"),
        "record_digest": record_digest,
    }
    return merkle_leaf_hash(canonicalize(leaf_document))


def _tree_head_statement(document: dict[str, Any]) -> bytes:
    return _TREE_HEAD_DOMAIN + canonicalize(document)


def transparency_log_key_fingerprint(log_public_key_pem: bytes) -> str:
    """Return the DER-SPKI SHA-256 fingerprint used to pin a log trust anchor."""
    try:
        key = serialization.load_pem_public_key(log_public_key_pem)
    except (TypeError, ValueError, UnsupportedAlgorithm) as exc:
        raise TransparencyError("transparency log public key is malformed or unsupported") from exc
    if not isinstance(key, Ed25519PublicKey):
        raise TransparencyError("transparency log key must be Ed25519")
    der = key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return sha256_hex(der)


def verify_signed_tree_head(
    document: dict[str, Any],
    signature: bytes,
    log_public_key_pem: bytes,
    *,
    expected_log_id: str,
    now_utc: datetime,
    maximum_age_seconds: int = 86_400,
    allowed_clock_skew_seconds: int = 60,
) -> VerifiedTreeHead:
    """Authenticate a strictly shaped tree head against an independently pinned key."""
    expected_fields = {"schema", "log_id", "tree_size", "root_hash", "sth_timestamp_utc"}
    if not isinstance(document, dict) or set(document) != expected_fields:
        raise TransparencyError("tree-head document has missing or unknown fields")
    if document["schema"] != _TREE_HEAD_SCHEMA:
        raise TransparencyError("unsupported transparency tree-head schema")
    if (
        not isinstance(document["log_id"], str)
        or not document["log_id"]
        or len(document["log_id"]) > 128
        or document["log_id"] != expected_log_id
    ):
        raise TransparencyError("tree-head log identity does not match the pinned log")
    if type(document["tree_size"]) is not int or not 1 <= document["tree_size"] <= (2**64 - 1):
        raise TransparencyError("tree-head size must be a positive integer")
    root_hex = document["root_hash"]
    if not isinstance(root_hex, str) or not _HEX64.fullmatch(root_hex):
        raise TransparencyError("tree-head root hash must be lowercase SHA-256 hex")
    timestamp = document["sth_timestamp_utc"]
    if not isinstance(timestamp, str) or not re.fullmatch(
        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", timestamp
    ):
        raise TransparencyError("tree-head timestamp must be canonical UTC seconds")
    try:
        issued = datetime.fromisoformat(timestamp[:-1] + "+00:00")
    except ValueError as exc:
        raise TransparencyError("tree-head timestamp is invalid") from exc
    if (
        type(maximum_age_seconds) is not int
        or maximum_age_seconds < 1
        or type(allowed_clock_skew_seconds) is not int
        or allowed_clock_skew_seconds < 0
    ):
        raise TransparencyError("tree-head freshness policy is invalid")
    if not isinstance(now_utc, datetime) or now_utc.tzinfo is None or now_utc.utcoffset() is None:
        raise TransparencyError("tree-head verification requires a timezone-aware clock")
    now = now_utc.astimezone(timezone.utc)
    if issued > now + timedelta(seconds=allowed_clock_skew_seconds):
        raise TransparencyError("tree head is too far in the future")
    if now - issued > timedelta(seconds=maximum_age_seconds):
        raise TransparencyError("tree head is stale")
    if not isinstance(signature, bytes) or len(signature) != 64:
        raise TransparencyError("tree-head signature must be exactly 64 bytes")

    try:
        key = serialization.load_pem_public_key(log_public_key_pem)
    except (TypeError, ValueError, UnsupportedAlgorithm) as exc:
        raise TransparencyError("transparency log public key is malformed or unsupported") from exc
    if not isinstance(key, Ed25519PublicKey):
        raise TransparencyError("transparency log key must be Ed25519")
    statement = _tree_head_statement(document)
    try:
        key.verify(signature, statement)
    except InvalidSignature as exc:
        raise TransparencyError("tree-head signature verification failed") from exc

    log_key_der = key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return VerifiedTreeHead(
        log_id=document["log_id"],
        log_key_sha256=sha256_hex(log_key_der),
        tree_size=document["tree_size"],
        root_hash=bytes.fromhex(root_hex),
        sth_timestamp_utc=timestamp,
        statement_sha256=sha256_hex(statement),
        _token=_TREE_HEAD_TOKEN,
    )
