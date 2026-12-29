"""DSSE/in-toto verification for revision-bound RNI translation rights."""
from __future__ import annotations

import base64
from datetime import datetime, timezone
import json
from typing import Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

PAYLOAD_TYPE = "application/vnd.in-toto+json"
STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
PREDICATE_TYPE = "https://ravatronix.dev/attestations/news-rights/v1"
PREDICATE_TYPE_V2 = "https://ravatronix.dev/attestations/news-rights/v2"
REQUIRED_RIGHTS = frozenset({
    "collection", "storage", "internal_research",
    "translation", "display", "redistribution",
})
RIGHTS_STATES = frozenset({
    "permitted", "prohibited", "limited", "unknown", "unverified",
})


def _canonical(value: object) -> bytes:
    return json.dumps(
        value, sort_keys=True, ensure_ascii=False, separators=(",", ":")
    ).encode("utf-8")


def _parse_time(value: object, field: str) -> datetime:
    if not isinstance(value, str) or not value:
        raise ValueError(f"attestation {field} is required")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"attestation {field} must be an ISO timestamp") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError(f"attestation {field} must include a timezone")
    return parsed.astimezone(timezone.utc)


def source_subject_name(provider_id: str, provider_item_id: str, source_revision: str) -> str:
    """Return an injective, URI-safe name for the exact provider/item/revision tuple."""
    identity = _canonical([provider_id, provider_item_id, source_revision])
    token = base64.urlsafe_b64encode(identity).decode("ascii").rstrip("=")
    return f"rni://source/{token}"


def _pae(payload_type: bytes, payload: bytes) -> bytes:
    return (
        b"DSSEv1 " + str(len(payload_type)).encode("ascii") + b" "
        + payload_type + b" " + str(len(payload)).encode("ascii") + b" "
        + payload
    )


def verify_translation_rights_attestation(
    envelope: Mapping[str, object] | None,
    request,
    trusted_public_keys: Mapping[str, bytes] | None,
    *,
    now: datetime | None = None,
) -> str:
    """Verify a signed in-toto statement and return canonical envelope JSON.

    Trusted key values are raw 32-byte Ed25519 public keys. The private signing
    key must remain in the independent rights authority/KMS, never this repo.
    """
    if not isinstance(envelope, Mapping) or not isinstance(trusted_public_keys, Mapping):
        raise PermissionError("a signed rights attestation and trusted key registry are required")
    if set(envelope) != {"payloadType", "payload", "signatures"}:
        raise PermissionError("invalid DSSE envelope shape")
    if envelope.get("payloadType") != PAYLOAD_TYPE:
        raise PermissionError("unsupported DSSE payload type")
    signatures = envelope.get("signatures")
    if not isinstance(signatures, list) or len(signatures) != 1:
        raise PermissionError("exactly one DSSE signature is required")
    signature = signatures[0]
    if not isinstance(signature, Mapping) or set(signature) != {"keyid", "sig"}:
        raise PermissionError("invalid DSSE signature entry")
    key_id, encoded_sig = signature.get("keyid"), signature.get("sig")
    if not isinstance(key_id, str) or not key_id or key_id not in trusted_public_keys:
        raise PermissionError("rights attestation signer is not trusted")
    public_bytes = trusted_public_keys[key_id]
    if not isinstance(public_bytes, bytes) or len(public_bytes) != 32:
        raise PermissionError("trusted Ed25519 public key is invalid")
    try:
        payload = base64.b64decode(envelope["payload"], validate=True)
        signature_bytes = base64.b64decode(encoded_sig, validate=True)
        statement = json.loads(payload)
    except (ValueError, TypeError, KeyError, json.JSONDecodeError) as exc:
        raise PermissionError("malformed DSSE payload or signature encoding") from exc
    if (
        not isinstance(statement, dict)
        or set(statement) != {"_type", "subject", "predicateType", "predicate"}
        or statement.get("_type") != STATEMENT_TYPE
    ):
        raise PermissionError("unsupported in-toto statement")
    if statement.get("predicateType") != PREDICATE_TYPE:
        raise PermissionError("unsupported rights predicate")
    subject = statement.get("subject")
    if not isinstance(subject, list) or len(subject) != 1 or not isinstance(subject[0], dict):
        raise PermissionError("attestation must bind exactly one source subject")
    expected_name = source_subject_name(
        request.provider_id, request.provider_item_id, request.source_revision
    )
    if set(subject[0]) != {"name", "digest"} or subject[0].get("name") != expected_name:
        raise PermissionError("rights attestation source identity mismatch")
    digest = subject[0].get("digest")
    if not isinstance(digest, dict) or digest != {"sha256": request.source_text_hash}:
        raise PermissionError("rights attestation source content hash mismatch")
    try:
        Ed25519PublicKey.from_public_bytes(public_bytes).verify(
            signature_bytes, _pae(PAYLOAD_TYPE.encode("ascii"), payload)
        )
    except (InvalidSignature, ValueError) as exc:
        raise PermissionError("rights attestation signature verification failed") from exc

    predicate = statement.get("predicate")
    if not isinstance(predicate, dict):
        raise PermissionError("rights predicate is missing")
    required = {
        "decision_id", "authorization_document_ref", "scope",
        "approver_id", "issued_at", "expires_at", "rights_classification", "target_language",
    }
    if set(predicate) != required:
        raise PermissionError("rights predicate fields are incomplete or unexpected")
    for field in ("decision_id", "authorization_document_ref", "approver_id"):
        if not isinstance(predicate[field], str) or not predicate[field].strip():
            raise PermissionError(f"rights predicate {field} is required")
    scope = predicate["scope"]
    if (
        not isinstance(scope, dict)
        or set(scope) != {"action", "target_language"}
        or scope.get("action") != "translate"
        or scope.get("target_language") != request.target_language
        or predicate["target_language"] != request.target_language
    ):
        raise PermissionError("rights attestation does not authorize this translation scope")
    rights = predicate["rights_classification"]
    if (
        not isinstance(rights, dict) or set(rights) != REQUIRED_RIGHTS
        or any(not isinstance(value, str) or value not in RIGHTS_STATES
               for value in rights.values())
    ):
        raise PermissionError("rights classification is incomplete or invalid")
    required_for_internal_translation = (
        "collection", "storage", "internal_research", "translation",
    )
    denied = [
        right for right in required_for_internal_translation
        if rights[right] != "permitted"
    ]
    if denied:
        raise PermissionError(
            "source revision lacks explicit permission for internal translation: "
            + ", ".join(denied)
        )
    issued = _parse_time(predicate["issued_at"], "issued_at")
    expires = _parse_time(predicate["expires_at"], "expires_at")
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None or current.utcoffset() is None:
        raise ValueError("verification time must be timezone-aware")
    current = current.astimezone(timezone.utc)
    if issued > current or expires <= current or expires <= issued:
        raise PermissionError("rights attestation is not currently valid")
    return _canonical(envelope).decode("utf-8")


def verify_translation_rights_attestation_v1(
    envelope: Mapping[str, object] | None,
    request,
    trusted_public_keys: Mapping[str, bytes] | None,
    *,
    now: datetime | None = None,
) -> str:
    """Verify the v1 DSSE statement binding independent title and body hashes."""
    if not isinstance(envelope, Mapping) or not isinstance(trusted_public_keys, Mapping):
        raise PermissionError("a signed v1 rights attestation and trusted key registry are required")
    if set(envelope) != {"payloadType", "payload", "signatures"}:
        raise PermissionError("invalid DSSE envelope shape")
    if envelope.get("payloadType") != PAYLOAD_TYPE:
        raise PermissionError("unsupported DSSE payload type")
    signatures = envelope.get("signatures")
    if not isinstance(signatures, list) or len(signatures) != 1:
        raise PermissionError("exactly one DSSE signature is required")
    signature = signatures[0]
    if not isinstance(signature, Mapping) or set(signature) != {"keyid", "sig"}:
        raise PermissionError("invalid DSSE signature entry")
    key_id, encoded_sig = signature.get("keyid"), signature.get("sig")
    if not isinstance(key_id, str) or not key_id or key_id not in trusted_public_keys:
        raise PermissionError("rights attestation signer is not trusted")
    public_bytes = trusted_public_keys[key_id]
    if not isinstance(public_bytes, bytes) or len(public_bytes) != 32:
        raise PermissionError("trusted Ed25519 public key is invalid")
    try:
        payload = base64.b64decode(envelope["payload"], validate=True)
        signature_bytes = base64.b64decode(encoded_sig, validate=True)
        statement = json.loads(payload)
    except (ValueError, TypeError, KeyError, json.JSONDecodeError) as exc:
        raise PermissionError("malformed DSSE payload or signature encoding") from exc

    if (
        not isinstance(statement, dict)
        or set(statement) != {"_type", "subject", "predicateType", "predicate"}
        or statement.get("_type") != STATEMENT_TYPE
        or statement.get("predicateType") != PREDICATE_TYPE
    ):
        raise PermissionError("unsupported v1 in-toto statement")
    if _canonical(statement) != payload:
        raise PermissionError("v1 in-toto payload must use canonical JSON encoding")
    for field in ("provider_id", "provider_item_id", "source_revision", "target_language"):
        value = getattr(request, field, None)
        if not isinstance(value, str) or not value.strip():
            raise PermissionError(f"{field} must be a non-empty string")
    identity_token = base64.urlsafe_b64encode(_canonical([
        request.provider_id, request.provider_item_id, request.source_revision
    ])).decode("ascii").rstrip("=")
    expected_subjects = [
        {
            "name": f"rni://source/{identity_token}/title",
            "digest": {"sha256": request.source_title_hash},
        },
        {
            "name": f"rni://source/{identity_token}/body",
            "digest": {"sha256": request.source_body_hash},
        },
    ]
    subjects = statement.get("subject")
    if subjects != expected_subjects:
        raise PermissionError("rights attestation must bind exact title and body subjects in order")
    for field in ("source_title_hash", "source_body_hash"):
        value = getattr(request, field, None)
        if not isinstance(value, str) or len(value) != 64 or any(ch not in "0123456789abcdef" for ch in value):
            raise PermissionError(f"{field} must be a lowercase SHA-256 digest")

    try:
        Ed25519PublicKey.from_public_bytes(public_bytes).verify(
            signature_bytes, _pae(PAYLOAD_TYPE.encode("ascii"), payload)
        )
    except (InvalidSignature, ValueError) as exc:
        raise PermissionError("rights attestation signature verification failed") from exc

    predicate = statement.get("predicate")
    required = {
        "source_contract_version", "decision_id", "authorization_document_ref",
        "scope", "approver_id", "issued_at", "expires_at",
        "rights_classification", "target_language",
    }
    if not isinstance(predicate, dict) or set(predicate) != required:
        raise PermissionError("v1 rights predicate fields are incomplete or unexpected")
    if predicate.get("source_contract_version") != "rni-canonical-source-v1":
        raise PermissionError("unsupported canonical source contract version")
    for field in ("decision_id", "authorization_document_ref", "approver_id"):
        if not isinstance(predicate[field], str) or not predicate[field].strip():
            raise PermissionError(f"rights predicate {field} is required")
    scope = predicate["scope"]
    if (
        not isinstance(scope, dict)
        or set(scope) != {"action", "target_language"}
        or scope.get("action") != "translate"
        or scope.get("target_language") != request.target_language
        or predicate["target_language"] != request.target_language
    ):
        raise PermissionError("rights attestation does not authorize this translation scope")
    rights = predicate["rights_classification"]
    if (
        not isinstance(rights, dict) or set(rights) != REQUIRED_RIGHTS
        or any(not isinstance(value, str) or value not in RIGHTS_STATES for value in rights.values())
    ):
        raise PermissionError("rights classification is incomplete or invalid")
    required_rights = ("collection", "storage", "internal_research", "translation")
    if any(rights[right] != "permitted" for right in required_rights):
        raise PermissionError("source revision lacks required internal translation rights")
    issued = _parse_time(predicate["issued_at"], "issued_at")
    expires = _parse_time(predicate["expires_at"], "expires_at")
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None or current.utcoffset() is None:
        raise ValueError("verification time must be timezone-aware")
    current = current.astimezone(timezone.utc)
    if issued > current or expires <= current or expires <= issued:
        raise PermissionError("rights attestation is not currently valid")
    return _canonical(envelope).decode("utf-8")



def verify_translation_rights_attestation_v2(
    envelope: Mapping[str, object] | None,
    request,
    trusted_public_keys: Mapping[str, bytes] | None,
    *,
    operation_kind: str | None = None,
    now: datetime | None = None,
) -> str:
    """Verify the v1 DSSE statement binding independent title and body hashes."""
    if not isinstance(envelope, Mapping) or not isinstance(trusted_public_keys, Mapping):
        raise PermissionError("a signed v2 rights attestation and trusted key registry are required")
    if set(envelope) != {"payloadType", "payload", "signatures"}:
        raise PermissionError("invalid DSSE envelope shape")
    if envelope.get("payloadType") != PAYLOAD_TYPE:
        raise PermissionError("unsupported DSSE payload type")
    signatures = envelope.get("signatures")
    if not isinstance(signatures, list) or len(signatures) != 1:
        raise PermissionError("exactly one DSSE signature is required")
    signature = signatures[0]
    if not isinstance(signature, Mapping) or set(signature) != {"keyid", "sig"}:
        raise PermissionError("invalid DSSE signature entry")
    key_id, encoded_sig = signature.get("keyid"), signature.get("sig")
    if not isinstance(key_id, str) or not key_id or key_id not in trusted_public_keys:
        raise PermissionError("rights attestation signer is not trusted")
    public_bytes = trusted_public_keys[key_id]
    if not isinstance(public_bytes, bytes) or len(public_bytes) != 32:
        raise PermissionError("trusted Ed25519 public key is invalid")
    try:
        payload = base64.b64decode(envelope["payload"], validate=True)
        signature_bytes = base64.b64decode(encoded_sig, validate=True)
        statement = json.loads(payload)
    except (ValueError, TypeError, KeyError, json.JSONDecodeError) as exc:
        raise PermissionError("malformed DSSE payload or signature encoding") from exc

    if (
        not isinstance(statement, dict)
        or set(statement) != {"_type", "subject", "predicateType", "predicate"}
        or statement.get("_type") != STATEMENT_TYPE
        or statement.get("predicateType") != PREDICATE_TYPE_V2
    ):
        raise PermissionError("unsupported v2 in-toto statement")
    if _canonical(statement) != payload:
        raise PermissionError("v2 in-toto payload must use canonical JSON encoding")
    for field in ("provider_id", "provider_item_id", "source_revision", "target_language"):
        value = getattr(request, field, None)
        if not isinstance(value, str) or not value.strip():
            raise PermissionError(f"{field} must be a non-empty string")
    identity_token = base64.urlsafe_b64encode(_canonical([
        request.provider_id, request.provider_item_id, request.source_revision
    ])).decode("ascii").rstrip("=")
    expected_subjects = [
        {
            "name": f"rni://source/{identity_token}/title",
            "digest": {"sha256": request.source_title_hash},
        },
        {
            "name": f"rni://source/{identity_token}/body",
            "digest": {"sha256": request.source_body_hash},
        },
    ]
    subjects = statement.get("subject")
    if subjects != expected_subjects:
        raise PermissionError("rights attestation must bind exact title and body subjects in order")
    for field in ("source_title_hash", "source_body_hash"):
        value = getattr(request, field, None)
        if not isinstance(value, str) or len(value) != 64 or any(ch not in "0123456789abcdef" for ch in value):
            raise PermissionError(f"{field} must be a lowercase SHA-256 digest")

    try:
        Ed25519PublicKey.from_public_bytes(public_bytes).verify(
            signature_bytes, _pae(PAYLOAD_TYPE.encode("ascii"), payload)
        )
    except (InvalidSignature, ValueError) as exc:
        raise PermissionError("rights attestation signature verification failed") from exc

    predicate = statement.get("predicate")
    required = {
        "source_contract_version", "decision_id", "authorization_document_ref",
        "scope", "approver_id", "issued_at", "expires_at",
        "rights_classification", "target_language",
    }
    if not isinstance(predicate, dict) or set(predicate) != required:
        raise PermissionError("v2 rights predicate fields are incomplete or unexpected")
    if predicate.get("source_contract_version") != "rni-canonical-source-v1":
        raise PermissionError("unsupported canonical source contract version")
    for field in ("decision_id", "authorization_document_ref", "approver_id"):
        if not isinstance(predicate[field], str) or not predicate[field].strip():
            raise PermissionError(f"rights predicate {field} is required")
    scope = predicate["scope"]
    if (
        not isinstance(scope, dict)
        or set(scope) != {"action", "target_language", "operation_kind"}
        or scope.get("action") != "translate"
        or scope.get("target_language") != request.target_language
        or not isinstance(scope.get("operation_kind"), str)
        or scope.get("operation_kind") not in {"provider_translation", "human_correction"}
        or (operation_kind is not None and scope.get("operation_kind") != operation_kind)
        or predicate["target_language"] != request.target_language
    ):
        raise PermissionError("rights attestation does not authorize this translation scope")
    rights = predicate["rights_classification"]
    if (
        not isinstance(rights, dict) or set(rights) != REQUIRED_RIGHTS
        or any(not isinstance(value, str) or value not in RIGHTS_STATES for value in rights.values())
    ):
        raise PermissionError("rights classification is incomplete or invalid")
    required_rights = ("collection", "storage", "internal_research", "translation")
    if any(rights[right] != "permitted" for right in required_rights):
        raise PermissionError("source revision lacks required internal translation rights")
    issued = _parse_time(predicate["issued_at"], "issued_at")
    expires = _parse_time(predicate["expires_at"], "expires_at")
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None or current.utcoffset() is None:
        raise ValueError("verification time must be timezone-aware")
    current = current.astimezone(timezone.utc)
    if issued > current or expires <= current or expires <= issued:
        raise PermissionError("rights attestation is not currently valid")
    return _canonical(envelope).decode("utf-8")
