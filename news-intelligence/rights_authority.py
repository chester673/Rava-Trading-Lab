"""Trusted rights-decision authority boundary for RNI translation attestations."""
from __future__ import annotations

import base64
import hashlib
import inspect
from datetime import datetime, timezone
from typing import Mapping, Protocol

from source_contract import SOURCE_CONTRACT_VERSION, canonical_source_fields
from rights_signer import RightsSignature

from rights_attestation import (
    PAYLOAD_TYPE,
    PREDICATE_TYPE,
    PREDICATE_TYPE_V2,
    REQUIRED_RIGHTS,
    RIGHTS_STATES,
    STATEMENT_TYPE,
    _canonical,
    _pae,
    _parse_time,
    source_subject_name,
)


class RightsDecisionStore(Protocol):
    async def get_approved_decision(self, decision_id: str): ...


class CanonicalSourceResolver(Protocol):
    async def get_exact_source_revision(
        self, provider_id: str, provider_item_id: str, revision_id: str
    ): ...


class RightsSigner(Protocol):
    async def sign_dsse_pae(self, message: bytes) -> RightsSignature: ...


def _field(value, name):
    if isinstance(value, Mapping):
        return value.get(name)
    return getattr(value, name, None)


async def _call(method, *args):
    result = method(*args)
    if inspect.isawaitable(result):
        return await result
    return result


def _decision_timestamp(value, field):
    """Normalize asyncpg datetime values to the ISO strings signed in DSSE."""
    if isinstance(value, datetime):
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError(f"{field} must be timezone-aware")
        return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    return value


class RightsAttestationIssuer:
    """Issue translation attestations from trusted decisions and canonical source data.

    Decision storage, source resolution and signing are injected trust boundaries.
    No private key or provider-specific source adapter is stored in this module.
    """

    def __init__(
        self,
        decision_store: RightsDecisionStore,
        source_resolver: CanonicalSourceResolver,
        signer: RightsSigner,
    ):
        self._decision_store = decision_store
        self._source_resolver = source_resolver
        self._signer = signer

    async def issue_translation_attestation_v2(self, decision_id, request, *, operation_kind, now=None):
        """Issue a v2 attestation after independently resolving and hashing title/body."""
        if not isinstance(decision_id, str) or not decision_id.strip():
            raise PermissionError("an approved rights decision identifier is required")
        decision = await _call(self._decision_store.get_approved_decision, decision_id)
        if (
            decision is None
            or _field(decision, "decision_id") != decision_id
            or _field(decision, "approval_status") != "approved"
        ):
            raise PermissionError("no approved rights decision is available")

        identity_fields = {
            "provider_id": request.provider_id,
            "provider_item_id": request.provider_item_id,
            "source_revision": request.source_revision,
            "source_contract_version": SOURCE_CONTRACT_VERSION,
            "source_title_hash": request.source_title_hash,
            "source_body_hash": request.source_body_hash,
        }
        if any(_field(decision, key) != expected for key, expected in identity_fields.items()):
            raise PermissionError("approved decision does not bind the requested title/body source")

        source = await _call(
            self._source_resolver.get_exact_source_revision,
            request.provider_id, request.provider_item_id, request.source_revision,
        )
        if (
            source is None
            or _field(source, "provider_id") != request.provider_id
            or _field(source, "provider_item_id") != request.provider_item_id
            or _field(source, "revision_id") != request.source_revision
            or _field(source, "source_contract_version") != SOURCE_CONTRACT_VERSION
        ):
            raise PermissionError("canonical source resolver did not return the exact revision")
        try:
            fields = canonical_source_fields(
                _field(source, "title_text"), _field(source, "body_text")
            )
        except (TypeError, ValueError) as exc:
            raise PermissionError("canonical source revision has invalid title/body fields") from exc
        if (
            fields.title_sha256 != request.source_title_hash
            or fields.body_sha256 != request.source_body_hash
        ):
            raise PermissionError("canonical title/body do not match the approved digests")

        rights = _field(decision, "rights_classification")
        if (
            not isinstance(rights, Mapping) or set(rights) != REQUIRED_RIGHTS
            or any(not isinstance(value, str) or value not in RIGHTS_STATES for value in rights.values())
        ):
            raise PermissionError("approved decision has incomplete or invalid rights")
        if any(rights[right] != "permitted" for right in
               ("collection", "storage", "internal_research", "translation")):
            raise PermissionError("approved decision lacks required internal translation rights")
        scope = _field(decision, "scope")
        if (
            not isinstance(scope, Mapping)
            or set(scope) != {"action", "target_language", "operation_kind"}
            or scope.get("action") != "translate"
            or scope.get("target_language") != request.target_language
            or scope.get("operation_kind") != operation_kind
            or not isinstance(operation_kind, str)
            or operation_kind not in {"provider_translation", "human_correction"}
        ):
            raise PermissionError("approved decision does not authorize this translation scope")
        authorization_document_ref = _field(decision, "authorization_document_ref")
        approver_id = _field(decision, "approver_id")
        if not isinstance(authorization_document_ref, str) or not authorization_document_ref.strip():
            raise PermissionError("approved decision lacks its authorization document reference")
        if not isinstance(approver_id, str) or not approver_id.strip():
            raise PermissionError("approved decision lacks its approver reference")
        issued_at = _decision_timestamp(_field(decision, "issued_at"), "issued_at")
        expires_at = _decision_timestamp(_field(decision, "expires_at"), "expires_at")
        try:
            issued, expires = _parse_time(issued_at, "issued_at"), _parse_time(expires_at, "expires_at")
        except ValueError as exc:
            raise PermissionError("approved decision timestamps are invalid") from exc
        current = now or datetime.now(timezone.utc)
        if current.tzinfo is None or current.utcoffset() is None:
            raise ValueError("issuance time must be timezone-aware")
        current = current.astimezone(timezone.utc)
        if issued > current or expires <= current or expires <= issued:
            raise PermissionError("approved rights decision is not currently valid")

        identity_token = base64.urlsafe_b64encode(_canonical([
            request.provider_id, request.provider_item_id, request.source_revision
        ])).decode("ascii").rstrip("=")
        statement = {
            "_type": STATEMENT_TYPE,
            "subject": [
                {"name": f"rni://source/{identity_token}/title",
                 "digest": {"sha256": fields.title_sha256}},
                {"name": f"rni://source/{identity_token}/body",
                 "digest": {"sha256": fields.body_sha256}},
            ],
            "predicateType": PREDICATE_TYPE_V2,
            "predicate": {
                "source_contract_version": "rni-canonical-source-v1",
                "decision_id": decision_id,
                "authorization_document_ref": authorization_document_ref,
                "scope": {
                    "action": "translate",
                    "target_language": request.target_language,
                    "operation_kind": operation_kind,
                },
                "target_language": request.target_language,
                "approver_id": approver_id,
                "issued_at": issued_at,
                "expires_at": expires_at,
                "rights_classification": dict(rights),
            },
        }
        payload = _canonical(statement)
        signature_result = await _call(
            self._signer.sign_dsse_pae, _pae(PAYLOAD_TYPE.encode("ascii"), payload)
        )
        key_id = _field(signature_result, "key_id")
        signature = _field(signature_result, "signature")
        if (
            not isinstance(key_id, str) or not key_id.strip()
            or not isinstance(signature, bytes) or len(signature) != 64
        ):
            raise PermissionError("signing authority returned an invalid Ed25519 signature")
        return {
            "payloadType": PAYLOAD_TYPE,
            "payload": base64.b64encode(payload).decode("ascii"),
            "signatures": [{
                "keyid": key_id,
                "sig": base64.b64encode(signature).decode("ascii"),
            }],
        }

    async def issue_translation_attestation_v1(self, decision_id, request, *, now=None):
        """Issue a v1 attestation after independently resolving and hashing title/body."""
        if not isinstance(decision_id, str) or not decision_id.strip():
            raise PermissionError("an approved rights decision identifier is required")
        decision = await _call(self._decision_store.get_approved_decision, decision_id)
        if (
            decision is None
            or _field(decision, "decision_id") != decision_id
            or _field(decision, "approval_status") != "approved"
        ):
            raise PermissionError("no approved rights decision is available")

        identity_fields = {
            "provider_id": request.provider_id,
            "provider_item_id": request.provider_item_id,
            "source_revision": request.source_revision,
            "source_contract_version": SOURCE_CONTRACT_VERSION,
            "source_title_hash": request.source_title_hash,
            "source_body_hash": request.source_body_hash,
        }
        if any(_field(decision, key) != expected for key, expected in identity_fields.items()):
            raise PermissionError("approved decision does not bind the requested title/body source")

        source = await _call(
            self._source_resolver.get_exact_source_revision,
            request.provider_id, request.provider_item_id, request.source_revision,
        )
        if (
            source is None
            or _field(source, "provider_id") != request.provider_id
            or _field(source, "provider_item_id") != request.provider_item_id
            or _field(source, "revision_id") != request.source_revision
            or _field(source, "source_contract_version") != SOURCE_CONTRACT_VERSION
        ):
            raise PermissionError("canonical source resolver did not return the exact revision")
        try:
            fields = canonical_source_fields(
                _field(source, "title_text"), _field(source, "body_text")
            )
        except (TypeError, ValueError) as exc:
            raise PermissionError("canonical source revision has invalid title/body fields") from exc
        if (
            fields.title_sha256 != request.source_title_hash
            or fields.body_sha256 != request.source_body_hash
        ):
            raise PermissionError("canonical title/body do not match the approved digests")

        rights = _field(decision, "rights_classification")
        if (
            not isinstance(rights, Mapping) or set(rights) != REQUIRED_RIGHTS
            or any(not isinstance(value, str) or value not in RIGHTS_STATES for value in rights.values())
        ):
            raise PermissionError("approved decision has incomplete or invalid rights")
        if any(rights[right] != "permitted" for right in
               ("collection", "storage", "internal_research", "translation")):
            raise PermissionError("approved decision lacks required internal translation rights")
        scope = _field(decision, "scope")
        if (
            not isinstance(scope, Mapping)
            or set(scope) != {"action", "target_language"}
            or scope.get("action") != "translate"
            or scope.get("target_language") != request.target_language
        ):
            raise PermissionError("approved decision does not authorize this translation scope")
        authorization_document_ref = _field(decision, "authorization_document_ref")
        approver_id = _field(decision, "approver_id")
        if not isinstance(authorization_document_ref, str) or not authorization_document_ref.strip():
            raise PermissionError("approved decision lacks its authorization document reference")
        if not isinstance(approver_id, str) or not approver_id.strip():
            raise PermissionError("approved decision lacks its approver reference")
        issued_at = _decision_timestamp(_field(decision, "issued_at"), "issued_at")
        expires_at = _decision_timestamp(_field(decision, "expires_at"), "expires_at")
        try:
            issued, expires = _parse_time(issued_at, "issued_at"), _parse_time(expires_at, "expires_at")
        except ValueError as exc:
            raise PermissionError("approved decision timestamps are invalid") from exc
        current = now or datetime.now(timezone.utc)
        if current.tzinfo is None or current.utcoffset() is None:
            raise ValueError("issuance time must be timezone-aware")
        current = current.astimezone(timezone.utc)
        if issued > current or expires <= current or expires <= issued:
            raise PermissionError("approved rights decision is not currently valid")

        identity_token = base64.urlsafe_b64encode(_canonical([
            request.provider_id, request.provider_item_id, request.source_revision
        ])).decode("ascii").rstrip("=")
        statement = {
            "_type": STATEMENT_TYPE,
            "subject": [
                {"name": f"rni://source/{identity_token}/title",
                 "digest": {"sha256": fields.title_sha256}},
                {"name": f"rni://source/{identity_token}/body",
                 "digest": {"sha256": fields.body_sha256}},
            ],
            "predicateType": PREDICATE_TYPE,
            "predicate": {
                "source_contract_version": "rni-canonical-source-v1",
                "decision_id": decision_id,
                "authorization_document_ref": authorization_document_ref,
                "scope": {"action": "translate", "target_language": request.target_language},
                "target_language": request.target_language,
                "approver_id": approver_id,
                "issued_at": issued_at,
                "expires_at": expires_at,
                "rights_classification": dict(rights),
            },
        }
        payload = _canonical(statement)
        signature_result = await _call(
            self._signer.sign_dsse_pae, _pae(PAYLOAD_TYPE.encode("ascii"), payload)
        )
        key_id = _field(signature_result, "key_id")
        signature = _field(signature_result, "signature")
        if (
            not isinstance(key_id, str) or not key_id.strip()
            or not isinstance(signature, bytes) or len(signature) != 64
        ):
            raise PermissionError("signing authority returned an invalid Ed25519 signature")
        return {
            "payloadType": PAYLOAD_TYPE,
            "payload": base64.b64encode(payload).decode("ascii"),
            "signatures": [{
                "keyid": key_id,
                "sig": base64.b64encode(signature).decode("ascii"),
            }],
        }

    async def issue_translation_attestation(self, decision_id, request, *, now=None):
        if not isinstance(decision_id, str) or not decision_id.strip():
            raise PermissionError("an approved rights decision identifier is required")

        decision = await _call(
            self._decision_store.get_approved_decision, decision_id
        )
        if (
            decision is None
            or _field(decision, "decision_id") != decision_id
            or _field(decision, "approval_status") != "approved"
        ):
            raise PermissionError("no approved rights decision is available")

        identity_fields = {
            "provider_id": request.provider_id,
            "provider_item_id": request.provider_item_id,
            "source_revision": request.source_revision,
            "source_text_hash": request.source_text_hash,
        }
        if any(_field(decision, key) != expected for key, expected in identity_fields.items()):
            raise PermissionError("approved rights decision does not match the requested source")

        source = await _call(
            self._source_resolver.get_exact_source_revision,
            request.provider_id,
            request.provider_item_id,
            request.source_revision,
        )
        if (
            source is None
            or _field(source, "provider_id") != request.provider_id
            or _field(source, "provider_item_id") != request.provider_item_id
            or _field(source, "revision_id") != request.source_revision
        ):
            raise PermissionError("canonical source resolver did not return the exact revision")
        source_text = _field(source, "source_text")
        if not isinstance(source_text, str) or not source_text:
            raise PermissionError("canonical source revision has no verifiable source text")
        canonical_hash = hashlib.sha256(source_text.encode("utf-8")).hexdigest()
        if canonical_hash != request.source_text_hash or canonical_hash != _field(
            decision, "source_text_hash"
        ):
            raise PermissionError("canonical source text does not match the approved digest")

        rights = _field(decision, "rights_classification")
        if (
            not isinstance(rights, Mapping)
            or set(rights) != REQUIRED_RIGHTS
            or any(not isinstance(value, str) or value not in RIGHTS_STATES
                   for value in rights.values())
        ):
            raise PermissionError("approved decision has incomplete or invalid rights")
        required_rights = ("collection", "storage", "internal_research", "translation")
        if any(rights[right] != "permitted" for right in required_rights):
            raise PermissionError("approved decision lacks required internal translation rights")

        scope = _field(decision, "scope")
        if (
            not isinstance(scope, Mapping)
            or set(scope) != {"action", "target_language"}
            or scope.get("action") != "translate"
            or scope.get("target_language") != request.target_language
        ):
            raise PermissionError("approved decision does not authorize this translation scope")

        authorization_document_ref = _field(decision, "authorization_document_ref")
        approver_id = _field(decision, "approver_id")
        if (
            not isinstance(authorization_document_ref, str)
            or not authorization_document_ref.strip()
            or not isinstance(approver_id, str)
            or not approver_id.strip()
        ):
            raise PermissionError("approved decision lacks its document or approver reference")

        issued_at = _decision_timestamp(_field(decision, "issued_at"), "issued_at")
        expires_at = _decision_timestamp(_field(decision, "expires_at"), "expires_at")
        try:
            issued = _parse_time(issued_at, "issued_at")
            expires = _parse_time(expires_at, "expires_at")
        except ValueError as exc:
            raise PermissionError("approved decision timestamps are invalid") from exc
        current = now or datetime.now(timezone.utc)
        if current.tzinfo is None or current.utcoffset() is None:
            raise ValueError("issuance time must be timezone-aware")
        current = current.astimezone(timezone.utc)
        if issued > current or expires <= current or expires <= issued:
            raise PermissionError("approved rights decision is not currently valid")

        statement = {
            "_type": STATEMENT_TYPE,
            "subject": [{
                "name": source_subject_name(
                    request.provider_id, request.provider_item_id, request.source_revision
                ),
                "digest": {"sha256": canonical_hash},
            }],
            "predicateType": PREDICATE_TYPE,
            "predicate": {
                "decision_id": decision_id,
                "authorization_document_ref": authorization_document_ref,
                "scope": {
                    "action": "translate",
                    "target_language": request.target_language,
                },
                "target_language": request.target_language,
                "approver_id": approver_id,
                "issued_at": issued_at,
                "expires_at": expires_at,
                "rights_classification": dict(rights),
            },
        }
        payload = _canonical(statement)
        signature_result = await _call(
            self._signer.sign_dsse_pae,
            _pae(PAYLOAD_TYPE.encode("ascii"), payload),
        )
        key_id = _field(signature_result, "key_id")
        signature = _field(signature_result, "signature")
        if (
            not isinstance(key_id, str) or not key_id.strip()
            or not isinstance(signature, bytes) or len(signature) != 64
        ):
            raise PermissionError("signing authority returned an invalid Ed25519 signature")

        return {
            "payloadType": PAYLOAD_TYPE,
            "payload": base64.b64encode(payload).decode("ascii"),
            "signatures": [{
                "keyid": key_id,
                "sig": base64.b64encode(signature).decode("ascii"),
            }],
        }
