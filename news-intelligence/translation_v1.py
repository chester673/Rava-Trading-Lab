"""Field-separated, rights-gated RNI title/body translation contract v1."""
from __future__ import annotations

from dataclasses import dataclass
import base64
from datetime import datetime, timezone
import hashlib
import json
from typing import Protocol
from uuid import uuid4

from rights_attestation import verify_translation_rights_attestation_v2
from source_contract import SOURCE_CONTRACT_VERSION, canonical_source_fields
from translation import validate_translation_integrity, _utc_iso


@dataclass(frozen=True)
class TranslationFieldsRequest:
    source_id: str
    provider_id: str
    provider_item_id: str
    source_revision: str
    source_title_hash: str
    source_body_hash: str
    source_language: str
    target_language: str = "fa"

    def __post_init__(self):
        for field in (
            "source_id", "provider_id", "provider_item_id", "source_revision",
            "source_language", "target_language",
        ):
            value = getattr(self, field)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{field} must be a non-empty string")
        for field in ("source_title_hash", "source_body_hash"):
            value = getattr(self, field)
            if (
                not isinstance(value, str) or len(value) != 64
                or any(char not in "0123456789abcdef" for char in value)
            ):
                raise ValueError(f"{field} must be a lowercase SHA-256 digest")


@dataclass(frozen=True)
class TranslationPair:
    translated_title: str
    translated_body: str


@dataclass(frozen=True)
class TranslationFieldsArtifact:
    translation_id: str
    idempotency_key: str
    source_id: str
    provider_id: str
    provider_item_id: str
    source_revision: str
    source_contract_version: str
    source_title_hash: str
    source_body_hash: str
    source_language: str
    target_language: str
    translated_title: str | None
    translated_body: str | None
    engine_id: str
    engine_version: str
    glossary_version: str
    translated_at: str
    title_quality_status: str
    body_quality_status: str
    title_review_status: str
    body_review_status: str
    revision: int = 1
    supersedes_translation_id: str | None = None
    reviewer_id: str | None = None
    rights_attestation_json: str | None = None


class TranslationFieldsProvider(Protocol):
    engine_id: str
    engine_version: str

    async def translate_fields(
        self, request: TranslationFieldsRequest, title_text: str,
        body_text: str, glossary, *, operation_id: str,
    ) -> TranslationPair: ...


class TranslationFieldsRepository(Protocol):
    async def get_translation_v1(self, idempotency_key: str) -> TranslationFieldsArtifact | None: ...
    async def append_translation_v1(self, artifact: TranslationFieldsArtifact, *, permit=None) -> TranslationFieldsArtifact: ...


def _correction_key(previous, corrected_title, corrected_body, reviewer_id):
    material = {
        "contract": SOURCE_CONTRACT_VERSION,
        "previous_translation_id": previous.translation_id,
        "source_title_hash": previous.source_title_hash,
        "source_body_hash": previous.source_body_hash,
        "translated_title_sha256": hashlib.sha256(corrected_title.encode("utf-8")).hexdigest(),
        "translated_body_sha256": hashlib.sha256(corrected_body.encode("utf-8")).hexdigest(),
        "reviewer_id": reviewer_id,
    }
    return hashlib.sha256(json.dumps(
        material, sort_keys=True, ensure_ascii=False, separators=(",", ":")
    ).encode("utf-8")).hexdigest()


def _key(request, engine_id, engine_version, glossary_version):
    material = {
        "contract": SOURCE_CONTRACT_VERSION,
        "source_id": request.source_id,
        "provider_id": request.provider_id,
        "provider_item_id": request.provider_item_id,
        "source_revision": request.source_revision,
        "source_title_hash": request.source_title_hash,
        "source_body_hash": request.source_body_hash,
        "source_language": request.source_language,
        "target_language": request.target_language,
        "engine_id": engine_id,
        "engine_version": engine_version,
        "glossary_version": glossary_version,
    }
    encoded = json.dumps(material, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


async def translate_fields(
    request: TranslationFieldsRequest,
    title_text: str,
    body_text: str,
    provider: TranslationFieldsProvider,
    glossary,
    repository: TranslationFieldsRepository,
    *,
    translation_permitted: bool | None,
    rights_attestation=None,
    trusted_public_keys=None,
    title_protected_entities=(),
    body_protected_entities=(),
    now: datetime | None = None,
    permit_service=None,
    permit=None,
) -> TranslationFieldsArtifact:
    """Translate both exact fields or record a whole-pair unavailable result."""
    if translation_permitted is not True:
        raise PermissionError("v1 translation requires explicit permitted rights")
    attestation_json = verify_translation_rights_attestation_v2(
        rights_attestation, request, trusted_public_keys,
        operation_kind="provider_translation", now=now
    )
    fields = canonical_source_fields(title_text, body_text)
    if (
        fields.title_sha256 != request.source_title_hash
        or fields.body_sha256 != request.source_body_hash
    ):
        raise ValueError("exact title/body do not match the requested source hashes")
    engine_id, engine_version = getattr(provider, "engine_id", None), getattr(provider, "engine_version", None)
    if not isinstance(engine_id, str) or not engine_id.strip():
        raise ValueError("translation provider must declare engine_id")
    if not isinstance(engine_version, str) or not engine_version.strip():
        raise ValueError("translation provider must declare engine_version")
    glossary_version = getattr(glossary, "version", None)
    if not isinstance(glossary_version, str) or not glossary_version.strip():
        raise ValueError("glossary must declare a version")
    key = _key(request, engine_id, engine_version, glossary_version)
    existing = await repository.get_translation_v1(key)
    if existing is not None:
        return existing

    if permit_service is None or permit is None:
        raise PermissionError("translation requires a one-time rights permit")
    if getattr(permit, "operation_id", None) != key:
        raise PermissionError("translation permit is bound to a different operation")
    if getattr(permit, "operation_kind", None) != "provider_translation":
        raise PermissionError("translation permit is not authorized for provider translation")
    await permit_service.consume(
        permit, request, rights_attestation, operation_id=key,
        operation_kind="provider_translation", correlation_id=key
    )
    # This durable one-time transition distinguishes a consumed permit from
    # an actual provider dispatch. A retry cannot claim dispatch a second time.
    await permit_service.begin_provider_dispatch(key)

    translated_title = translated_body = None
    title_quality = body_quality = "unavailable"
    title_review = body_review = "pending"
    # A provider exception may occur after dispatch. Treat its outcome as
    # ambiguous: preserve the consumed permit and require reconciliation rather
    # than persisting a misleading "unavailable" result or inviting a replay.
    result = await provider.translate_fields(
        request, title_text, body_text, glossary, operation_id=key
    )

    if (
        isinstance(result, TranslationPair)
        and isinstance(result.translated_title, str) and result.translated_title.strip()
        and isinstance(result.translated_body, str) and result.translated_body.strip()
    ):
        translated_title, translated_body = result.translated_title, result.translated_body
        title_report = validate_translation_integrity(
            title_text, translated_title,
            protected_entities=title_protected_entities, glossary=glossary,
        )
        body_report = validate_translation_integrity(
            body_text, translated_body,
            protected_entities=body_protected_entities, glossary=glossary,
        )
        title_quality = "integrity_passed" if title_report.valid else "integrity_failed"
        body_quality = "integrity_passed" if body_report.valid else "integrity_failed"
        title_review = "pending" if title_report.valid else "needs_review"
        body_review = "pending" if body_report.valid else "needs_review"

    artifact = TranslationFieldsArtifact(
        translation_id=str(uuid4()),
        idempotency_key=key,
        source_id=request.source_id,
        provider_id=request.provider_id,
        provider_item_id=request.provider_item_id,
        source_revision=request.source_revision,
        source_contract_version=SOURCE_CONTRACT_VERSION,
        source_title_hash=fields.title_sha256,
        source_body_hash=fields.body_sha256,
        source_language=request.source_language,
        target_language=request.target_language,
        translated_title=translated_title,
        translated_body=translated_body,
        engine_id=engine_id,
        engine_version=engine_version,
        glossary_version=glossary_version,
        translated_at=_utc_iso(now),
        title_quality_status=title_quality,
        body_quality_status=body_quality,
        title_review_status=title_review,
        body_review_status=body_review,
        rights_attestation_json=attestation_json,
    )
    return await repository.append_translation_v1(artifact, permit=permit)


async def append_human_correction_fields(
    repository: TranslationFieldsRepository,
    previous: TranslationFieldsArtifact,
    *,
    title_text: str,
    body_text: str,
    corrected_title: str,
    corrected_body: str,
    reviewer_id: str,
    now: datetime,
    rights_attestation=None,
    trusted_public_keys=None,
    glossary=None,
    title_protected_entities=(),
    body_protected_entities=(),
    permit_service=None,
    permit=None,
) -> TranslationFieldsArtifact:
    """Append a two-field human correction with fresh rights evidence and lineage."""
    if previous.source_contract_version != SOURCE_CONTRACT_VERSION:
        raise ValueError("human correction requires a v1 title/body artifact")
    if not isinstance(reviewer_id, str) or not reviewer_id.strip():
        raise ValueError("reviewer_id must be a non-empty string")
    fields = canonical_source_fields(title_text, body_text)
    if (
        fields.title_sha256 != previous.source_title_hash
        or fields.body_sha256 != previous.source_body_hash
    ):
        raise ValueError("human correction source does not match both original field hashes")
    request = TranslationFieldsRequest(
        source_id=previous.source_id,
        provider_id=previous.provider_id,
        provider_item_id=previous.provider_item_id,
        source_revision=previous.source_revision,
        source_title_hash=previous.source_title_hash,
        source_body_hash=previous.source_body_hash,
        source_language=previous.source_language,
        target_language=previous.target_language,
    )
    attestation_json = verify_translation_rights_attestation_v2(
        rights_attestation, request, trusted_public_keys,
        operation_kind="human_correction", now=now
    )
    if not isinstance(previous.rights_attestation_json, str):
        raise PermissionError("previous artifact has no auditable rights attestation")
    try:
        previous_envelope = json.loads(previous.rights_attestation_json)
        previous_statement = json.loads(base64.b64decode(previous_envelope["payload"], validate=True))
        new_envelope = json.loads(attestation_json)
        new_statement = json.loads(base64.b64decode(new_envelope["payload"], validate=True))
        previous_predicate = previous_statement["predicate"]
        new_predicate = new_statement["predicate"]
        if not isinstance(previous_predicate, dict) or not isinstance(new_predicate, dict):
            raise ValueError("rights predicate is not an object")
    except (KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
        raise PermissionError("could not establish prior and current rights decision lineage") from exc
    if new_predicate.get("decision_id") == previous_predicate.get("decision_id"):
        raise PermissionError("human correction requires a new rights decision and attestation")
    try:
        new_issued = datetime.fromisoformat(
            new_predicate["issued_at"].replace("Z", "+00:00")
        )
        previous_translation_time = datetime.fromisoformat(
            previous.translated_at.replace("Z", "+00:00")
        )
    except (AttributeError, KeyError, TypeError, ValueError) as exc:
        raise PermissionError("human correction rights timestamps are invalid") from exc
    if (
        new_issued.tzinfo is None or new_issued.utcoffset() is None
        or previous_translation_time.tzinfo is None
        or previous_translation_time.utcoffset() is None
        or new_issued <= previous_translation_time
    ):
        raise PermissionError("human correction rights must be issued after the prior translation");
    if (
        not isinstance(corrected_title, str) or not corrected_title.strip()
        or not isinstance(corrected_body, str) or not corrected_body.strip()
    ):
        raise ValueError("human correction must provide both non-empty translated fields")
    title_report = validate_translation_integrity(
        title_text, corrected_title,
        protected_entities=title_protected_entities, glossary=glossary,
    )
    body_report = validate_translation_integrity(
        body_text, corrected_body,
        protected_entities=body_protected_entities, glossary=glossary,
    )
    if not title_report.valid or not body_report.valid:
        raise ValueError("human correction must preserve protected tokens in both fields")
    key = _correction_key(previous, corrected_title, corrected_body, reviewer_id)
    existing = await repository.get_translation_v1(key)
    if existing is not None:
        return existing
    if permit_service is None or permit is None:
        raise PermissionError("human correction requires a fresh one-time rights permit")
    if getattr(permit, "operation_id", None) != key:
        raise PermissionError("correction permit is bound to a different operation")
    if getattr(permit, "operation_kind", None) != "human_correction":
        raise PermissionError("correction permit is not authorized for human correction")
    permit_request = TranslationFieldsRequest(
        source_id=previous.source_id,
        provider_id=previous.provider_id,
        provider_item_id=previous.provider_item_id,
        source_revision=previous.source_revision,
        source_title_hash=previous.source_title_hash,
        source_body_hash=previous.source_body_hash,
        source_language=previous.source_language,
        target_language=previous.target_language,
    )
    await permit_service.consume(
        permit, permit_request, rights_attestation, operation_id=key,
        operation_kind="human_correction", correlation_id=key
    )
    artifact = TranslationFieldsArtifact(
        translation_id=str(uuid4()),
        idempotency_key=key,
        source_id=previous.source_id,
        provider_id=previous.provider_id,
        provider_item_id=previous.provider_item_id,
        source_revision=previous.source_revision,
        source_contract_version=SOURCE_CONTRACT_VERSION,
        source_title_hash=previous.source_title_hash,
        source_body_hash=previous.source_body_hash,
        source_language=previous.source_language,
        target_language=previous.target_language,
        translated_title=corrected_title,
        translated_body=corrected_body,
        engine_id="human-review",
        engine_version="1",
        glossary_version=previous.glossary_version,
        translated_at=_utc_iso(now),
        title_quality_status="integrity_passed",
        body_quality_status="integrity_passed",
        title_review_status="human_reviewed",
        body_review_status="human_reviewed",
        revision=previous.revision + 1,
        supersedes_translation_id=previous.translation_id,
        reviewer_id=reviewer_id,
        rights_attestation_json=attestation_json,
    )
    return await repository.append_translation_v1(artifact, permit=permit)
