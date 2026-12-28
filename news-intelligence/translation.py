"""Versioned, rights-gated translation orchestration for Rava News Intelligence.

The module is provider-neutral. It does not select or enable a translation
vendor; callers must supply an explicitly authorized provider implementation.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import re
from typing import Any, Protocol
from uuid import uuid4

from glossary import Glossary
from rights_attestation import verify_translation_rights_attestation


_DATE_RE = re.compile(r"(?<!\\d)(?:\\d{4}-\\d{2}-\\d{2}|\\d{1,2}[/-]\\d{1,2}[/-]\\d{2,4})(?!\\d)")
_CURRENCY_RE = re.compile(
    r"\\b(?:USD|EUR|GBP|JPY|CHF|CAD|AUD|NZD|CNY|CNH|XAU|XAG|"
    r"INR|TRY|RUB|SGD|HKD|NOK|SEK|MXN|ZAR|BRL)\\b"
)
_NUMBER_RE = re.compile(r"(?<![A-Za-z0-9])[-+]?\\d[\\d,]*(?:\\.\\d+)?%?")
_HASH_RE = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class TranslationRequest:
    source_id: str
    provider_id: str
    provider_item_id: str
    source_revision: str
    source_text_hash: str
    source_language: str
    target_language: str = "fa"

    def __post_init__(self):
        for name in ("source_id", "provider_id", "provider_item_id", "source_revision", "source_language", "target_language"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} must be a non-empty string")
        if not isinstance(self.source_text_hash, str) or not _HASH_RE.fullmatch(self.source_text_hash):
            raise ValueError("source_text_hash must be a lowercase SHA-256 hex digest")


@dataclass(frozen=True)
class TranslationIntegrityReport:
    valid: bool
    missing_tokens: tuple[str, ...]
    protected_tokens: tuple[str, ...]


@dataclass(frozen=True)
class TranslationArtifact:
    translation_id: str
    idempotency_key: str
    source_id: str
    provider_id: str
    provider_item_id: str
    source_revision: str
    source_text_hash: str
    source_language: str
    target_language: str
    translated_text: str | None
    engine_id: str
    engine_version: str
    glossary_version: str
    translated_at: str
    quality_status: str
    review_status: str
    revision: int = 1
    supersedes_translation_id: str | None = None
    reviewer_id: str | None = None
    rights_attestation_json: str | None = None


class TranslationProvider(Protocol):
    engine_id: str
    engine_version: str

    async def translate(self, request: TranslationRequest, glossary: Glossary) -> str:
        ...


class TranslationRepository(Protocol):
    async def get_translation(self, idempotency_key: str) -> TranslationArtifact | None:
        ...

    async def append_translation(self, artifact: TranslationArtifact) -> TranslationArtifact:
        ...


def _utc_iso(value: datetime | None) -> str:
    if value is None:
        value = datetime.now(timezone.utc)
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("translation timestamp must be timezone-aware")
    return value.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _idempotency_key(
    request: TranslationRequest, engine_id: str, engine_version: str, glossary_version: str
) -> str:
    material = {
        "source_id": request.source_id,
        "provider_id": request.provider_id,
        "provider_item_id": request.provider_item_id,
        "source_revision": request.source_revision,
        "source_text_hash": request.source_text_hash,
        "source_language": request.source_language,
        "target_language": request.target_language,
        "engine_id": engine_id,
        "engine_version": engine_version,
        "glossary_version": glossary_version,
    }
    encoded = json.dumps(material, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return _sha256(encoded)


def validate_translation_integrity(
    source_text: str,
    translated_text: str,
    protected_entities=(),
    glossary: Glossary | None = None,
) -> TranslationIntegrityReport:
    """Check that high-risk numeric and named tokens survive translation.

    Numeric/date/currency tokens must remain exact. Explicit entities must
    remain exact, while glossary terms must appear using their approved
    Persian equivalent when present in the source.
    """
    if not isinstance(source_text, str) or not isinstance(translated_text, str):
        raise TypeError("source_text and translated_text must be strings")
    if not translated_text.strip():
        return TranslationIntegrityReport(False, ("<empty_translation>",), ())

    tokens = set(_DATE_RE.findall(source_text))
    tokens.update(_CURRENCY_RE.findall(source_text))
    tokens.update(_NUMBER_RE.findall(source_text))
    for entity in protected_entities:
        if not isinstance(entity, str) or not entity.strip():
            raise ValueError("protected entities must be non-empty strings")
        if entity in source_text:
            tokens.add(entity)

    missing = {token for token in tokens if token not in translated_text}
    if glossary is not None:
        for source_term, target_term in glossary.protected_translations(source_text).items():
            if target_term not in translated_text:
                missing.add(f"{source_term} => {target_term}")

    ordered = tuple(sorted(tokens, key=lambda value: (len(value), value)))
    missing_ordered = tuple(sorted(missing))
    return TranslationIntegrityReport(not missing_ordered, missing_ordered, ordered)


async def translate_text(
    request: TranslationRequest,
    source_text: str,
    provider: TranslationProvider,
    glossary: Glossary,
    repository: TranslationRepository,
    *,
    translation_permitted: bool | None,
    rights_attestation=None,
    trusted_public_keys=None,
    protected_entities=(),
    now: datetime | None = None,
) -> TranslationArtifact:
    """Translate one exact source revision, preserving provenance and rights.

    Unavailable provider results are returned as explicit transient artifacts
    and are not cached, so a later retry can succeed. Integrity failures are
    persisted with a review-required status, never presented as verified.
    """
    if translation_permitted is not True:
        raise PermissionError("translation requires explicit permitted rights")
    attestation_json = verify_translation_rights_attestation(
        rights_attestation, request, trusted_public_keys, now=now
    )
    if not isinstance(source_text, str) or not source_text:
        raise ValueError("source_text must be a non-empty string")
    if _sha256(source_text) != request.source_text_hash:
        raise ValueError("source text does not match the requested source hash")
    engine_id = getattr(provider, "engine_id", None)
    engine_version = getattr(provider, "engine_version", None)
    if not isinstance(engine_id, str) or not engine_id.strip():
        raise ValueError("translation provider must declare engine_id")
    if not isinstance(engine_version, str) or not engine_version.strip():
        raise ValueError("translation provider must declare engine_version")
    translated_at = _utc_iso(now)
    key = _idempotency_key(request, engine_id, engine_version, glossary.version)
    existing = await repository.get_translation(key)
    if existing is not None:
        return existing

    try:
        translated = await provider.translate(request, glossary)
    except Exception:
        return TranslationArtifact(
            translation_id=str(uuid4()),
            idempotency_key=key,
            source_id=request.source_id,
            provider_id=request.provider_id,
            provider_item_id=request.provider_item_id,
            source_revision=request.source_revision,
            source_text_hash=request.source_text_hash,
            source_language=request.source_language,
            target_language=request.target_language,
            translated_text=None,
            engine_id=engine_id,
            engine_version=engine_version,
            glossary_version=glossary.version,
            translated_at=translated_at,
            quality_status="unavailable",
            review_status="pending",
            rights_attestation_json=attestation_json,
        )

    if not isinstance(translated, str) or not translated.strip():
        return TranslationArtifact(
            translation_id=str(uuid4()),
            idempotency_key=key,
            source_id=request.source_id,
            provider_id=request.provider_id,
            provider_item_id=request.provider_item_id,
            source_revision=request.source_revision,
            source_text_hash=request.source_text_hash,
            source_language=request.source_language,
            target_language=request.target_language,
            translated_text=None,
            engine_id=engine_id,
            engine_version=engine_version,
            glossary_version=glossary.version,
            translated_at=translated_at,
            quality_status="unavailable",
            review_status="pending",
            rights_attestation_json=attestation_json,
        )

    integrity = validate_translation_integrity(
        source_text, translated, protected_entities=protected_entities, glossary=glossary
    )
    artifact = TranslationArtifact(
        translation_id=str(uuid4()),
        idempotency_key=key,
        source_id=request.source_id,
        provider_id=request.provider_id,
        provider_item_id=request.provider_item_id,
        source_revision=request.source_revision,
        source_text_hash=request.source_text_hash,
        source_language=request.source_language,
        target_language=request.target_language,
        translated_text=translated,
        engine_id=engine_id,
        engine_version=engine_version,
        glossary_version=glossary.version,
        translated_at=translated_at,
        quality_status="integrity_passed" if integrity.valid else "integrity_failed",
        review_status="pending" if integrity.valid else "needs_review",
        rights_attestation_json=attestation_json,
    )
    return await repository.append_translation(artifact)


async def append_human_correction(
    repository: TranslationRepository,
    previous: TranslationArtifact,
    *,
    source_text: str,
    corrected_text: str,
    reviewer_id: str,
    now: datetime,
    protected_entities=(),
    glossary: Glossary | None = None,
    translation_permitted: bool | None = None,
    rights_attestation=None,
    trusted_public_keys=None,
) -> TranslationArtifact:
    """Append a human-reviewed translation revision; never mutate source or prior revision.

    A new derived translation revision requires explicit current permission;
    an earlier translation's authorization is not carried forward implicitly.
    """
    if translation_permitted is not True:
        raise PermissionError("human translation correction requires explicit permitted rights")
    from types import SimpleNamespace
    source_request = SimpleNamespace(
        provider_id=previous.provider_id,
        provider_item_id=previous.provider_item_id,
        source_revision=previous.source_revision,
        source_text_hash=previous.source_text_hash,
        target_language=previous.target_language,
    )
    attestation_json = verify_translation_rights_attestation(
        rights_attestation, source_request, trusted_public_keys, now=now
    )
    if not isinstance(reviewer_id, str) or not reviewer_id.strip():
        raise ValueError("reviewer_id must be a non-empty string")
    if not isinstance(corrected_text, str) or not corrected_text.strip():
        raise ValueError("corrected_text must be a non-empty string")
    if _sha256(source_text) != previous.source_text_hash:
        raise ValueError("human correction source does not match original source hash")
    integrity = validate_translation_integrity(
        source_text, corrected_text, protected_entities=protected_entities, glossary=glossary
    )
    if not integrity.valid:
        raise ValueError("human correction does not preserve protected source tokens")
    corrected_hash = _sha256(corrected_text)
    key_material = f"{previous.translation_id}:{corrected_hash}:{reviewer_id}".encode("utf-8")
    key = hashlib.sha256(key_material).hexdigest()
    existing = await repository.get_translation(key)
    if existing is not None:
        return existing
    artifact = TranslationArtifact(
        translation_id=str(uuid4()),
        idempotency_key=key,
        source_id=previous.source_id,
        provider_id=previous.provider_id,
        provider_item_id=previous.provider_item_id,
        source_revision=previous.source_revision,
        source_text_hash=previous.source_text_hash,
        source_language=previous.source_language,
        target_language=previous.target_language,
        translated_text=corrected_text,
        engine_id="human-review",
        engine_version="1",
        glossary_version=previous.glossary_version,
        translated_at=_utc_iso(now),
        quality_status="integrity_passed",
        review_status="human_reviewed",
        revision=previous.revision + 1,
        supersedes_translation_id=previous.translation_id,
        reviewer_id=reviewer_id,
        rights_attestation_json=attestation_json,
    )
    return await repository.append_translation(artifact)
