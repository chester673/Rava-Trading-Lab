"""Asyncpg-backed append-only persistence for translation artifacts."""
from __future__ import annotations

from datetime import datetime
import json
from uuid import UUID

from translation import TranslationArtifact, TranslationRequest
from rights_attestation import verify_translation_rights_attestation


def _timestamp(value: str) -> datetime:
    if not isinstance(value, str):
        raise ValueError("translated_at must be an ISO timestamp")
    parsed = datetime.fromisoformat(value[:-1] + "+00:00" if value.endswith("Z") else value)
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("translated_at must include a timezone")
    return parsed


def _artifact_from_row(row) -> TranslationArtifact:
    return TranslationArtifact(
        translation_id=str(row["translation_id"]),
        idempotency_key=row["idempotency_key"].strip(),
        source_id=row["source_id"],
        provider_id=row["provider_id"],
        provider_item_id=row["provider_item_id"],
        source_revision=row["source_revision"],
        source_text_hash=row["source_text_hash"].strip(),
        source_language=row["source_language"],
        target_language=row["target_language"],
        translated_text=row["translated_text"],
        engine_id=row["engine_id"],
        engine_version=row["engine_version"],
        glossary_version=row["glossary_version"],
        translated_at=row["translated_at"].isoformat().replace("+00:00", "Z"),
        quality_status=row["quality_status"],
        review_status=row["review_status"],
        revision=row["revision"],
        supersedes_translation_id=(
            str(row["supersedes_translation_id"])
            if row["supersedes_translation_id"] is not None else None
        ),
        reviewer_id=row["reviewer_id"],
        rights_attestation_json=(
            json.dumps(
                json.loads(row["rights_attestation"])
                if isinstance(row["rights_attestation"], str) else row["rights_attestation"],
                sort_keys=True, ensure_ascii=False, separators=(",", ":"),
            )
            if row["rights_attestation"] is not None else None
        ),
    )


class PostgresTranslationRepository:
    """Persists immutable translation artifacts with idempotent append semantics."""

    def __init__(self, pool, *, trusted_public_keys=None):
        self._pool = pool
        self._trusted_public_keys = trusted_public_keys

    async def get_translation(self, idempotency_key: str) -> TranslationArtifact | None:
        async with self._pool.acquire() as connection:
            row = await connection.fetchrow(
                """
                SELECT translation_id, idempotency_key, source_id, provider_id, provider_item_id, source_revision,
                       source_text_hash, source_language, target_language,
                       translated_text, engine_id, engine_version, glossary_version,
                       translated_at, quality_status, review_status, revision,
                       supersedes_translation_id, reviewer_id, rights_attestation
                FROM rni_news_translations
                WHERE idempotency_key = $1
                """,
                idempotency_key,
            )
        return _artifact_from_row(row) if row is not None else None

    async def append_translation(self, artifact: TranslationArtifact) -> TranslationArtifact:
        if not isinstance(artifact.rights_attestation_json, str):
            raise ValueError("translation requires a persisted signed rights attestation")
        try:
            envelope = json.loads(artifact.rights_attestation_json)
        except (TypeError, json.JSONDecodeError) as exc:
            raise ValueError("translation rights attestation must be valid JSON") from exc
        if (
            not isinstance(envelope, dict)
            or set(envelope) != {"payloadType", "payload", "signatures"}
            or envelope.get("payloadType") != "application/vnd.in-toto+json"
            or not isinstance(envelope.get("payload"), str)
            or not isinstance(envelope.get("signatures"), list)
            or len(envelope["signatures"]) != 1
        ):
            raise ValueError("translation rights attestation must be a DSSE envelope")
        request = TranslationRequest(
            source_id=artifact.source_id,
            provider_id=artifact.provider_id,
            provider_item_id=artifact.provider_item_id,
            source_revision=artifact.source_revision,
            source_text_hash=artifact.source_text_hash,
            source_language=artifact.source_language,
            target_language=artifact.target_language,
        )
        canonical_rights_attestation = verify_translation_rights_attestation(
            envelope, request, self._trusted_public_keys
        )
        try:
            translation_id = UUID(artifact.translation_id)
            supersedes_id = (
                UUID(artifact.supersedes_translation_id)
                if artifact.supersedes_translation_id is not None else None
            )
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("translation IDs must be valid UUIDs") from exc
        translated_at = _timestamp(artifact.translated_at)

        async with self._pool.acquire() as connection:
            async with connection.transaction():
                await connection.execute(
                    """
                    INSERT INTO rni_news_translations (
                        translation_id, idempotency_key, source_id, provider_id,
                        provider_item_id, source_revision, source_text_hash,
                        source_language, target_language,
                        translated_text, engine_id, engine_version, glossary_version,
                        translated_at, quality_status, review_status, revision,
                        supersedes_translation_id, reviewer_id, rights_attestation
                    )
                    VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13,
                            $14, $15, $16, $17, $18, $19, $20::jsonb)
                    ON CONFLICT (idempotency_key) DO NOTHING
                    """,
                    translation_id,
                    artifact.idempotency_key,
                    artifact.source_id,
                    artifact.provider_id,
                    artifact.provider_item_id,
                    artifact.source_revision,
                    artifact.source_text_hash,
                    artifact.source_language,
                    artifact.target_language,
                    artifact.translated_text,
                    artifact.engine_id,
                    artifact.engine_version,
                    artifact.glossary_version,
                    translated_at,
                    artifact.quality_status,
                    artifact.review_status,
                    artifact.revision,
                    supersedes_id,
                    artifact.reviewer_id,
                    canonical_rights_attestation,
                )
                row = await connection.fetchrow(
                    """
                    SELECT translation_id, idempotency_key, source_id, provider_id, provider_item_id, source_revision,
                           source_text_hash, source_language, target_language,
                           translated_text, engine_id, engine_version, glossary_version,
                           translated_at, quality_status, review_status, revision,
                           supersedes_translation_id, reviewer_id, rights_attestation
                    FROM rni_news_translations
                    WHERE idempotency_key = $1
                    """,
                    artifact.idempotency_key,
                )
                if row is None:
                    raise RuntimeError("translation insert did not produce a readable row")
                stored = _artifact_from_row(row)
                comparable = (
                    "source_id", "provider_id", "provider_item_id",
                    "source_revision", "source_text_hash",
                    "source_language", "target_language", "translated_text",
                    "engine_id", "engine_version", "glossary_version",
                    "quality_status", "review_status", "revision",
                    "supersedes_translation_id", "reviewer_id",
                )
                if (
                    any(getattr(stored, field) != getattr(artifact, field) for field in comparable)
                    or stored.rights_attestation_json != canonical_rights_attestation
                ):
                    raise ValueError("translation idempotency key reused with conflicting artifact")
                return stored
