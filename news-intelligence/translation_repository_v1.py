"""PostgreSQL persistence for RNI canonical title/body translation v1."""
from __future__ import annotations

from datetime import datetime
import base64
import json
import hashlib
from uuid import UUID

from rights_attestation import verify_translation_rights_attestation_v2
from translation_v1 import TranslationFieldsArtifact, TranslationFieldsRequest
from translation_permit_service import TranslationPermit


def _timestamp(value: str) -> datetime:
    if not isinstance(value, str):
        raise ValueError("translated_at must be an ISO timestamp")
    parsed = datetime.fromisoformat(value[:-1] + "+00:00" if value.endswith("Z") else value)
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("translated_at must include a timezone")
    return parsed


def _artifact(row) -> TranslationFieldsArtifact:
    envelope = row["rights_attestation"]
    if isinstance(envelope, str):
        envelope = json.loads(envelope)
    return TranslationFieldsArtifact(
        translation_id=str(row["translation_id"]),
        idempotency_key=row["idempotency_key"].strip(),
        source_id=row["source_id"],
        provider_id=row["provider_id"],
        provider_item_id=row["provider_item_id"],
        source_revision=row["source_revision"],
        source_contract_version=row["source_contract_version"],
        source_title_hash=row["source_title_hash"].strip(),
        source_body_hash=row["source_body_hash"].strip(),
        source_language=row["source_language"],
        target_language=row["target_language"],
        translated_title=row["translated_title"],
        translated_body=row["translated_body"],
        engine_id=row["engine_id"],
        engine_version=row["engine_version"],
        glossary_version=row["glossary_version"],
        translated_at=row["translated_at"].isoformat().replace("+00:00", "Z"),
        title_quality_status=row["title_quality_status"],
        body_quality_status=row["body_quality_status"],
        title_review_status=row["title_review_status"],
        body_review_status=row["body_review_status"],
        revision=row["revision"],
        supersedes_translation_id=(
            str(row["supersedes_translation_id"])
            if row["supersedes_translation_id"] is not None else None
        ),
        reviewer_id=row["reviewer_id"],
        rights_attestation_json=json.dumps(
            envelope, sort_keys=True, ensure_ascii=False, separators=(",", ":")
        ),
    )


_COLUMNS = """
    translation_id, idempotency_key, source_id, provider_id, provider_item_id,
    source_revision, source_contract_version, source_title_hash, source_body_hash,
    source_language, target_language, translated_title, translated_body,
    engine_id, engine_version, glossary_version, translated_at,
    title_quality_status, body_quality_status, title_review_status,
    body_review_status, revision, supersedes_translation_id, reviewer_id,
    rights_attestation
"""


class PostgresTranslationV1Repository:
    """Append-only v1 writer; verifies signed evidence before opening a DB connection."""

    def __init__(self, pool, *, trusted_public_keys=None):
        self._pool = pool
        self._trusted_public_keys = trusted_public_keys

    async def get_translation_v1(self, idempotency_key: str):
        async with self._pool.acquire() as connection:
            row = await connection.fetchrow(
                f"SELECT {_COLUMNS} FROM public.rni_news_translations "
                "WHERE idempotency_key = $1 AND source_contract_version = $2",
                idempotency_key, "rni-canonical-source-v1",
            )
        return _artifact(row) if row is not None else None

    async def append_translation_v1(self, artifact: TranslationFieldsArtifact, *, permit: TranslationPermit | None = None):
        if not isinstance(artifact, TranslationFieldsArtifact):
            raise TypeError("artifact must be a TranslationFieldsArtifact")
        if artifact.source_contract_version != "rni-canonical-source-v1":
            raise ValueError("unsupported translation source contract")
        if not isinstance(artifact.rights_attestation_json, str):
            raise ValueError("v1 translation requires signed rights evidence")
        if not isinstance(permit, TranslationPermit):
            raise PermissionError("v1 translation persistence requires a consumed one-time permit")
        if permit.operation_id != artifact.idempotency_key:
            raise PermissionError("translation permit is bound to a different operation")
        try:
            envelope = json.loads(artifact.rights_attestation_json)
        except (TypeError, json.JSONDecodeError) as exc:
            raise ValueError("v1 rights attestation must be valid JSON") from exc
        request = TranslationFieldsRequest(
            source_id=artifact.source_id,
            provider_id=artifact.provider_id,
            provider_item_id=artifact.provider_item_id,
            source_revision=artifact.source_revision,
            source_title_hash=artifact.source_title_hash,
            source_body_hash=artifact.source_body_hash,
            source_language=artifact.source_language,
            target_language=artifact.target_language,
        )
        try:
            signed_payload = json.loads(base64.b64decode(
                envelope["payload"], validate=True
            ))
            operation_kind = signed_payload["predicate"]["scope"]["operation_kind"]
        except (KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
            raise PermissionError("translation artifact lacks a signed operation kind") from exc
        canonical_attestation = verify_translation_rights_attestation_v2(
            envelope, request, self._trusted_public_keys,
            operation_kind=operation_kind,
        )
        if permit.operation_kind != operation_kind:
            raise PermissionError("translation permit kind does not match signed artifact scope")
        try:
            translation_id = UUID(artifact.translation_id)
            supersedes_id = (
                UUID(artifact.supersedes_translation_id)
                if artifact.supersedes_translation_id is not None else None
            )
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("translation IDs must be valid UUIDs") from exc
        translated_at = _timestamp(artifact.translated_at)

        if artifact.translated_title is None or artifact.translated_body is None:
            if artifact.translated_title is not None or artifact.translated_body is not None:
                raise ValueError("v1 translation output must be a complete title/body pair")
            if (
                artifact.title_quality_status != "unavailable"
                or artifact.body_quality_status != "unavailable"
                or artifact.title_review_status != "pending"
                or artifact.body_review_status != "pending"
            ):
                raise ValueError("unavailable v1 pair must have unavailable/pending statuses")
        else:
            if (
                not artifact.translated_title.strip()
                or not artifact.translated_body.strip()
                or artifact.title_quality_status == "unavailable"
                or artifact.body_quality_status == "unavailable"
            ):
                raise ValueError("v1 translation pair or field statuses are invalid")

        quality_status = (
            "unavailable"
            if artifact.title_quality_status == artifact.body_quality_status == "unavailable"
            else "integrity_failed"
            if "integrity_failed" in (artifact.title_quality_status, artifact.body_quality_status)
            else "integrity_passed"
        )
        review_status = (
            "human_reviewed"
            if artifact.title_review_status == artifact.body_review_status == "human_reviewed"
            else "needs_review"
            if "needs_review" in (artifact.title_review_status, artifact.body_review_status)
            else "pending"
        )

        async with self._pool.acquire() as connection:
            async with connection.transaction():
                artifact_payload = {
                    "translation_id": artifact.translation_id,
                    "idempotency_key": artifact.idempotency_key,
                    "source_id": artifact.source_id,
                    "provider_id": artifact.provider_id,
                    "provider_item_id": artifact.provider_item_id,
                    "source_revision": artifact.source_revision,
                    "source_contract_version": artifact.source_contract_version,
                    "source_title_hash": artifact.source_title_hash,
                    "source_body_hash": artifact.source_body_hash,
                    "source_language": artifact.source_language,
                    "target_language": artifact.target_language,
                    "translated_title": artifact.translated_title,
                    "translated_body": artifact.translated_body,
                    "engine_id": artifact.engine_id,
                    "engine_version": artifact.engine_version,
                    "glossary_version": artifact.glossary_version,
                    "translated_at": artifact.translated_at,
                    "title_quality_status": artifact.title_quality_status,
                    "body_quality_status": artifact.body_quality_status,
                    "title_review_status": artifact.title_review_status,
                    "body_review_status": artifact.body_review_status,
                    "revision": artifact.revision,
                    "supersedes_translation_id": artifact.supersedes_translation_id,
                    "reviewer_id": artifact.reviewer_id,
                }
                async with connection.transaction():
                    await connection.fetchval(
                        """
                        SELECT public.rni_finalize_translation_permit(
                            $1::uuid, $2::text, $3::jsonb, $4::text,
                            $5::jsonb, $6::text, $7::text
                        )
                        """,
                        UUID(permit.permit_id), permit.operation_id,
                        json.dumps(artifact_payload, ensure_ascii=False, separators=(",", ":")),
                        hashlib.sha256(canonical_attestation.encode("utf-8")).hexdigest(),
                        json.dumps(envelope, ensure_ascii=False, separators=(",", ":")),
                        "translation-writer", permit.operation_id,
                    )
                row = await connection.fetchrow(
                    f"SELECT {_COLUMNS} FROM public.rni_news_translations "
                    "WHERE idempotency_key = $1 AND source_contract_version = $2",
                    artifact.idempotency_key, "rni-canonical-source-v1",
                )
                if row is None:
                    raise RuntimeError("v1 translation insert did not produce a readable row")
                stored = _artifact(row)
                comparable = (
                    "translation_id", "source_id", "provider_id", "provider_item_id", "source_revision",
                    "source_contract_version", "source_title_hash", "source_body_hash",
                    "source_language", "target_language", "translated_title", "translated_body",
                    "engine_id", "engine_version", "glossary_version",
                    "title_quality_status", "body_quality_status",
                    "title_review_status", "body_review_status", "revision",
                    "supersedes_translation_id", "reviewer_id",
                )
                if (
                    any(getattr(stored, field) != getattr(artifact, field) for field in comparable)
                    or stored.rights_attestation_json != canonical_attestation
                ):
                    raise ValueError("v1 idempotency key reused with conflicting artifact")
                return stored
