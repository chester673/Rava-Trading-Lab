"""Fail-closed, read-only RNI query service and PostgreSQL adapter.

The service never infers provider permissions. Source storage and display must
both be explicitly permitted; translations additionally require translation
permission for the exact source revision.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any

from source_contract import SOURCE_CONTRACT_VERSION, canonical_source_fields


# Public article response is intentionally pinned to the canonical article contract.
# Database JSONB may contain extra operational fields; those are never API output.
_ARTICLE_RESPONSE_FIELDS = (
    "schema_version", "article_id", "provider_id", "provider_item_id",
    "revision_id", "revision_sequence", "supersedes_revision_id",
    "source_language", "headline", "body", "canonical_url", "content_hash",
    "published_at", "provider_updated_at", "first_seen_at", "available_at",
    "ingested_at", "timestamp_provenance", "rights_classification",
)


class NewsReadAccessError(PermissionError):
    """Raised when a source is absent or its recorded rights do not permit access."""


_TIMESTAMP_PROVENANCE_FIELDS = frozenset({
    "published_at", "provider_updated_at", "first_seen_at",
    "available_at", "ingested_at",
})
_TIMESTAMP_PROVENANCE_DETAIL_FIELDS = frozenset({
    "raw", "utc", "offset_seconds",
})


def _project_timestamp_provenance(value: Any) -> dict[str, dict[str, Any]]:
    """Validate and project nested timestamp provenance without storage extras."""
    if not isinstance(value, dict):
        raise NewsReadAccessError("timestamp provenance is invalid")
    if set(value) - _TIMESTAMP_PROVENANCE_FIELDS:
        raise NewsReadAccessError("timestamp provenance contains unsupported fields")

    projected = {}
    for field, details in value.items():
        if (
            not isinstance(details, dict)
            or set(details) != _TIMESTAMP_PROVENANCE_DETAIL_FIELDS
            or not isinstance(details.get("raw"), str)
            or not details["raw"].strip()
            or not isinstance(details.get("utc"), str)
            or not details["utc"].strip()
            or type(details.get("offset_seconds")) is not int
        ):
            raise NewsReadAccessError("timestamp provenance details are invalid")
        projected[field] = {
            "raw": details["raw"],
            "utc": details["utc"],
            "offset_seconds": details["offset_seconds"],
        }
    return projected


def _identity(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} must be a non-empty string")
    return value.strip()


def _record_rights(record: dict[str, Any]) -> dict[str, str]:
    rights = record.get("rights_classification")
    if not isinstance(rights, dict):
        raise NewsReadAccessError("source rights are unavailable")
    required = {"collection", "storage", "translation", "display", "redistribution"}
    allowed = required | {"internal_research"}
    if not required.issubset(rights) or set(rights) - allowed:
        raise NewsReadAccessError("source rights are incomplete")
    states = {"permitted", "prohibited", "limited", "unknown", "unverified"}
    if any(not isinstance(value, str) or value not in states for value in rights.values()):
        raise NewsReadAccessError("source rights are invalid")
    return {field: rights.get(field, "unknown") for field in allowed}


def _require_source(record: dict[str, Any], provider_id: str, item_id: str) -> dict[str, str]:
    if not isinstance(record, dict):
        raise NewsReadAccessError("news item not found")
    if record.get("provider_id") != provider_id or record.get("provider_item_id") != item_id:
        raise NewsReadAccessError("news item not found")
    rights = _record_rights(record)
    if any(
        rights[field] != "permitted"
        for field in ("collection", "storage", "display", "redistribution")
    ):
        raise NewsReadAccessError("source is not licensed for API distribution")
    return rights


class NewsReadService:
    """Small application service with no write methods or execution authority."""

    def __init__(self, repository):
        self._repository = repository

    async def get_article(
        self, provider_id: str, provider_item_id: str, revision_id: str | None = None
    ) -> dict[str, Any]:
        provider_id = _identity(provider_id, "provider_id")
        provider_item_id = _identity(provider_item_id, "provider_item_id")
        if revision_id is not None:
            revision_id = _identity(revision_id, "revision_id")
        record = await self._repository.get_revision(provider_id, provider_item_id, revision_id)
        rights = _require_source(record, provider_id, provider_item_id)
        if revision_id is not None and record.get("revision_id") != revision_id:
            raise NewsReadAccessError("news item not found")
        # Explicit projection prevents internal JSONB fields from crossing the
        # HTTP boundary, while preserving all fields in the canonical article
        # contract (including optional revision lineage).
        response = {
            key: record[key]
            for key in _ARTICLE_RESPONSE_FIELDS
            if key in record
        }
        if "timestamp_provenance" in response:
            response["timestamp_provenance"] = _project_timestamp_provenance(
                response["timestamp_provenance"]
            )
        response["rights_classification"] = rights
        return response

    async def get_translations(
        self, provider_id: str, provider_item_id: str, source_revision: str
    ) -> list[dict[str, Any]]:
        provider_id = _identity(provider_id, "provider_id")
        provider_item_id = _identity(provider_item_id, "provider_item_id")
        source_revision = _identity(source_revision, "source_revision")
        record = await self._repository.get_revision(
            provider_id, provider_item_id, source_revision
        )
        rights = _require_source(record, provider_id, provider_item_id)
        if record.get("revision_id") != source_revision:
            raise NewsReadAccessError("source revision not found")
        if rights["translation"] != "permitted":
            raise NewsReadAccessError("source is not licensed for translation display")

        rows = await self._repository.list_translations(
            provider_id, provider_item_id, source_revision
        )
        try:
            source_fields = canonical_source_fields(
                record.get("headline", record.get("title_text")),
                record.get("body", record.get("body_text")),
            )
        except (TypeError, ValueError):
            source_fields = None
        result = []
        for row in rows:
            if (
                not isinstance(row, dict)
                or row.get("provider_id") != provider_id
                or row.get("provider_item_id") != provider_item_id
                or row.get("source_revision") != source_revision
            ):
                continue
            if row.get("source_contract_version") == SOURCE_CONTRACT_VERSION:
                if (
                    source_fields is None
                    or row.get("source_title_hash") != source_fields.title_sha256
                    or row.get("source_body_hash") != source_fields.body_sha256
                    or not isinstance(row.get("translated_title"), str)
                    or not row.get("translated_title", "").strip()
                    or not isinstance(row.get("translated_body"), str)
                    or not row.get("translated_body", "").strip()
                ):
                    continue
            elif row.get("source_contract_version") is not None:
                # Unknown future contracts are never silently interpreted as legacy.
                continue
            # Explicit response projection: never leak DB internals or source text.
            result.append({
                key: row.get(key) for key in (
                    "translation_id", "source_revision", "source_contract_version",
                    "source_text_hash", "source_title_hash", "source_body_hash",
                    "source_language", "target_language", "translated_title",
                    "translated_body", "title_quality_status", "body_quality_status",
                    "title_review_status", "body_review_status", "translated_text",
                    "engine_id", "engine_version", "glossary_version",
                    "translated_at", "quality_status", "review_status",
                    "revision", "supersedes_translation_id",
                )
            })
        return result


    async def get_translation_lineages(
        self, provider_id: str, provider_item_id: str, source_revision: str
    ) -> dict[str, Any]:
        """Return lineage-local heads without choosing between engines/glossaries.

        Invalid newest heads remain visible as suppressed metadata so a client
        cannot silently downgrade to an older artifact in the same lineage.
        """
        provider_id = _identity(provider_id, "provider_id")
        provider_item_id = _identity(provider_item_id, "provider_item_id")
        source_revision = _identity(source_revision, "source_revision")
        record = await self._repository.get_revision(
            provider_id, provider_item_id, source_revision
        )
        rights = _require_source(record, provider_id, provider_item_id)
        if record.get("revision_id") != source_revision:
            raise NewsReadAccessError("source revision not found")
        if rights["translation"] != "permitted":
            raise NewsReadAccessError("source is not licensed for translation display")

        rows = await self._repository.list_translations(
            provider_id, provider_item_id, source_revision
        )
        try:
            source_fields = canonical_source_fields(
                record.get("headline", record.get("title_text")),
                record.get("body", record.get("body_text")),
            )
        except (TypeError, ValueError):
            source_fields = None

        grouped: dict[tuple[str, str, str, str], list[dict[str, Any]]] = {}
        unattributed_suppressed_count = 0
        for row in rows:
            if (
                not isinstance(row, dict)
                or row.get("provider_id") != provider_id
                or row.get("provider_item_id") != provider_item_id
                or row.get("source_revision") != source_revision
            ):
                unattributed_suppressed_count += 1
                continue
            identity = (
                row.get("target_language"), row.get("engine_id"),
                row.get("engine_version"), row.get("glossary_version"),
            )
            if any(not isinstance(value, str) or not value.strip() for value in identity):
                unattributed_suppressed_count += 1
                continue
            grouped.setdefault(identity, []).append(row)

        lineages = []
        for identity, lineage_rows in sorted(grouped.items()):
            target_language, engine_id, engine_version, glossary_version = identity
            lineage_material = json.dumps(
                [provider_id, provider_item_id, source_revision, *identity],
                ensure_ascii=False, separators=(",", ":"),
            ).encode("utf-8")
            lineage_id = hashlib.sha256(lineage_material).hexdigest()
            valid_revision_rows = [
                row for row in lineage_rows
                if type(row.get("revision")) is int and row["revision"] > 0
            ]
            if len(valid_revision_rows) != len(lineage_rows):
                lineages.append({
                    "lineage_id": lineage_id, "target_language": target_language,
                    "engine_id": engine_id, "engine_version": engine_version,
                    "glossary_version": glossary_version, "head_translation_id": None,
                    "head_revision": None, "head_state": "suppressed",
                    "suppression_reason": "invalid_revision", "candidate": None,
                })
                continue

            valid_revision_rows.sort(key=lambda row: row["revision"])
            head = valid_revision_rows[-1]
            head_revision = head["revision"]
            duplicate_revisions = len({
                row["revision"] for row in valid_revision_rows
            }) != len(valid_revision_rows)
            chain_valid = not duplicate_revisions
            previous = None
            if chain_valid:
                for expected_revision, row in enumerate(valid_revision_rows, start=1):
                    expected_predecessor = (
                        previous.get("translation_id") if previous is not None else None
                    )
                    if (
                        row["revision"] != expected_revision
                        or row.get("supersedes_translation_id") != expected_predecessor
                    ):
                        chain_valid = False
                        break
                    previous = row

            state = "suppressed"
            reason = None
            candidate = None
            if not chain_valid:
                reason = "broken_lineage"
            elif head.get("source_contract_version") != SOURCE_CONTRACT_VERSION:
                reason = "unsupported_source_contract"
            elif source_fields is None:
                reason = "source_fields_unavailable"
            elif (
                head.get("source_title_hash") != source_fields.title_sha256
                or head.get("source_body_hash") != source_fields.body_sha256
            ):
                reason = "source_hash_mismatch"
            elif (
                not isinstance(record.get("source_language"), str)
                or not record["source_language"].strip()
                or head.get("source_language") != record["source_language"]
            ):
                reason = "source_language_mismatch"
            elif (
                not isinstance(head.get("translated_title"), str)
                or not head["translated_title"].strip()
                or not isinstance(head.get("translated_body"), str)
                or not head["translated_body"].strip()
            ):
                reason = "translation_fields_unavailable"
            elif (
                head.get("title_quality_status") == "integrity_failed"
                or head.get("body_quality_status") == "integrity_failed"
            ):
                state, reason = "integrity_failed", "field_integrity_failed"
            elif (
                head.get("title_quality_status") != "integrity_passed"
                or head.get("body_quality_status") != "integrity_passed"
                or head.get("title_review_status") not in {"pending", "needs_review", "human_reviewed"}
                or head.get("body_review_status") not in {"pending", "needs_review", "human_reviewed"}
            ):
                reason = "unknown_quality_or_review_state"
            elif (
                head.get("title_review_status") != "human_reviewed"
                or head.get("body_review_status") != "human_reviewed"
            ):
                state, reason = "pending_review", "human_review_required"
            else:
                state = "eligible"
                candidate = {
                    key: head.get(key) for key in (
                        "translation_id", "source_revision", "source_contract_version",
                        "source_title_hash", "source_body_hash", "source_language",
                        "target_language", "translated_title", "translated_body",
                        "title_quality_status", "body_quality_status",
                        "title_review_status", "body_review_status", "engine_id",
                        "engine_version", "glossary_version", "translated_at",
                        "revision", "supersedes_translation_id",
                    )
                }

            lineages.append({
                "lineage_id": lineage_id, "target_language": target_language,
                "engine_id": engine_id, "engine_version": engine_version,
                "glossary_version": glossary_version,
                "head_translation_id": str(head.get("translation_id"))
                    if head.get("translation_id") is not None else None,
                "head_revision": head_revision, "head_state": state,
                "suppression_reason": reason, "candidate": candidate,
            })

        if unattributed_suppressed_count:
            # An artifact that cannot be assigned to a trustworthy lineage may
            # be a newer/corrupt head. Block every candidate rather than risk
            # presenting an older artifact as current.
            for lineage in lineages:
                lineage["head_state"] = "suppressed"
                lineage["suppression_reason"] = "unattributed_artifact_present"
                lineage["candidate"] = None

        return {
            "schema_version": "rni-translation-lineages-v1",
            "source_revision": source_revision,
            "lineages": lineages,
            "unattributed_suppressed_count": unattributed_suppressed_count,
            "selection_blocked": bool(unattributed_suppressed_count),
        }


class PostgresNewsReadRepository:
    """Parameterized read-only queries over the RNI PostgreSQL schema."""

    def __init__(self, pool):
        self._pool = pool

    async def get_revision(
        self, provider_id: str, provider_item_id: str, revision_id: str | None = None
    ) -> dict[str, Any] | None:
        async with self._pool.acquire() as connection:
            if revision_id is None:
                row = await connection.fetchrow(
                    """
                    SELECT provider_id, provider_item_id, revision_id,
                           revision_sequence, supersedes_revision_id,
                           content_hash, record
                    FROM rni_news_revisions
                    WHERE provider_id = $1 AND provider_item_id = $2
                    ORDER BY revision_sequence DESC
                    LIMIT 1
                    """,
                    provider_id, provider_item_id,
                )
            else:
                row = await connection.fetchrow(
                    """
                    SELECT provider_id, provider_item_id, revision_id,
                           revision_sequence, supersedes_revision_id,
                           content_hash, record
                    FROM rni_news_revisions
                    WHERE provider_id = $1 AND provider_item_id = $2
                      AND revision_id = $3
                    """,
                    provider_id, provider_item_id, revision_id,
                )
        if row is None:
            return None
        record = row["record"]
        if isinstance(record, str):
            try:
                record = json.loads(record)
            except json.JSONDecodeError as exc:
                raise NewsReadAccessError("stored source record is invalid") from exc
        if not isinstance(record, dict):
            raise NewsReadAccessError("stored source record is invalid")

        # Relational columns are authoritative for filtering and foreign-key
        # identity. Reject JSONB whose duplicated immutable identity/lineage
        # fields disagree, including when the caller asks for the latest row.
        for field in (
            "provider_id", "provider_item_id", "revision_id",
            "revision_sequence", "supersedes_revision_id", "content_hash",
        ):
            relational_value = row[field]
            record_value = record.get(field)
            if (
                type(record_value) is not type(relational_value)
                or record_value != relational_value
            ):
                raise NewsReadAccessError("stored source record identity is invalid")
        return dict(record)

    async def list_translations(
        self, provider_id: str, provider_item_id: str, source_revision: str
    ) -> list[dict[str, Any]]:
        async with self._pool.acquire() as connection:
            rows = await connection.fetch(
                """
                SELECT translation_id, provider_id, provider_item_id, source_revision,
                       source_contract_version, source_title_hash, source_body_hash,
                       source_text_hash, source_language, target_language,
                       translated_title, translated_body, title_quality_status,
                       body_quality_status, title_review_status, body_review_status,
                       translated_text, engine_id, engine_version, glossary_version,
                       translated_at, quality_status, review_status, revision,
                       supersedes_translation_id
                FROM rni_news_translations
                WHERE provider_id = $1 AND provider_item_id = $2
                  AND source_revision = $3
                ORDER BY revision DESC, translated_at DESC
                """,
                provider_id, provider_item_id, source_revision,
            )
        return [
            {
                **dict(row),
                "translation_id": str(row["translation_id"]),
                "supersedes_translation_id": (
                    str(row["supersedes_translation_id"])
                    if row["supersedes_translation_id"] is not None else None
                ),
                "translated_at": row["translated_at"].isoformat().replace("+00:00", "Z"),
            }
            for row in rows
        ]
