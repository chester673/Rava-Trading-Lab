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
        """Return predecessor-linked translation chains without cross-chain ranking.

        A human correction remains in the chain it supersedes even though its
        engine_id changes to "human-review". Invalid heads stay visible as
        suppression metadata so older artifacts cannot silently reappear.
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

        rows_by_id: dict[str, dict[str, Any]] = {}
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
            translation_id = row.get("translation_id")
            identity_fields = (
                row.get("target_language"), row.get("engine_id"),
                row.get("engine_version"), row.get("glossary_version"),
            )
            if (
                not isinstance(translation_id, str) or not translation_id.strip()
                or any(not isinstance(value, str) or not value.strip() for value in identity_fields)
                or type(row.get("revision")) is not int or row["revision"] < 1
            ):
                unattributed_suppressed_count += 1
                continue
            if translation_id in rows_by_id:
                unattributed_suppressed_count += 1
                continue
            rows_by_id[translation_id] = row

        root_cache: dict[str, tuple[str, bool]] = {}
        unattributed_chain_ids: set[str] = set()

        def resolve_root(translation_id: str, visiting: frozenset[str] = frozenset()):
            cached = root_cache.get(translation_id)
            if cached is not None:
                return cached
            row = rows_by_id[translation_id]
            if translation_id in visiting:
                unattributed_chain_ids.add(translation_id)
                result = (f"broken:{translation_id}", False)
                root_cache[translation_id] = result
                return result

            revision = row["revision"]
            predecessor_id = row.get("supersedes_translation_id")
            if revision == 1 and predecessor_id is None:
                valid_root = row.get("engine_id") != "human-review"
                if not valid_root:
                    unattributed_chain_ids.add(translation_id)
                result = (translation_id if valid_root else f"broken:{translation_id}", valid_root)
                root_cache[translation_id] = result
                return result
            if not isinstance(predecessor_id, str) or predecessor_id not in rows_by_id:
                unattributed_chain_ids.add(translation_id)
                result = (f"broken:{translation_id}", False)
                root_cache[translation_id] = result
                return result

            predecessor = rows_by_id[predecessor_id]
            root_id, parent_valid = resolve_root(
                predecessor_id, visiting | {translation_id}
            )
            same_source = all(
                row.get(field) == predecessor.get(field)
                for field in (
                    "provider_id", "provider_item_id", "source_revision",
                    "source_language", "target_language",
                    "source_title_hash", "source_body_hash",
                )
            )
            same_engine = all(
                row.get(field) == predecessor.get(field)
                for field in ("engine_id", "engine_version", "glossary_version")
            )
            # The reader role intentionally cannot SELECT reviewer_id.
            # The DB constraint requires it whenever either field is human_reviewed.
            human_correction = (
                row.get("engine_id") == "human-review"
                and row.get("title_quality_status") == "integrity_passed"
                and row.get("body_quality_status") == "integrity_passed"
                and row.get("title_review_status") == "human_reviewed"
                and row.get("body_review_status") == "human_reviewed"
            )
            engine_transition_valid = (
                (same_engine and (
                    row.get("engine_id") != "human-review" or human_correction
                ))
                or (not same_engine and human_correction)
            )
            chain_valid = (
                predecessor["revision"] == revision - 1
                and same_source
                and engine_transition_valid
                and parent_valid
            )
            # Keep a malformed child attached to its known predecessor root
            # and invalidate that root; never expose the predecessor as a
            # fallback candidate when a linked newer artifact is corrupt.
            result = (root_id, chain_valid)
            root_cache[translation_id] = result
            return result

        grouped: dict[str, list[dict[str, Any]]] = {}
        group_valid: dict[str, bool] = {}
        for translation_id, row in rows_by_id.items():
            root_id, chain_valid = resolve_root(translation_id)
            grouped.setdefault(root_id, []).append(row)
            group_valid[root_id] = group_valid.get(root_id, True) and chain_valid
        unattributed_suppressed_count += len(unattributed_chain_ids)

        lineages = []
        for root_id, lineage_rows in sorted(grouped.items()):
            lineage_rows.sort(key=lambda row: row["revision"])
            head = lineage_rows[-1]
            head_revision = head["revision"]
            duplicate_revisions = len({
                row["revision"] for row in lineage_rows
            }) != len(lineage_rows)
            chain_valid = group_valid[root_id] and not duplicate_revisions
            lineage_material = json.dumps(
                [provider_id, provider_item_id, source_revision, root_id],
                ensure_ascii=False, separators=(",", ":"),
            ).encode("utf-8")
            lineage_id = hashlib.sha256(lineage_material).hexdigest()

            state = "suppressed"
            reason = None
            candidate = None
            if head.get("source_contract_version") != SOURCE_CONTRACT_VERSION:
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
            elif not chain_valid:
                reason = "broken_lineage"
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
                "lineage_id": lineage_id, "root_translation_id": root_id,
                "target_language": head.get("target_language"),
                "engine_id": head.get("engine_id"),
                "engine_version": head.get("engine_version"),
                "glossary_version": head.get("glossary_version"),
                "head_translation_id": str(head.get("translation_id")),
                "head_revision": head_revision, "head_state": state,
                "suppression_reason": reason, "candidate": candidate,
            })

        if unattributed_suppressed_count:
            # An artifact that cannot be assigned to a trustworthy chain may
            # be a newer/corrupt head. Block every candidate for this revision.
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
