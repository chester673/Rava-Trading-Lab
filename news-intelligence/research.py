"""Deterministic point-in-time news research snapshots.

This module is pure and read-only. It consumes preloaded repository candidates;
it never performs network I/O, calls a model/provider, mutates source records,
or has access to trading/order interfaces.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import Decimal
from hashlib import sha256
import json
from types import MappingProxyType
from typing import Any, Mapping

from source_contract import SOURCE_CONTRACT_VERSION, canonical_source_fields


@dataclass(frozen=True)
class NewsResearchQuery:
    instrument_id: str
    decision_time: datetime
    mode: str = "strict_point_in_time"

    def __post_init__(self):
        if not isinstance(self.instrument_id, str) or not self.instrument_id.strip():
            raise ValueError("instrument_id must be a non-empty string")
        if (
            not isinstance(self.decision_time, datetime)
            or self.decision_time.tzinfo is None
            or self.decision_time.utcoffset() is None
        ):
            raise ValueError("decision_time must be timezone-aware")
        if not isinstance(self.mode, str) or self.mode not in {"strict_point_in_time", "historical_estimate"}:
            raise ValueError("unsupported point-in-time query mode")


@dataclass(frozen=True)
class NewsResearchSnapshot:
    items: tuple[Mapping[str, Any], ...]
    availability_cutoff: str
    source_coverage: tuple[Mapping[str, Any], ...]
    limitations: tuple[str, ...]
    dataset_version: str


def _parse_time(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str) and value.strip():
        try:
            parsed = datetime.fromisoformat(
                value[:-1] + "+00:00" if value.endswith(("Z", "z")) else value
            )
        except ValueError:
            return None
    else:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    return parsed.astimezone(timezone.utc)


def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _freeze(value: Any):
    if isinstance(value, dict):
        return MappingProxyType({key: _freeze(item) for key, item in value.items()})
    if isinstance(value, list):
        return tuple(_freeze(item) for item in value)
    if isinstance(value, tuple):
        return tuple(_freeze(item) for item in value)
    return value


def _jsonable(value: Any):
    if isinstance(value, Mapping):
        return {key: _jsonable(item) for key, item in value.items()}
    if isinstance(value, (tuple, list)):
        return [_jsonable(item) for item in value]
    if isinstance(value, datetime):
        return _iso(value)
    if isinstance(value, Decimal):
        return format(value, "f")
    if hasattr(value, "hex") and value.__class__.__name__ == "UUID":
        return str(value)
    return value


def _at_or_before(value: Any, cutoff: datetime) -> bool:
    parsed = _parse_time(value)
    return parsed is not None and parsed <= cutoff


def _derivative_at_or_before(item: Any, cutoff: datetime, *fields: str) -> bool:
    if not isinstance(item, dict):
        return False
    for field in fields:
        if not _at_or_before(item.get(field), cutoff):
            return False
    return True


_RESEARCH_TRANSLATION_FIELDS = frozenset({
    "translation_id", "provider_id", "provider_item_id", "source_revision",
    "source_contract_version", "source_title_hash", "source_body_hash",
    "source_text_hash", "source_language", "target_language",
    "translated_title", "translated_body", "title_quality_status",
    "body_quality_status", "title_review_status", "body_review_status",
    "translated_text", "engine_id", "engine_version", "glossary_version",
    "translated_at", "created_at", "quality_status", "review_status",
    "revision", "supersedes_translation_id",
})


def _project_research_translation(item: Mapping[str, Any]) -> dict[str, Any]:
    """Keep private DSSE evidence and uncontracted storage columns out of snapshots."""
    return {key: item[key] for key in _RESEARCH_TRANSLATION_FIELDS if key in item}


def _derivative_matches_source_identity(
    item: Any, provider_id: str, provider_item_id: str, revision_id: str
) -> bool:
    """Require a derivative to identify the exact source item and revision."""
    if not isinstance(item, dict):
        return False
    if (
        item.get("provider_id") != provider_id
        or item.get("provider_item_id") != provider_item_id
        or item.get("source_revision") != revision_id
    ):
        return False
    # Impact/reaction rows retain the database revision_id as well as the
    # normalized source_revision field. If both exist, they must agree.
    return "revision_id" not in item or item.get("revision_id") == revision_id


_REQUIRED_SOURCE_RIGHTS = frozenset({
    "collection", "storage", "internal_research",
    "translation", "display", "redistribution",
})


def _source_rights(source: Mapping[str, Any]) -> Mapping[str, Any] | None:
    rights = source.get("rights_classification")
    states = {"permitted", "prohibited", "limited", "unknown", "unverified"}
    if (
        not isinstance(rights, Mapping)
        or set(rights) != _REQUIRED_SOURCE_RIGHTS
        or any(not isinstance(state, str) or state not in states for state in rights.values())
    ):
        return None
    return rights


def _relevance_rank(candidate: Mapping[str, Any]) -> tuple[datetime, datetime]:
    """Rank eligible relevance assessments by their point-in-time recency."""
    relevance = candidate.get("relevance")
    minimum = datetime.min.replace(tzinfo=timezone.utc)
    if not isinstance(relevance, dict):
        return minimum, minimum
    assessed_at = _parse_time(relevance.get("assessed_at")) or minimum
    created_at = _parse_time(relevance.get("created_at")) or minimum
    return assessed_at, created_at


def build_research_snapshot(
    query: NewsResearchQuery,
    candidates,
    *,
    source_coverage=(),
) -> NewsResearchSnapshot:
    """Build a reproducible snapshot using only information available by decision time.

    Each candidate contains a source revision, one relevance assessment and
    optional exact-revision translation, impact assessment and reaction rows.
    Historical-estimate mode may fall back to publication time only when the
    source availability timestamp is absent; the limitation is explicit.
    """
    if not isinstance(query, NewsResearchQuery):
        raise TypeError("query must be a NewsResearchQuery")
    cutoff = query.decision_time.astimezone(timezone.utc)
    cutoff_iso = _iso(cutoff)
    limitations: set[str] = set()
    eligible: dict[tuple[str, str], tuple[int, dict[str, Any], str]] = {}
    conflicted_items: set[tuple[str, str]] = set()

    for candidate in candidates:
        if not isinstance(candidate, dict):
            limitations.add("invalid_candidate_shape")
            continue
        source = candidate.get("source")
        relevance = candidate.get("relevance")
        if not isinstance(source, dict):
            limitations.add("source_missing")
            continue
        rights = _source_rights(source)
        if rights is None:
            limitations.add("source_rights_missing_or_invalid")
            continue
        if rights["collection"] != "permitted" or rights["storage"] != "permitted":
            limitations.add("source_collection_or_storage_not_permitted")
            continue
        if rights["internal_research"] != "permitted":
            limitations.add("internal_research_not_permitted")
            continue
        if relevance is not None and not isinstance(relevance, dict):
            limitations.add("invalid_relevance_shape")
            relevance = None
        if isinstance(relevance, dict) and relevance.get("instrument_id") != query.instrument_id:
            continue
        provider_id = source.get("provider_id")
        item_id = source.get("provider_item_id")
        revision_id = source.get("revision_id")
        sequence = source.get("revision_sequence")
        if not all(isinstance(value, str) and value.strip() for value in (provider_id, item_id, revision_id)):
            limitations.add("source_identity_missing")
            continue
        if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 1:
            limitations.add(f"invalid_revision_sequence:{provider_id}:{item_id}")
            continue
        if not _at_or_before(source.get("published_at"), cutoff):
            limitations.add(f"publication_time_missing_or_future:{provider_id}:{item_id}:{revision_id}")
            continue

        available_at = source.get("available_at")
        if available_at is None:
            if query.mode == "strict_point_in_time":
                limitations.add(f"availability_time_missing:{provider_id}:{item_id}:{revision_id}")
                continue
            # Explicitly weaker historical mode; publication is only a proxy.
            limitations.add(f"availability_time_missing_historical_estimate:{provider_id}:{item_id}:{revision_id}")
        elif not _at_or_before(available_at, cutoff):
            limitations.add(f"source_availability_after_cutoff:{provider_id}:{item_id}:{revision_id}")
            continue

        if isinstance(relevance, dict) and (
            relevance.get("source_revision") != revision_id
            or not _derivative_at_or_before(relevance, cutoff, "assessed_at", "created_at")
        ):
            limitations.add(f"relevance_not_available_at_cutoff:{provider_id}:{item_id}:{revision_id}")
            relevance = None
            candidate = {**candidate, "relevance": None}

        key = (provider_id, item_id)
        current = eligible.get(key)
        candidate_key = json.dumps(_jsonable(candidate), sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str)
        if current is None or sequence > current[0]:
            eligible[key] = (sequence, candidate, candidate_key)
        elif sequence == current[0]:
            current_source = current[1]["source"]
            current_revision = current_source.get("revision_id")
            current_hash = current_source.get("content_hash")
            candidate_hash = source.get("content_hash")
            if revision_id != current_revision or candidate_hash != current_hash:
                conflicted_items.add(key)
                eligible.pop(key, None)
                limitations.add(
                    f"revision_sequence_conflict:{provider_id}:{item_id}:{sequence}"
                )
            elif json.dumps(
                _jsonable(source), sort_keys=True, ensure_ascii=False,
                separators=(",", ":"), default=str,
            ) != json.dumps(
                _jsonable(current_source), sort_keys=True, ensure_ascii=False,
                separators=(",", ":"), default=str,
            ):
                # A revision identity and content hash are not sufficient if
                # its immutable publication/availability metadata disagrees.
                # Fail closed rather than selecting whichever timestamp sorts.
                conflicted_items.add(key)
                eligible.pop(key, None)
                limitations.add(
                    f"revision_metadata_conflict:{provider_id}:{item_id}:{revision_id}"
                )
            elif key not in conflicted_items:
                current_rank = _relevance_rank(current[1])
                candidate_rank = _relevance_rank(candidate)
                if (
                    candidate_rank > current_rank
                    or (candidate_rank == current_rank and candidate_key < current[2])
                ):
                    # The repository may return multiple relevance assessments
                    # for the same source revision. Select the newest one that
                    # survived the cutoff filter, with a stable tie-breaker.
                    eligible[key] = (sequence, candidate, candidate_key)

    items: list[dict[str, Any]] = []
    for (provider_id, item_id), (_, candidate, _) in sorted(eligible.items()):
        if (provider_id, item_id) in conflicted_items:
            continue
        source = dict(candidate["source"])
        rights = _source_rights(source)
        if (
            rights is None
            or rights["collection"] != "permitted"
            or rights["storage"] != "permitted"
            or rights["internal_research"] != "permitted"
        ):
            limitations.add(f"source_rights_not_permitted:{provider_id}:{item_id}")
            continue
        revision_id = source["revision_id"]
        relevance = candidate.get("relevance")
        if (
            not isinstance(relevance, dict)
            or relevance.get("instrument_id") != query.instrument_id
            or relevance.get("source_revision") != revision_id
            or not _derivative_at_or_before(relevance, cutoff, "assessed_at", "created_at")
        ):
            limitations.add(f"relevance_not_available_for_latest_revision_at_cutoff:{provider_id}:{item_id}:{revision_id}")
            continue

        translation_rows = candidate.get("translations")
        if not isinstance(translation_rows, (list, tuple)):
            translation_rows = [candidate.get("translation")]
        source_title = source.get("headline", source.get("title_text"))
        source_body = source.get("body", source.get("body_text"))
        source_has_both_fields = isinstance(source_title, str) and isinstance(source_body, str)
        try:
            source_fields = canonical_source_fields(source_title, source_body)
        except (TypeError, ValueError):
            source_fields = None
            limitations.add(f"source_title_body_missing_or_invalid:{provider_id}:{item_id}:{revision_id}")

        eligible_translations = []
        for row in translation_rows:
            if (
                rights["translation"] != "permitted"
                or not _derivative_matches_source_identity(row, provider_id, item_id, revision_id)
                or not _derivative_at_or_before(row, cutoff, "created_at")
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
                    or row.get("title_quality_status") != "integrity_passed"
                    or row.get("body_quality_status") != "integrity_passed"
                ):
                    continue
            elif row.get("source_contract_version") is None:
                # A legacy single-text derivative cannot satisfy a source
                # revision that has the two canonical fields required by v1.
                if source_fields is not None or source_has_both_fields:
                    continue
            else:
                # Unknown future contracts are excluded until explicitly supported.
                continue
            eligible_translations.append(row)
        if eligible_translations:
            translation = _project_research_translation(max(
                eligible_translations,
                key=lambda row: (
                    _parse_time(row.get("created_at")),
                    row.get("revision", 0),
                    row.get("translation_id", ""),
                ),
            ))
        else:
            translation = None
            if rights["translation"] != "permitted":
                limitations.add(f"translation_rights_not_permitted:{provider_id}:{item_id}:{revision_id}")
            elif any(row is not None for row in translation_rows):
                limitations.add(f"translation_not_available_for_revision_at_cutoff:{provider_id}:{item_id}:{revision_id}")

        impact_rows = candidate.get("impacts")
        if not isinstance(impact_rows, (list, tuple)):
            impact_rows = [candidate.get("impact")]
        eligible_impacts = [
            row for row in impact_rows
            if _derivative_matches_source_identity(
                row, provider_id, item_id, revision_id
            )
            and _derivative_at_or_before(row, cutoff, "available_at", "assessed_at")
        ]
        if eligible_impacts:
            impact = dict(max(
                eligible_impacts,
                key=lambda row: (
                    _parse_time(row.get("assessed_at")),
                    row.get("rule_version", ""),
                    row.get("assessment_key", ""),
                ),
            ))
        else:
            impact = None
            if any(row is not None for row in impact_rows):
                limitations.add(f"impact_not_available_for_revision_at_cutoff:{provider_id}:{item_id}:{revision_id}")

        reactions = []
        raw_reactions = candidate.get("reactions", ())
        if isinstance(raw_reactions, (list, tuple)):
            for reaction in raw_reactions:
                if (
                    _derivative_matches_source_identity(
                        reaction, provider_id, item_id, revision_id
                    )
                    and _derivative_at_or_before(reaction, cutoff, "available_at", "measured_at")
                ):
                    reactions.append(dict(reaction))
                else:
                    limitations.add(f"reaction_not_available_for_revision_at_cutoff:{provider_id}:{item_id}:{revision_id}")
        else:
            limitations.add(f"invalid_reaction_collection:{provider_id}:{item_id}:{revision_id}")

        items.append({
            "source": source,
            "relevance": dict(relevance),
            "translation": translation,
            "impact": impact,
            "reactions": tuple(sorted(
                reactions,
                key=lambda row: (
                    row.get("horizon_minutes", 0),
                    row.get("market_data_source", ""),
                    json.dumps(_jsonable(row), sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str),
                ),
            )),
        })

    coverage_items = []
    for item in source_coverage:
        if not isinstance(item, Mapping):
            raise ValueError("source_coverage entries must be mappings")
        coverage = _jsonable(dict(item))
        health_fields = {"fresh", "last_attempt_at", "last_successful_fetch_at"}
        if health_fields.intersection(coverage):
            provider = coverage.get("provider_id", "unknown")
            observed_at = _parse_time(coverage.get("updated_at"))
            if observed_at is None or observed_at > cutoff:
                limitations.add(f"source_health_not_available_at_cutoff:{provider}")
                coverage = {"provider_id": provider, "health_available_at_cutoff": False}
            else:
                for timestamp_field in ("last_attempt_at", "last_successful_fetch_at"):
                    timestamp = coverage.get(timestamp_field)
                    if timestamp is not None and not _at_or_before(timestamp, cutoff):
                        coverage[timestamp_field] = None
                        limitations.add(f"source_health_timestamp_after_cutoff:{provider}:{timestamp_field}")
                coverage["health_available_at_cutoff"] = True
        coverage_items.append(coverage)
    normalized_coverage = tuple(sorted(
        coverage_items,
        key=lambda item: json.dumps(item, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str),
    ))
    normalized_items = tuple(_jsonable(item) for item in items)
    normalized_limitations = tuple(sorted(limitations))
    manifest = {
        "instrument_id": query.instrument_id,
        "decision_time": cutoff_iso,
        "mode": query.mode,
        "items": normalized_items,
        "source_coverage": normalized_coverage,
        "limitations": normalized_limitations,
    }
    encoded = json.dumps(manifest, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str)
    version = sha256(encoded.encode("utf-8")).hexdigest()

    return NewsResearchSnapshot(
        items=tuple(_freeze(item) for item in items),
        availability_cutoff=cutoff_iso,
        source_coverage=tuple(_freeze(item) for item in normalized_coverage),
        limitations=normalized_limitations,
        dataset_version=version,
    )

def _decode_jsonb(value: Any, field: str):
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except json.JSONDecodeError as exc:
            raise ValueError(f"database JSONB field {field} is invalid") from exc
    return value


class PostgresNewsResearchRepository:
    """Read-only PostgreSQL loader for source, relevance and exact derivatives."""

    def __init__(self, pool):
        self._pool = pool

    async def list_research_candidates(self, instrument_id: str):
        if not isinstance(instrument_id, str) or not instrument_id.strip():
            raise ValueError("instrument_id must be a non-empty string")
        async with self._pool.acquire() as connection:
            rows = await connection.fetch(
                """
                WITH relevant_items AS (
                    SELECT DISTINCT provider_id, provider_item_id
                    FROM rni_news_instrument_links
                    WHERE instrument_id = $1
                )
                SELECT
                    r.provider_id, r.provider_item_id, r.revision_id,
                    r.revision_sequence, r.supersedes_revision_id,
                    r.content_hash, r.record,
                    l.instrument_id, l.relevance_score, l.confidence,
                    l.rationale, l.evidence, l.method_version,
                    l.assessed_at, l.created_at,
                    COALESCE((
                        SELECT jsonb_agg(
                            jsonb_build_object(
                                'translation_id', t.translation_id,
                                'provider_id', t.provider_id,
                                'provider_item_id', t.provider_item_id,
                                'source_revision', t.source_revision,
                                'source_contract_version', t.source_contract_version,
                                'source_title_hash', t.source_title_hash,
                                'source_body_hash', t.source_body_hash,
                                'source_text_hash', t.source_text_hash,
                                'source_language', t.source_language,
                                'target_language', t.target_language,
                                'translated_title', t.translated_title,
                                'translated_body', t.translated_body,
                                'title_quality_status', t.title_quality_status,
                                'body_quality_status', t.body_quality_status,
                                'title_review_status', t.title_review_status,
                                'body_review_status', t.body_review_status,
                                'translated_text', t.translated_text,
                                'engine_id', t.engine_id,
                                'engine_version', t.engine_version,
                                'glossary_version', t.glossary_version,
                                'translated_at', t.translated_at,
                                'created_at', t.created_at,
                                'quality_status', t.quality_status,
                                'review_status', t.review_status,
                                'revision', t.revision,
                                'supersedes_translation_id', t.supersedes_translation_id
                            ) ORDER BY t.revision DESC, t.created_at DESC
                        )
                        FROM rni_news_translations t
                        WHERE t.provider_id = r.provider_id
                          AND t.provider_item_id = r.provider_item_id
                          AND t.source_revision = r.revision_id
                    ), '[]'::jsonb) AS translations,
                    COALESCE((
                        SELECT jsonb_agg(to_jsonb(i) ORDER BY i.assessed_at DESC, i.created_at DESC)
                        FROM rni_news_impact_assessments i
                        WHERE i.provider_id = r.provider_id
                          AND i.provider_item_id = r.provider_item_id
                          AND i.revision_id = r.revision_id
                          AND i.instrument_id = l.instrument_id
                    ), '[]'::jsonb) AS impacts,
                    COALESCE((
                        SELECT jsonb_agg(to_jsonb(m) ORDER BY m.horizon_minutes, m.measured_at DESC)
                        FROM rni_news_market_reactions m
                        WHERE m.provider_id = r.provider_id
                          AND m.provider_item_id = r.provider_item_id
                          AND m.revision_id = r.revision_id
                          AND m.instrument_id = l.instrument_id
                    ), '[]'::jsonb) AS reactions
                FROM rni_news_revisions r
                JOIN relevant_items ri
                  ON ri.provider_id = r.provider_id
                 AND ri.provider_item_id = r.provider_item_id
                LEFT JOIN rni_news_instrument_links l
                  ON l.provider_id = r.provider_id
                 AND l.provider_item_id = r.provider_item_id
                 AND l.revision_id = r.revision_id
                 AND l.instrument_id = $1
                ORDER BY r.provider_id, r.provider_item_id,
                         r.revision_sequence DESC, l.assessed_at DESC
                """,
                instrument_id,
            )

        candidates = []
        for row in rows:
            source = _decode_jsonb(row["record"], "record")
            if not isinstance(source, dict):
                raise ValueError("source revision record must be a JSON object")

            # The relational columns are the database identity used by joins
            # and foreign keys. Never trust a JSONB payload whose duplicated
            # immutable identity or lineage metadata disagrees with them.
            for field in (
                "provider_id", "provider_item_id", "revision_id",
                "revision_sequence", "supersedes_revision_id", "content_hash",
            ):
                relational_value = row[field]
                record_value = source.get(field)
                if (
                    type(record_value) is not type(relational_value)
                    or record_value != relational_value
                ):
                    raise ValueError(
                        f"source record {field} does not match relational identity"
                    )

            relevance = None
            if row["instrument_id"] is not None:
                relevance = {
                    "instrument_id": row["instrument_id"],
                    "source_revision": row["revision_id"],
                    "relevance_score": row["relevance_score"],
                    "confidence": row["confidence"],
                    "rationale": row["rationale"],
                    "evidence": _decode_jsonb(row["evidence"], "relevance.evidence"),
                    "method_version": row["method_version"],
                    "assessed_at": row["assessed_at"],
                    "created_at": row["created_at"],
                }
            translations = _decode_jsonb(row["translations"], "translations")
            impacts = _decode_jsonb(row["impacts"], "impacts")
            reactions = _decode_jsonb(row["reactions"], "reactions")
            if not all(isinstance(value, list) for value in (translations, impacts, reactions)):
                raise ValueError("research derivative collections must be JSON arrays")
            impacts = [
                {**item, "source_revision": item.get("revision_id")}
                for item in impacts if isinstance(item, dict)
            ]
            reactions = [
                {**item, "source_revision": item.get("revision_id")}
                for item in reactions if isinstance(item, dict)
            ]
            candidates.append({
                "source": source,
                "relevance": relevance,
                "translations": translations,
                "impacts": impacts,
                "reactions": reactions,
            })
        return candidates

    async def get_source_coverage(self, instrument_id: str):
        async with self._pool.acquire() as connection:
            rows = await connection.fetch(
                """
                SELECT DISTINCT s.provider_id, s.fresh, s.last_attempt_at,
                       s.last_successful_fetch_at, s.updated_at
                FROM rni_provider_state s
                JOIN rni_news_revisions r ON r.provider_id = s.provider_id
                JOIN rni_news_instrument_links l
                  ON l.provider_id = r.provider_id
                 AND l.provider_item_id = r.provider_item_id
                 AND l.revision_id = r.revision_id
                WHERE l.instrument_id = $1
                ORDER BY s.provider_id
                """,
                instrument_id,
            )
        return [
            {
                "provider_id": row["provider_id"],
                "fresh": row["fresh"],
                "last_attempt_at": row["last_attempt_at"],
                "last_successful_fetch_at": row["last_successful_fetch_at"],
                "updated_at": row["updated_at"],
            }
            for row in rows
        ]


class NewsResearchService:
    """Loads a point-in-time candidate set and returns its immutable snapshot."""

    def __init__(self, repository):
        self._repository = repository

    async def get_available_news(self, query: NewsResearchQuery) -> NewsResearchSnapshot:
        if not isinstance(query, NewsResearchQuery):
            raise TypeError("query must be a NewsResearchQuery")
        candidates = await self._repository.list_research_candidates(query.instrument_id)
        coverage_loader = getattr(self._repository, "get_source_coverage", None)
        coverage = await coverage_loader(query.instrument_id) if coverage_loader else ()
        return build_research_snapshot(query, candidates, source_coverage=coverage)

