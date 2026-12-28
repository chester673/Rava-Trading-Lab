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

    for candidate in candidates:
        if not isinstance(candidate, dict):
            limitations.add("invalid_candidate_shape")
            continue
        source = candidate.get("source")
        relevance = candidate.get("relevance")
        if not isinstance(source, dict) or not isinstance(relevance, dict):
            limitations.add("source_or_relevance_missing")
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
        if relevance.get("instrument_id") != query.instrument_id:
            continue
        if relevance.get("source_revision") != revision_id:
            limitations.add(f"relevance_revision_mismatch:{provider_id}:{item_id}:{revision_id}")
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

        if not _derivative_at_or_before(relevance, cutoff, "assessed_at", "created_at"):
            limitations.add(f"relevance_not_available_at_cutoff:{provider_id}:{item_id}:{revision_id}")
            continue

        key = (provider_id, item_id)
        current = eligible.get(key)
        candidate_key = json.dumps(_jsonable(candidate), sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str)
        if current is None or sequence > current[0]:
            eligible[key] = (sequence, candidate, candidate_key)
        elif sequence == current[0]:
            # Same-sequence conflicts are invalid upstream; choose deterministically
            # here so duplicate delivery order cannot alter a research snapshot.
            if candidate_key < current[2]:
                eligible[key] = (sequence, candidate, candidate_key)

    items: list[dict[str, Any]] = []
    for (provider_id, item_id), (_, candidate, _) in sorted(eligible.items()):
        source = dict(candidate["source"])
        revision_id = source["revision_id"]

        translation_rows = candidate.get("translations")
        if not isinstance(translation_rows, (list, tuple)):
            translation_rows = [candidate.get("translation")]
        eligible_translations = [
            row for row in translation_rows
            if isinstance(row, dict)
            and row.get("source_revision") == revision_id
            and _derivative_at_or_before(row, cutoff, "created_at")
        ]
        if eligible_translations:
            translation = dict(max(
                eligible_translations,
                key=lambda row: (
                    _parse_time(row.get("created_at")),
                    row.get("revision", 0),
                    row.get("translation_id", ""),
                ),
            ))
        else:
            translation = None
            if any(row is not None for row in translation_rows):
                limitations.add(f"translation_not_available_for_revision_at_cutoff:{provider_id}:{item_id}:{revision_id}")

        impact_rows = candidate.get("impacts")
        if not isinstance(impact_rows, (list, tuple)):
            impact_rows = [candidate.get("impact")]
        eligible_impacts = [
            row for row in impact_rows
            if isinstance(row, dict)
            and row.get("source_revision") == revision_id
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
                    isinstance(reaction, dict)
                    and reaction.get("source_revision") == revision_id
                    and _derivative_at_or_before(reaction, cutoff, "available_at", "measured_at")
                ):
                    reactions.append(dict(reaction))
                else:
                    limitations.add(f"reaction_not_available_for_revision_at_cutoff:{provider_id}:{item_id}:{revision_id}")
        else:
            limitations.add(f"invalid_reaction_collection:{provider_id}:{item_id}:{revision_id}")

        items.append({
            "source": source,
            "relevance": dict(candidate["relevance"]),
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
        coverage_items.append(_jsonable(dict(item)))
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
