"""Canonical, fail-closed Rava News Intelligence record validators.

The validators are pure: they perform no I/O, network access, provider calls,
translation, market inference, or order execution. Returned records are fresh
copies so callers cannot mutate the supplied mappings through nested fields.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Mapping
from urllib.parse import urlsplit


SCHEMA_VERSION = "1.0.0"
_RIGHT_FIELDS = ("collection", "storage", "internal_research", "translation", "display", "redistribution")
_RIGHT_STATES = frozenset({"permitted", "prohibited", "limited", "unknown", "unverified"})
_HASH_RE = re.compile(r"^[0-9a-fA-F]{64}$")


class NewsContractError(ValueError):
    """Raised when a source, article, or calendar event violates its contract."""


def _mapping(value: Any, name: str) -> Mapping:
    if not isinstance(value, Mapping):
        raise NewsContractError(f"{name} must be an object")
    return value


def _keys(record: Mapping, allowed: set[str], required: set[str], name: str) -> None:
    missing = required - set(record)
    unknown = set(record) - allowed
    if missing:
        raise NewsContractError(f"{name} missing required fields: {sorted(missing)}")
    if unknown:
        raise NewsContractError(f"{name} contains unknown fields: {sorted(unknown)}")


def _text(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise NewsContractError(f"{name} must be a non-empty string")
    return value.strip()


def _schema_version(record: Mapping) -> None:
    if record.get("schema_version") != SCHEMA_VERSION:
        raise NewsContractError(f"schema_version must be {SCHEMA_VERSION}")


def _http_url(value: Any, name: str) -> str:
    raw = _text(value, name)
    if any(char.isspace() or ord(char) < 32 for char in raw):
        raise NewsContractError(f"{name} must not contain whitespace or control characters")
    try:
        parsed = urlsplit(raw)
        hostname = parsed.hostname
        # Accessing .port also validates malformed and out-of-range ports.
        _ = parsed.port
    except ValueError as exc:
        raise NewsContractError(f"{name} must be a valid HTTP(S) URL") from exc
    if parsed.scheme.lower() not in {"http", "https"} or not hostname:
        raise NewsContractError(f"{name} must be an HTTP(S) URL with a valid host")
    if parsed.username is not None or parsed.password is not None:
        raise NewsContractError(f"{name} must not contain embedded credentials")
    return raw


def _validate_revision_lineage(record: Mapping, sequence: int, name: str) -> str | None:
    supersedes = record.get("supersedes_revision_id")
    if sequence == 1 and supersedes is not None:
        raise NewsContractError(f"{name} revision 1 cannot supersede another revision")
    if sequence > 1 and supersedes is None:
        raise NewsContractError(f"{name} later revisions must identify the superseded revision")
    if supersedes is not None:
        supersedes = _text(supersedes, "supersedes_revision_id")
        revision_id = _text(record.get("revision_id"), "revision_id")
        if supersedes == revision_id:
            raise NewsContractError(f"{name} revision cannot supersede itself")
    return supersedes


def _rights(value: Any) -> dict[str, str]:
    rights = _mapping(value, "rights_classification")
    required = set(_RIGHT_FIELDS) - {"internal_research"}
    if not required.issubset(rights) or set(rights) - set(_RIGHT_FIELDS):
        raise NewsContractError("rights_classification is incomplete or contains unknown rights")
    normalized = {}
    for field in _RIGHT_FIELDS:
        # Legacy v1.0.0 records predate the independent research right. Missing
        # research permission is normalized to unknown, never to permitted.
        state = rights.get(field, "unknown")
        if not isinstance(state, str) or state.strip().lower() not in _RIGHT_STATES:
            raise NewsContractError(f"rights_classification.{field} has an invalid state")
        normalized[field] = state.strip().lower()
    return normalized


def _string_list(value: Any, name: str) -> list[str]:
    if not isinstance(value, list) or not value:
        raise NewsContractError(f"{name} must be a non-empty list")
    result = [_text(item, f"{name}[]") for item in value]
    if len(set(result)) != len(result):
        raise NewsContractError(f"{name} must not contain duplicates")
    return result


def _parse_aware(value: Any, name: str) -> datetime:
    raw = _text(value, name)
    try:
        parsed = datetime.fromisoformat(raw[:-1] + "+00:00" if raw.endswith(("Z", "z")) else raw)
    except ValueError as exc:
        raise NewsContractError(f"{name} must be a valid ISO-8601 timestamp") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise NewsContractError(f"{name} must include a timezone offset")
    return parsed


def _utc_string(value: datetime) -> str:
    normalized = value.astimezone(timezone.utc)
    rendered = normalized.isoformat(timespec="microseconds" if normalized.microsecond else "seconds")
    return rendered.replace("+00:00", "Z")


def _validate_timestamp_provenance(record: Mapping, field: str, provenance: Mapping) -> dict:
    item = _mapping(provenance, f"timestamp_provenance.{field}")
    if set(item) != {"raw", "utc", "offset_seconds"}:
        raise NewsContractError(f"timestamp_provenance.{field} requires raw, utc and offset_seconds")
    raw_dt = _parse_aware(item["raw"], f"timestamp_provenance.{field}.raw")
    record_dt = _parse_aware(record[field], field)
    utc_dt = _parse_aware(item["utc"], f"timestamp_provenance.{field}.utc")
    offset = item["offset_seconds"]
    if isinstance(offset, bool) or not isinstance(offset, int):
        raise NewsContractError(f"timestamp_provenance.{field}.offset_seconds must be an integer")
    raw_offset = int(raw_dt.utcoffset().total_seconds())
    if raw_offset != offset:
        raise NewsContractError(f"timestamp provenance offset does not match raw timestamp for {field}")
    if raw_dt.astimezone(timezone.utc) != record_dt.astimezone(timezone.utc):
        raise NewsContractError(f"timestamp provenance raw value does not match {field}")
    if utc_dt.utcoffset().total_seconds() != 0 or utc_dt != record_dt.astimezone(timezone.utc):
        raise NewsContractError(f"timestamp provenance UTC value does not match {field}")
    return {"raw": item["raw"], "utc": _utc_string(utc_dt), "offset_seconds": offset}


def _validate_timestamps(record: Mapping, required: tuple[str, ...], optional: tuple[str, ...] = ()) -> dict:
    for field in required:
        _parse_aware(record[field], field)
    for field in optional:
        if field in record and record[field] is not None:
            _parse_aware(record[field], field)
    provenance = record.get("timestamp_provenance", {})
    provenance = _mapping(provenance, "timestamp_provenance")
    allowed = set(required) | set(optional)
    if set(provenance) - allowed:
        raise NewsContractError("timestamp_provenance contains an unsupported timestamp field")
    result = {}
    for field, details in provenance.items():
        result[field] = _validate_timestamp_provenance(record, field, details)
    return result


_SOURCE_FIELDS = {
    "schema_version", "provider_id", "source_id", "name", "terms_url",
    "access_method", "content_types", "asset_classes", "geographies",
    "languages", "rights_classification",
}
_SOURCE_REQUIRED = _SOURCE_FIELDS.copy()


def validate_news_source(record: Mapping[str, Any]) -> dict[str, Any]:
    source = _mapping(record, "news source")
    _keys(source, _SOURCE_FIELDS, _SOURCE_REQUIRED, "news source")
    _schema_version(source)
    access = _text(source["access_method"], "access_method")
    if access not in {"documented_api", "official_feed", "licensed_partner", "manual"}:
        raise NewsContractError("access_method is not a supported documented method")
    terms_url = _http_url(source["terms_url"], "terms_url")
    return {
        "schema_version": SCHEMA_VERSION,
        "provider_id": _text(source["provider_id"], "provider_id"),
        "source_id": _text(source["source_id"], "source_id"),
        "name": _text(source["name"], "name"),
        "terms_url": terms_url,
        "access_method": access,
        "content_types": _string_list(source["content_types"], "content_types"),
        "asset_classes": _string_list(source["asset_classes"], "asset_classes"),
        "geographies": _string_list(source["geographies"], "geographies"),
        "languages": _string_list(source["languages"], "languages"),
        "rights_classification": _rights(source["rights_classification"]),
    }


def validate_news_sources(records: Any) -> list[dict[str, Any]]:
    if not isinstance(records, list) or not records:
        raise NewsContractError("news sources must be a non-empty list")
    normalized = [validate_news_source(item) for item in records]
    identities = [(item["provider_id"], item["source_id"]) for item in normalized]
    if len(set(identities)) != len(identities):
        raise NewsContractError("duplicate provider_id/source_id identity")
    return normalized


_ARTICLE_FIELDS = {
    "schema_version", "article_id", "provider_id", "provider_item_id",
    "revision_id", "revision_sequence", "supersedes_revision_id",
    "source_language", "headline", "body", "canonical_url", "content_hash",
    "published_at", "provider_updated_at", "first_seen_at", "available_at",
    "ingested_at", "timestamp_provenance", "rights_classification",
}
_ARTICLE_REQUIRED = _ARTICLE_FIELDS - {"supersedes_revision_id"}


def validate_news_article(record: Mapping[str, Any]) -> dict[str, Any]:
    article = _mapping(record, "news article")
    _keys(article, _ARTICLE_FIELDS, _ARTICLE_REQUIRED, "news article")
    _schema_version(article)
    sequence = article["revision_sequence"]
    if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 1:
        raise NewsContractError("revision_sequence must be a positive integer")
    supersedes = _validate_revision_lineage(article, sequence, "article")
    rights = _rights(article["rights_classification"])
    # Collection permission is a prerequisite regardless of later storage rights.
    # Unknown, unverified, limited, and prohibited collection rights fail closed.
    if rights["collection"] != "permitted":
        raise NewsContractError("article collection is not explicitly permitted")
    headline, body = article["headline"], article["body"]
    # Source title/body are hashed as exact UTF-8 fields downstream. Validate
    # non-whitespace content without trimming or Unicode normalization.
    if headline is not None and (
        not isinstance(headline, str) or not headline.strip()
    ):
        raise NewsContractError("headline must be a non-empty string")
    if body is not None and (
        not isinstance(body, str) or not body.strip()
    ):
        raise NewsContractError("body must be a non-empty string")
    has_content = headline is not None or body is not None
    # The canonical record currently carries a rights state but no machine-
    # verifiable storage scope. Therefore only an explicit 'permitted' state
    # authorizes retaining article text. 'limited' requires a future explicit
    # scope contract; unknown/unverified never imply permission.
    if has_content and rights["storage"] != "permitted":
        raise NewsContractError("article content requires explicitly permitted storage rights")
    if not has_content and rights["storage"] == "permitted":
        raise NewsContractError("article must contain headline or body when storage is permitted")
    content_hash = _text(article["content_hash"], "content_hash")
    if not _HASH_RE.fullmatch(content_hash):
        raise NewsContractError("content_hash must be a 64-character hexadecimal digest")
    url = _http_url(article["canonical_url"], "canonical_url")
    provenance = _validate_timestamps(
        article,
        ("published_at", "provider_updated_at", "first_seen_at", "available_at", "ingested_at"),
    )
    result = dict(article)
    result.update({
        "schema_version": SCHEMA_VERSION,
        "article_id": _text(article["article_id"], "article_id"),
        "provider_id": _text(article["provider_id"], "provider_id"),
        "provider_item_id": _text(article["provider_item_id"], "provider_item_id"),
        "revision_id": _text(article["revision_id"], "revision_id"),
        "revision_sequence": sequence,
        "source_language": _text(article["source_language"], "source_language"),
        "headline": headline,
        "body": body,
        "canonical_url": url,
        "content_hash": content_hash.lower(),
        "timestamp_provenance": provenance,
        "rights_classification": rights,
    })
    if supersedes is not None:
        result["supersedes_revision_id"] = supersedes
    return result


_CALENDAR_FIELDS = {
    "schema_version", "event_id", "provider_id", "provider_event_id",
    "revision_id", "revision_sequence", "supersedes_revision_id",
    "source_language", "event_name", "region", "currency", "category",
    "source_importance", "scheduled_at", "released_at", "first_seen_at",
    "available_at", "ingested_at", "timestamp_provenance", "previous",
    "forecast", "actual", "rights_classification",
}
_CALENDAR_REQUIRED = _CALENDAR_FIELDS - {
    "supersedes_revision_id", "released_at", "previous", "forecast",
}


def _calendar_value(value: Any, name: str):
    if value is None:
        return None
    item = _mapping(value, name)
    if set(item) != {"value", "unit"}:
        raise NewsContractError(f"{name} requires exactly value and unit")
    number = item["value"]
    if not isinstance(number, str) or not number.strip():
        raise NewsContractError(f"{name}.value must be a decimal string")
    # Decimal grammar; retain the exact string to avoid binary float rounding.
    if not re.fullmatch(r"[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?", number.strip()):
        raise NewsContractError(f"{name}.value must be a valid decimal string")
    return {"value": number.strip(), "unit": _text(item["unit"], f"{name}.unit")}


def validate_economic_calendar_event(record: Mapping[str, Any]) -> dict[str, Any]:
    event = _mapping(record, "economic calendar event")
    _keys(event, _CALENDAR_FIELDS, _CALENDAR_REQUIRED, "economic calendar event")
    _schema_version(event)
    sequence = event["revision_sequence"]
    if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 1:
        raise NewsContractError("revision_sequence must be a positive integer")
    supersedes = _validate_revision_lineage(event, sequence, "calendar event")
    rights = _rights(event["rights_classification"])
    # Calendar event values and descriptive fields are retained in this
    # canonical record, so both collection and storage must be explicit.
    if rights["collection"] != "permitted":
        raise NewsContractError("calendar event collection is not explicitly permitted")
    if rights["storage"] != "permitted":
        raise NewsContractError("calendar event storage is not explicitly permitted")
    provenance = _validate_timestamps(
        event,
        ("scheduled_at", "first_seen_at", "available_at", "ingested_at"),
        ("released_at",),
    )
    result = dict(event)
    for field in (
        "event_id", "provider_id", "provider_event_id", "revision_id",
        "source_language", "event_name", "region", "currency", "category",
        "source_importance",
    ):
        result[field] = _text(event[field], field)
    result["revision_sequence"] = sequence
    result["timestamp_provenance"] = provenance
    result["rights_classification"] = rights
    for field in ("previous", "forecast", "actual"):
        if field in event:
            result[field] = _calendar_value(event[field], field)
    if supersedes is not None:
        result["supersedes_revision_id"] = supersedes
    return result
