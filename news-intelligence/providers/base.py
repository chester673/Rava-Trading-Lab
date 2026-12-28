"""Provider-neutral adapter contracts and canonical normalization."""
from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
from typing import Any, Mapping

from news_contracts import SCHEMA_VERSION, validate_news_article



def resolve_collection_storage_rights(
    capability: Mapping[str, Any],
    *,
    provider_id: str,
    content_type: str,
) -> dict[str, str]:
    """Return trusted reviewed rights for ingestion; never read rights from content."""
    from provider_capabilities import evaluate_provider_capability

    evaluated = evaluate_provider_capability(capability)
    if evaluated.get("provider_id") != provider_id:
        raise PermissionError("provider capability identity does not match connector identity")
    rights = evaluated.get("content_rights", {}).get(content_type)
    if not isinstance(rights, Mapping):
        raise PermissionError("provider has no reviewed rights for this content type")
    if rights.get("collection") != "permitted" or rights.get("storage") != "permitted":
        raise PermissionError("provider lacks explicit collection and storage permission")
    return {field: rights[field] for field in (
        "collection", "storage", "translation", "display", "redistribution"
    )} | {"internal_research": rights.get("internal_research", "unknown")}



def resolve_translation_rights(
    capability: Mapping[str, Any],
    *,
    provider_id: str,
    content_type: str,
) -> dict[str, str]:
    """Resolve reviewed permission to create and store a translation derivative.

    Translation is allowed only when the exact provider/content type has
    explicit translation and storage permission. Unknown, unverified, limited
    or prohibited states fail closed.
    """
    from provider_capabilities import evaluate_provider_capability

    evaluated = evaluate_provider_capability(capability)
    if evaluated.get("provider_id") != provider_id:
        raise PermissionError("provider capability identity does not match translation source")
    rights = evaluated.get("content_rights", {}).get(content_type)
    if not isinstance(rights, Mapping):
        raise PermissionError("provider has no reviewed rights for this translation content type")
    if rights.get("collection") != "permitted":
        raise PermissionError("provider lacks explicit collection permission for translation source")
    if rights.get("translation") != "permitted":
        raise PermissionError("provider lacks explicit translation permission")
    if rights.get("storage") != "permitted":
        raise PermissionError("provider lacks explicit storage permission for translation")
    return {
        "translation": "permitted",
        "storage": "permitted",
        "display": rights.get("display", "unknown"),
        "redistribution": rights.get("redistribution", "unknown"),
    }


@dataclass(frozen=True)
class ProviderItem:
    kind: str
    payload: Mapping[str, Any]


@dataclass(frozen=True)
class ProviderBatch:
    provider_id: str
    items: tuple[ProviderItem, ...]
    next_cursor: str | None
    fetched_at: str
    coverage_status: str = "complete"


def normalize_provider_item(
    item: ProviderItem,
    *,
    provider_id: str,
    connector_version: str,
    first_seen_at: str,
    rights_classification: Mapping[str, str],
) -> dict[str, Any]:
    """Normalize one article while retaining connector provenance separately."""
    from news_contracts import NewsContractError

    if not isinstance(item, ProviderItem) or item.kind != "article":
        raise NewsContractError("unsupported provider item kind")
    raw = item.payload
    headline = raw.get("headline", raw.get("title"))
    body = raw.get("body", raw.get("text"))
    digest = raw.get("content_hash") or sha256(
        ((headline or "") + "\n" + (body or "")).encode("utf-8")
    ).hexdigest()
    published = raw.get("published_at", raw.get("published"))
    updated = raw.get("provider_updated_at", raw.get("updated")) or published
    record = {
        "schema_version": SCHEMA_VERSION,
        "article_id": f"{provider_id}:{raw.get('provider_item_id')}:{raw.get('revision_id')}",
        "provider_id": provider_id,
        "provider_item_id": raw.get("provider_item_id"),
        "revision_id": raw.get("revision_id"),
        "revision_sequence": raw.get("revision_sequence"),
        "supersedes_revision_id": raw.get("supersedes_revision_id"),
        "source_language": raw.get("source_language", raw.get("language")),
        "headline": headline,
        "body": body,
        "canonical_url": raw.get("canonical_url", raw.get("url")),
        "content_hash": digest,
        "published_at": published,
        "provider_updated_at": updated,
        "first_seen_at": first_seen_at,
        "available_at": first_seen_at,
        "ingested_at": first_seen_at,
        "timestamp_provenance": {},
        "rights_classification": dict(rights_classification),
    }
    if record["supersedes_revision_id"] is None:
        record.pop("supersedes_revision_id")
    normalized = validate_news_article(record)
    normalized["connector_version"] = connector_version
    return normalized
