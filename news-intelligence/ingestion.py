"""Revision-aware, rights-gated RNI ingestion orchestration."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

from news_contracts import NewsContractError
from providers.base import ProviderItem, normalize_provider_item


class IngestionError(RuntimeError):
    """Raised when an ingestion batch cannot be safely committed."""


@dataclass(frozen=True)
class IngestionReport:
    provider_id: str
    status: str
    inserted: int
    duplicates: int
    quarantined: int
    next_cursor: str | None


def _utc(value):
    if value is None:
        value = datetime.now(timezone.utc)
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("ingestion clock must be timezone-aware")
    return value.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


async def ingest_batch(provider, repository, cursor, *, now=None):
    """Fetch and atomically commit records, quarantine entries, health, and cursor."""
    observed_at = _utc(now)
    provider_id = provider.provider_id

    # Rights are checked before any provider fetch or content collection.
    provider.assert_enabled()
    rights_classification = provider.get_rights_classification()
    connector_version = provider.connector_version
    stored_cursor = await repository.get_cursor(provider_id)
    if stored_cursor is not None and stored_cursor != cursor:
        raise IngestionError("requested cursor does not match the persisted provider checkpoint")
    if stored_cursor is None and cursor is not None:
        # Preserve the caller's known starting checkpoint. The batch transaction
        # only replaces it after all records and quarantine entries are ready.
        await repository.commit_cursor(provider_id, cursor)
    try:
        batch = provider.fetch_updates(cursor)
    except ConnectionError:
        await repository.record_provider_health(
            provider_id, fresh=False, last_attempt_at=observed_at,
            last_error="provider_unavailable",
        )
        return IngestionReport(provider_id, "provider_unavailable", 0, 0, 0, cursor)
    except RuntimeError as exc:
        if "rate limit" not in str(exc).lower():
            raise
        await repository.record_provider_health(
            provider_id, fresh=False, last_attempt_at=observed_at,
            last_error="rate_limited",
        )
        return IngestionReport(provider_id, "rate_limited", 0, 0, 0, cursor)

    if batch.provider_id != provider_id:
        await repository.record_provider_health(
            provider_id, fresh=False, last_attempt_at=observed_at,
            last_error="provider_identity_mismatch",
        )
        raise IngestionError("provider batch identity does not match connector identity")

    records = []
    quarantined_items = []
    duplicate_keys = set()
    duplicate_in_batch = 0
    for provider_item in batch.items:
        try:
            if not isinstance(provider_item, ProviderItem):
                raise NewsContractError("provider batch item has an invalid type")
            record = normalize_provider_item(
                provider_item,
                provider_id=provider_id,
                connector_version=connector_version,
                first_seen_at=observed_at,
                rights_classification=rights_classification,
            )
            key = (
                record["provider_id"], record["provider_item_id"],
                record["revision_id"],
            )
            if key in duplicate_keys:
                duplicate_in_batch += 1
                continue
            duplicate_keys.add(key)
            records.append(record)
        except (NewsContractError, TypeError, ValueError, KeyError) as exc:
            quarantined_items.append((provider_item, exc))

    next_cursor = batch.next_cursor if batch.next_cursor is not None else cursor
    success_health = {
        "fresh": True,
        "last_attempt_at": observed_at,
        "last_successful_fetch_at": observed_at,
        "last_error": None,
    }
    try:
        inserted_flags = await repository.commit_batch(
            provider_id, records, quarantined_items, next_cursor, success_health
        )
    except Exception as exc:
        await repository.record_provider_health(
            provider_id, fresh=False, last_attempt_at=observed_at,
            last_error="persistence_failed",
        )
        raise IngestionError(
            "atomic batch commit failed; revisions and checkpoint were rolled back"
        ) from exc

    inserted = sum(1 for flag in inserted_flags if flag)
    duplicates = len(inserted_flags) - inserted
    return IngestionReport(
        provider_id, "success", inserted, duplicates + duplicate_in_batch,
        len(quarantined_items), next_cursor
    )
