"""Deterministic fixture provider; never performs network access."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Mapping

from provider_capabilities import evaluate_provider_capability
from .base import ProviderBatch, ProviderItem, resolve_collection_storage_rights


_DEFAULT_CAPABILITY = {
    "provider_id": "fixture",
    "reviewed_at": "2026-12-28",
    "evidence_refs": ["fixture://terms"],
    "access_method": {
        "programmatic_access": "permitted",
        "method": "test_fixture",
        "evidence_ref": "fixture://access",
    },
    "content_rights": [{
        "content_type": "news_article",
        "collection": "permitted",
        "storage": "permitted",
        "translation": "unknown",
        "display": "unknown",
        "redistribution": "prohibited",
        "evidence_ref": "fixture://rights",
    }],
    "historical_data": {"access": "unavailable", "storage": "unknown", "max_days": None},
}


class FixtureNewsProvider:
    def __init__(
        self,
        provider_id: str,
        items: list[Mapping[str, Any]],
        *,
        next_cursor: str | None = None,
        fail: bool = False,
        rate_limited: bool = False,
        capability: Mapping[str, Any] | None = None,
        content_type: str = "news_article",
    ):
        self.provider_id = provider_id
        self.connector_version = "fixture/1.0.0"
        self._items = tuple(
            item if isinstance(item, ProviderItem) else ProviderItem(
                kind=str(item.get("kind", "article")), payload=item
            )
            for item in items
        )
        self._next_cursor = next_cursor
        self.fail = fail
        self.rate_limited = rate_limited
        self.capability = dict(capability or {**_DEFAULT_CAPABILITY, "provider_id": provider_id})
        self.content_type = content_type

    def get_rights_classification(self) -> dict[str, str]:
        return resolve_collection_storage_rights(
            self.capability,
            provider_id=self.provider_id,
            content_type=self.content_type,
        )

    def is_enabled(self) -> bool:
        try:
            result = evaluate_provider_capability(self.capability)
            access = result.get("access_method", {})
            # Collection/storage activation is scoped to ingestion operations.
            # Rights are sourced only from the reviewed capability record.
            self.get_rights_classification()
            return access.get("programmatic_access") == "permitted"
        except (ValueError, PermissionError):
            return False

    def assert_enabled(self) -> None:
        if not self.is_enabled():
            raise PermissionError("provider is not approved for collection and storage of this content type")

    def fetch_updates(self, cursor: str | None) -> ProviderBatch:
        self.assert_enabled()
        if self.fail:
            raise ConnectionError("fixture provider unavailable")
        if self.rate_limited:
            raise RuntimeError("provider rate limited")
        return ProviderBatch(
            provider_id=self.provider_id,
            items=self._items,
            next_cursor=self._next_cursor,
            fetched_at=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            coverage_status="complete",
        )
