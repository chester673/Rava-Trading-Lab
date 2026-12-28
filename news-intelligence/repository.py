"""In-memory repository interface scaffold for deterministic ingestion tests."""
from __future__ import annotations


class InMemoryNewsRepository:
    def __init__(self, *, fail_on_write_number=None, fail_once_on_write_number=None):
        self._records = {}
        self._quarantine = []
        self._cursors = {}
        self._health = {}
        self._fail_on_write_number = fail_on_write_number
        self._fail_once_on_write_number = fail_once_on_write_number
        self._write_count = 0

    async def seed(self, record):
        self._records[(record["provider_id"], record["provider_item_id"], record["revision_id"])] = dict(record)

    async def list_revisions(self):
        return list(self._records.values())

    async def list_quarantine(self):
        return list(self._quarantine)

    async def get_cursor(self, provider_id):
        return self._cursors.get(provider_id)

    async def get_provider_health(self, provider_id):
        return dict(self._health.get(provider_id, {"fresh": False, "last_successful_fetch_at": None}))

    def clear_failures(self):
        self._fail_on_write_number = None
        self._fail_once_on_write_number = None
        self._write_count = 0

    async def persist_revision(self, record):
        raise NotImplementedError("revision persistence is not implemented yet")

    async def quarantine(self, record, reason):
        raise NotImplementedError("quarantine persistence is not implemented yet")

    async def commit_cursor(self, provider_id, cursor):
        raise NotImplementedError("checkpoint persistence is not implemented yet")

    async def record_provider_health(self, provider_id, **kwargs):
        raise NotImplementedError("provider health persistence is not implemented yet")
