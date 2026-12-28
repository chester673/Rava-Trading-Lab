"""In-memory repository reference implementation for RNI ingestion."""
from __future__ import annotations

from copy import deepcopy


class InMemoryNewsRepository:
    def __init__(self, *, fail_on_write_number=None, fail_once_on_write_number=None):
        self._records = {}
        self._quarantine = []
        self._cursors = {}
        self._health = {}
        self._fail_on_write_number = fail_on_write_number
        self._fail_once_on_write_number = fail_once_on_write_number
        self._write_count = 0
        self._failed_once = False

    async def seed(self, record):
        provider_id = record.get("provider_id", "fixture")
        item_id = record.get("provider_item_id", "seed-item")
        revision_id = record.get("revision_id", "seed-revision")
        stored = dict(record)
        stored.setdefault("provider_id", provider_id)
        stored.setdefault("provider_item_id", item_id)
        stored.setdefault("revision_id", revision_id)
        self._records[(provider_id, item_id, revision_id)] = deepcopy(stored)

    async def list_revisions(self):
        return [deepcopy(value) for value in self._records.values()]

    async def list_quarantine(self):
        return [deepcopy(value) for value in self._quarantine]

    async def get_cursor(self, provider_id):
        return self._cursors.get(provider_id)

    async def get_provider_health(self, provider_id):
        return deepcopy(self._health.get(provider_id, {
            "fresh": False, "last_successful_fetch_at": None,
            "last_attempt_at": None, "last_error": None,
        }))

    def clear_failures(self):
        self._fail_on_write_number = None
        self._fail_once_on_write_number = None
        self._write_count = 0
        self._failed_once = False

    async def persist_revision(self, record):
        self._write_count += 1
        if self._fail_on_write_number == self._write_count:
            raise OSError("simulated repository write failure")
        if (self._fail_once_on_write_number == self._write_count and not self._failed_once):
            self._failed_once = True
            raise OSError("simulated transient repository write failure")
        key = (record["provider_id"], record["provider_item_id"], record["revision_id"])
        existing = self._records.get(key)
        if existing is not None:
            if existing.get("content_hash") != record.get("content_hash"):
                raise ValueError("revision identity reused with conflicting content hash")
            return False
        sequence = record.get("revision_sequence")
        if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 1:
            raise ValueError("revision_sequence must be a positive integer")
        supersedes = record.get("supersedes_revision_id")
        if sequence == 1 and supersedes is not None:
            raise ValueError("initial revision cannot supersede another revision")
        if sequence > 1:
            if not isinstance(supersedes, str) or not supersedes:
                raise ValueError("later revision must identify its predecessor")
            predecessor_key = (key[0], key[1], supersedes)
            predecessor = self._records.get(predecessor_key)
            if predecessor is None:
                raise ValueError("revision predecessor does not exist")
            predecessor_sequence = predecessor.get("revision_sequence")
            if (
                isinstance(predecessor_sequence, bool)
                or not isinstance(predecessor_sequence, int)
                or predecessor_sequence >= sequence
            ):
                raise ValueError("revision sequence must increase beyond its predecessor")
            latest_sequence = max(
                (
                    existing.get("revision_sequence")
                    for existing_key, existing in self._records.items()
                    if existing_key[:2] == key[:2]
                    and isinstance(existing.get("revision_sequence"), int)
                    and not isinstance(existing.get("revision_sequence"), bool)
                ),
                default=0,
            )
            if predecessor_sequence != latest_sequence:
                raise ValueError("revision must supersede the latest stored revision")
        for other_key, other in self._records.items():
            if other_key[:2] == key[:2] and other.get("revision_sequence") == sequence:
                raise ValueError("revision sequence reused for a different revision")
        self._records[key] = deepcopy(record)
        return True

    async def quarantine(self, record, reason):
        payload = record.payload if hasattr(record, "payload") else record
        safe = {
            "provider_item_id": payload.get("provider_item_id") if isinstance(payload, dict) else None,
            "kind": record.kind if hasattr(record, "kind") else payload.get("kind") if isinstance(payload, dict) else None,
            "reason": type(reason).__name__,
        }
        self._quarantine.append(safe)

    async def commit_cursor(self, provider_id, cursor):
        self._cursors[provider_id] = cursor

    async def record_provider_health(self, provider_id, **kwargs):
        current = self._health.setdefault(provider_id, {
            "fresh": False,
            "last_successful_fetch_at": None,
            "last_attempt_at": None,
            "last_error": None,
        })
        current.update(kwargs)
        self._health[provider_id] = current

    async def commit_batch(
        self, provider_id, records, quarantined_items, cursor, health, *,
        expected_cursor=None,
    ):
        """Atomically persist revisions, quarantine, checkpoint, and health."""
        before = (
            deepcopy(self._records),
            deepcopy(self._quarantine),
            deepcopy(self._cursors),
            deepcopy(self._health),
        )
        try:
            if self._cursors.get(provider_id) != expected_cursor:
                raise RuntimeError("provider checkpoint changed during ingestion")
            inserted = []
            for record in records:
                if record["provider_id"] != provider_id:
                    raise ValueError("batch record provider identity mismatch")
                inserted.append(await self.persist_revision(record))
            for record, reason in quarantined_items:
                await self.quarantine(record, reason)
            await self.commit_cursor(provider_id, cursor)
            await self.record_provider_health(provider_id, **health)
            return tuple(inserted)
        except Exception:
            self._records, self._quarantine, self._cursors, self._health = before
            raise
