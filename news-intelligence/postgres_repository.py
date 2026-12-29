"""PostgreSQL-backed RNI repository using an asyncpg-compatible pool.

All writes for a provider batch (revisions, quarantine, checkpoint and health)
are committed in one database transaction. The provider-state row is locked
before comparing the caller's checkpoint, serializing concurrent batch commits.
"""
from __future__ import annotations

from datetime import datetime
import json
from typing import Any, Mapping, Sequence

from source_contract import SOURCE_CONTRACT_VERSION


class StaleCheckpointError(RuntimeError):
    """Raised when a provider checkpoint changed since the batch was fetched."""


def _db_timestamp(value):
    if value is None:
        return None
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str):
        parsed = datetime.fromisoformat(
            value[:-1] + "+00:00" if value.endswith("Z") else value
        )
    else:
        raise ValueError("health timestamps must be timezone-aware ISO strings or datetimes")
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("health timestamps must include a timezone")
    return parsed


def _health_values(health: Mapping[str, Any]) -> tuple[bool, datetime | None, datetime | None, str | None]:
    allowed = {
        "fresh", "last_attempt_at", "last_successful_fetch_at", "last_error",
    }
    unknown = set(health) - allowed
    if unknown:
        raise ValueError(f"unsupported provider health fields: {sorted(unknown)}")
    fresh = health.get("fresh", False)
    if type(fresh) is not bool:
        raise ValueError("provider health fresh must be a boolean")
    last_error = health.get("last_error")
    if last_error is not None and not isinstance(last_error, str):
        raise ValueError("provider health last_error must be a string or None")
    return (
        fresh,
        _db_timestamp(health.get("last_attempt_at")),
        _db_timestamp(health.get("last_successful_fetch_at")),
        last_error,
    )


class PostgresNewsRepository:
    def __init__(self, pool):
        self._pool = pool

    async def get_cursor(self, provider_id: str) -> str | None:
        async with self._pool.acquire() as connection:
            row = await connection.fetchrow(
                "SELECT cursor FROM rni_provider_state WHERE provider_id = $1",
                provider_id,
            )
        return row["cursor"] if row is not None else None

    async def get_provider_health(self, provider_id: str) -> dict[str, Any]:
        async with self._pool.acquire() as connection:
            row = await connection.fetchrow(
                """
                SELECT fresh, last_attempt_at, last_successful_fetch_at, last_error
                FROM rni_provider_state
                WHERE provider_id = $1
                """,
                provider_id,
            )
        if row is None:
            return {
                "fresh": False, "last_attempt_at": None,
                "last_successful_fetch_at": None, "last_error": None,
            }
        return dict(row)

    async def record_provider_health(self, provider_id: str, **health) -> None:
        allowed = {
            "fresh", "last_attempt_at", "last_successful_fetch_at", "last_error",
        }
        fresh, last_attempt_at, last_successful_fetch_at, last_error = _health_values(health)
        async with self._pool.acquire() as connection:
            await connection.execute(
                """
                INSERT INTO rni_provider_state
                    (provider_id, cursor, fresh, last_attempt_at,
                     last_successful_fetch_at, last_error)
                VALUES ($1, NULL, $2, $3, $4, $5)
                ON CONFLICT (provider_id) DO UPDATE
                SET fresh = EXCLUDED.fresh,
                    last_attempt_at = COALESCE(
                        EXCLUDED.last_attempt_at,
                        rni_provider_state.last_attempt_at
                    ),
                    last_successful_fetch_at = COALESCE(
                        EXCLUDED.last_successful_fetch_at,
                        rni_provider_state.last_successful_fetch_at
                    ),
                    last_error = EXCLUDED.last_error,
                    updated_at = NOW()
                """,
                provider_id,
                fresh,
                last_attempt_at,
                last_successful_fetch_at,
                last_error,
            )

    async def commit_batch(
        self,
        provider_id: str,
        records: Sequence[Mapping[str, Any]],
        quarantined: Sequence[tuple[Any, Exception]],
        next_cursor: str | None,
        health: Mapping[str, Any],
        *,
        expected_cursor: str | None,
    ) -> tuple[bool, ...]:
        """Atomically store one fetched batch and advance its checkpoint.

        The caller passes the checkpoint observed before fetching. A row lock
        plus compare-and-set prevents two workers committing from the same
        stale checkpoint. Identical revision retries are idempotent.
        """
        if not isinstance(provider_id, str) or not provider_id.strip():
            raise ValueError("provider_id must be a non-empty string")
        fresh, last_attempt_at, last_successful_fetch_at, last_error = _health_values(health)

        inserted: list[bool] = []
        async with self._pool.acquire() as connection:
            async with connection.transaction():
                await connection.execute(
                    """
                    INSERT INTO rni_provider_state
                        (provider_id, cursor, fresh, last_attempt_at,
                         last_successful_fetch_at, last_error)
                    VALUES ($1, NULL, FALSE, NULL, NULL, NULL)
                    ON CONFLICT (provider_id) DO NOTHING
                    """,
                    provider_id,
                )
                state = await connection.fetchrow(
                    """
                    SELECT cursor
                    FROM rni_provider_state
                    WHERE provider_id = $1
                    FOR UPDATE
                    """,
                    provider_id,
                )
                actual_cursor = state["cursor"] if state else None
                if actual_cursor != expected_cursor:
                    raise StaleCheckpointError(
                        "provider checkpoint changed while batch was being fetched"
                    )

                for record in records:
                    if record.get("provider_id") != provider_id:
                        raise ValueError("batch record provider identity mismatch")
                    item_id = record.get("provider_item_id")
                    revision_id = record.get("revision_id")
                    sequence = record.get("revision_sequence")
                    content_hash = record.get("content_hash")
                    if not all(isinstance(value, str) and value for value in
                               (item_id, revision_id, content_hash)):
                        raise ValueError("revision identity and content hash are required")
                    if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 1:
                        raise ValueError("revision_sequence must be a positive integer")

                    existing = await connection.fetchrow(
                        """
                        SELECT content_hash, revision_sequence, supersedes_revision_id
                        FROM rni_news_revisions
                        WHERE provider_id = $1
                          AND provider_item_id = $2
                          AND revision_id = $3
                        """,
                        provider_id, item_id, revision_id,
                    )
                    if existing is not None:
                        if (
                            existing["content_hash"] != content_hash
                            or existing["revision_sequence"] != sequence
                            or existing["supersedes_revision_id"] != record.get("supersedes_revision_id")
                        ):
                            raise ValueError(
                                "revision identity reused with conflicting immutable metadata"
                            )
                        inserted.append(False)
                        continue

                    latest = await connection.fetchrow(
                        """
                        SELECT revision_id, revision_sequence
                        FROM rni_news_revisions
                        WHERE provider_id = $1 AND provider_item_id = $2
                        ORDER BY revision_sequence DESC
                        LIMIT 1
                        """,
                        provider_id, item_id,
                    )
                    supersedes = record.get("supersedes_revision_id")
                    if sequence == 1:
                        if supersedes is not None or latest is not None:
                            raise ValueError("initial revision conflicts with existing lineage")
                    else:
                        if not isinstance(supersedes, str) or not supersedes:
                            raise ValueError("later revision must identify its predecessor")
                        if latest is None or latest["revision_id"] != supersedes:
                            raise ValueError("revision must supersede the latest stored revision")
                        if latest["revision_sequence"] >= sequence:
                            raise ValueError("revision sequence must increase")

                    await connection.execute(
                        """
                        INSERT INTO rni_news_revisions
                            (provider_id, provider_item_id, revision_id,
                             revision_sequence, supersedes_revision_id,
                             content_hash, source_contract_version, record)
                        VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb)
                        """,
                        provider_id, item_id, revision_id, sequence,
                        supersedes, content_hash, SOURCE_CONTRACT_VERSION,
                        json.dumps(dict(record), ensure_ascii=False, separators=(",", ":")),
                    )
                    inserted.append(True)

                for raw_record, reason in quarantined:
                    payload = raw_record.payload if hasattr(raw_record, "payload") else raw_record
                    provider_item_id = (
                        payload.get("provider_item_id")
                        if isinstance(payload, Mapping) else None
                    )
                    kind = (
                        raw_record.kind if hasattr(raw_record, "kind")
                        else payload.get("kind") if isinstance(payload, Mapping) else None
                    )
                    # Never persist raw content, payloads, or exception messages.
                    await connection.execute(
                        """
                        INSERT INTO rni_news_quarantine
                            (provider_id, provider_item_id, item_kind, reason_code)
                        VALUES ($1, $2, $3, $4)
                        """,
                        provider_id,
                        provider_item_id if isinstance(provider_item_id, str) else None,
                        kind if isinstance(kind, str) else None,
                        type(reason).__name__,
                    )

                await connection.execute(
                    """
                    UPDATE rni_provider_state
                    SET cursor = $2,
                        fresh = $3,
                        last_attempt_at = $4,
                        last_successful_fetch_at = $5,
                        last_error = $6,
                        updated_at = NOW()
                    WHERE provider_id = $1
                    """,
                    provider_id,
                    next_cursor,
                    fresh,
                    last_attempt_at,
                    last_successful_fetch_at,
                    last_error,
                )
        return tuple(inserted)
