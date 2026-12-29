"""PostgreSQL adapter for the metadata-only RNI rejection audit sink."""

from collections.abc import Mapping
from typing import Any


_EVENT_FIELDS = frozenset({
    "event_id",
    "route_template",
    "http_method",
    "http_status",
    "reason_code",
    "actor_id",
    "correlation_id",
})


class PostgresRejectionAuditSink:
    """Append rejected-request metadata through one restricted database function."""

    def __init__(self, pool: Any):
        if pool is None or not callable(getattr(pool, "execute", None)):
            raise ValueError("a PostgreSQL pool with execute() is required")
        self._pool = pool

    async def append_rejection(self, event: Mapping[str, Any]) -> None:
        if not isinstance(event, Mapping) or set(event) != _EVENT_FIELDS:
            raise ValueError("rejection audit event has an invalid shape")

        await self._pool.execute(
            """
            SELECT public.rni_append_security_audit_rejection_v1(
                $1::uuid, $2::text, $3::text, $4::integer,
                $5::text, $6::text, $7::text
            )
            """,
            event["event_id"],
            event["route_template"],
            event["http_method"],
            event["http_status"],
            event["reason_code"],
            event["actor_id"],
            event["correlation_id"],
        )
