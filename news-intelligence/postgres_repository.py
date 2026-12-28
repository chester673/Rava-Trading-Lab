"""PostgreSQL-backed RNI repository.

Implementation is intentionally pending; this module establishes the import
surface so contract tests can exercise the repository behavior.
"""


class StaleCheckpointError(RuntimeError):
    """Raised when a provider checkpoint changed since the batch was fetched."""


class PostgresNewsRepository:
    def __init__(self, pool):
        self._pool = pool

    async def commit_batch(
        self, provider_id, records, quarantined, *, expected_cursor,
        next_cursor, health,
    ):
        raise NotImplementedError("PostgreSQL atomic batch persistence is not implemented")
