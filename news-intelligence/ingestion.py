"""Revision-aware ingestion orchestration scaffold."""
from __future__ import annotations


class IngestionError(RuntimeError):
    """Raised when an ingestion batch cannot be safely committed."""


async def ingest_batch(provider, repository, cursor, *, now=None):
    """Fetch, validate, persist and checkpoint one provider batch."""
    raise NotImplementedError("revision-aware ingestion is not implemented yet")
