"""One-time, operation-bound translation permits for RNI."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime


@dataclass(frozen=True)
class TranslationPermit:
    permit_id: str
    operation_id: str
    decision_id: str
    decision_version: int
    expires_at: datetime


class PostgresTranslationPermitService:
    def __init__(
        self, *, authority_pool=None, writer_pool=None,
        trusted_public_keys=None, max_permit_lifetime_seconds=None,
    ):
        self._authority_pool = authority_pool
        self._writer_pool = writer_pool
        self._trusted_public_keys = trusted_public_keys
        self._max_permit_lifetime_seconds = max_permit_lifetime_seconds

    async def issue(self, *args, **kwargs):
        raise NotImplementedError("permit issuance is not implemented yet")

    async def consume(self, *args, **kwargs):
        raise NotImplementedError("permit consumption is not implemented yet")
