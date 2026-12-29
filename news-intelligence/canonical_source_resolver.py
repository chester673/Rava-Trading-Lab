"""Least-privilege resolver for immutable, exact RNI source revisions."""
from __future__ import annotations

from dataclasses import dataclass
import re

from source_contract import SOURCE_CONTRACT_VERSION, canonical_source_fields


class SourceRevisionIntegrityError(RuntimeError):
    """Raised when a stored source revision fails identity or field validation."""


@dataclass(frozen=True)
class CanonicalSourceRevision:
    provider_id: str
    provider_item_id: str
    source_revision: str
    source_contract_version: str
    title_text: str
    body_text: str
    title_sha256: str
    body_sha256: str

    @property
    def revision_id(self) -> str:
        """Expose the identity name expected by the Rights Authority protocol."""
        return self.source_revision


class PostgresCanonicalSourceResolver:
    """Read exact title/body fields from the narrow, read-only source view."""

    _QUERY_TEMPLATE = """
        SELECT provider_id, provider_item_id, source_revision,
               record_schema_version, record_provider_id,
               record_provider_item_id, record_source_revision,
               source_contract_version, title_text, body_text
        FROM "{schema}".rni_rights_canonical_source_v1
        WHERE provider_id = $1
          AND provider_item_id = $2
          AND source_revision = $3
    """

    def __init__(self, pool, *, schema: str = "public"):
        if not isinstance(schema, str) or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", schema) is None:
            raise ValueError("schema must be a simple PostgreSQL identifier")
        self._pool = pool
        self._query = self._QUERY_TEMPLATE.format(schema=schema)

    async def get_exact_source_revision(
        self, provider_id: str, provider_item_id: str, revision_id: str
    ) -> CanonicalSourceRevision | None:
        """Implement the Rights Authority resolver protocol."""
        return await self.resolve(provider_id, provider_item_id, revision_id)

    async def resolve(
        self, provider_id: str, provider_item_id: str, source_revision: str
    ) -> CanonicalSourceRevision | None:
        for name, value in (
            ("provider_id", provider_id),
            ("provider_item_id", provider_item_id),
            ("source_revision", source_revision),
        ):
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} must be a non-empty string")

        async with self._pool.acquire() as connection:
            row = await connection.fetchrow(
                self._query, provider_id, provider_item_id, source_revision
            )
        if row is None:
            return None

        expected = {
            "provider_id": provider_id,
            "provider_item_id": provider_item_id,
            "source_revision": source_revision,
            "record_provider_id": provider_id,
            "record_provider_item_id": provider_item_id,
            "record_source_revision": source_revision,
        }
        for field, value in expected.items():
            if row[field] != value:
                raise SourceRevisionIntegrityError(
                    f"canonical source identity mismatch: {field}"
                )
        if row["record_schema_version"] != "1.0.0":
            raise SourceRevisionIntegrityError("unsupported stored article schema version")
        if row["source_contract_version"] != SOURCE_CONTRACT_VERSION:
            raise SourceRevisionIntegrityError("unsupported canonical source contract version")

        try:
            fields = canonical_source_fields(row["title_text"], row["body_text"])
        except (TypeError, ValueError) as exc:
            raise SourceRevisionIntegrityError(
                "canonical source revision lacks valid exact title/body fields"
            ) from exc

        return CanonicalSourceRevision(
            provider_id=provider_id,
            provider_item_id=provider_item_id,
            source_revision=source_revision,
            source_contract_version=SOURCE_CONTRACT_VERSION,
            title_text=fields.title_text,
            body_text=fields.body_text,
            title_sha256=fields.title_sha256,
            body_sha256=fields.body_sha256,
        )
