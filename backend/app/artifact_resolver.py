"""Bounded resolver for immutable SQLite backtest input snapshots.

This adapter resolves only the two reference forms emitted by Repository.
It deliberately does not resolve dependency locks or engine artifacts; those
require separate trusted storage and Git-object evidence providers.
"""
from __future__ import annotations

import json
import re
from typing import Any

from reproducibility_manifest import (
    CANONICALIZATION_VERSION,
    ManifestCanonicalizationError,
    canonical_json_bytes,
)

from .repository import Repository


_REFERENCE_RE = re.compile(
    r"sqlite://backtest_input_snapshots/([1-9][0-9]{0,18})/"
    r"(strategy_snapshot_json|dataset_snapshot_json)\Z"
)
_MAX_SQLITE_ROW_ID = 2**63 - 1
_MAX_SNAPSHOT_BYTES = 4 * 1024 * 1024


class SnapshotReferenceError(ValueError):
    """Raised when a snapshot reference or its stored representation is invalid."""


class SQLiteSnapshotResolver:
    """Resolve immutable strategy/dataset snapshots from one configured database.

    References are parsed as opaque identifiers, never as filesystem paths or
    SQL fragments. Column names come exclusively from a fixed two-value allowlist.
    Only snapshots carrying the current canonicalization marker and exact JCS
    bytes are eligible for verification.
    """

    def __init__(self, repository: Repository) -> None:
        if not isinstance(repository, Repository):
            raise TypeError("repository must be a Repository instance")
        self._repository = repository

    @staticmethod
    def _parse_reference(reference: str) -> tuple[int, str]:
        if not isinstance(reference, str) or len(reference) > 128:
            raise SnapshotReferenceError("invalid snapshot reference")
        match = _REFERENCE_RE.fullmatch(reference)
        if match is None:
            raise SnapshotReferenceError("unsupported snapshot reference")
        backtest_id = int(match.group(1))
        if backtest_id > _MAX_SQLITE_ROW_ID:
            raise SnapshotReferenceError("snapshot identifier is out of range")
        return backtest_id, match.group(2)

    def _resolve(self, reference: str, expected_column: str, expected_type: type) -> Any:
        backtest_id, column = self._parse_reference(reference)
        if column != expected_column:
            raise SnapshotReferenceError("snapshot reference kind does not match resolver")

        # The interpolated identifier is selected only from the fixed allowlist
        # above. All untrusted values remain bound SQL parameters.
        with self._repository.connect() as connection:
            size_row = connection.execute(
                f"SELECT length({column}) AS snapshot_size, canonicalization_version "
                "FROM backtest_input_snapshots WHERE backtest_id = ?",
                (backtest_id,),
            ).fetchone()
            if size_row is None:
                return None
            if size_row["canonicalization_version"] != CANONICALIZATION_VERSION:
                raise SnapshotReferenceError("unsupported snapshot canonicalization version")
            if size_row["snapshot_size"] is None or size_row["snapshot_size"] > _MAX_SNAPSHOT_BYTES:
                raise SnapshotReferenceError("stored snapshot exceeds resolver size limit")
            row = connection.execute(
                f"SELECT {column} FROM backtest_input_snapshots WHERE backtest_id = ?",
                (backtest_id,),
            ).fetchone()

        raw = row[column]
        if not isinstance(raw, str):
            raise SnapshotReferenceError("stored snapshot is not UTF-8 JSON text")
        try:
            raw_size = len(raw.encode("utf-8"))
        except UnicodeError as exc:
            raise SnapshotReferenceError("stored snapshot is not valid UTF-8 text") from exc
        if raw_size > _MAX_SNAPSHOT_BYTES:
            raise SnapshotReferenceError("stored snapshot exceeds resolver size limit")
        try:
            value = json.loads(raw)
        except (json.JSONDecodeError, TypeError, ValueError) as exc:
            raise SnapshotReferenceError("stored snapshot is malformed JSON") from exc
        if not isinstance(value, expected_type):
            raise SnapshotReferenceError("stored snapshot has an unexpected JSON shape")
        try:
            canonical = canonical_json_bytes(value, version=CANONICALIZATION_VERSION).decode("utf-8")
        except (ManifestCanonicalizationError, TypeError, ValueError, UnicodeError) as exc:
            raise SnapshotReferenceError("stored snapshot violates its canonicalization contract") from exc
        if raw != canonical:
            raise SnapshotReferenceError("stored snapshot bytes are not canonical JCS")
        return value

    def resolve_strategy_snapshot(self, reference: str) -> dict[str, Any] | None:
        """Return a strategy object, or None when the referenced row is absent."""
        return self._resolve(reference, "strategy_snapshot_json", dict)

    def resolve_dataset_snapshot(self, reference: str) -> list[dict[str, Any]] | None:
        """Return a dataset array, or None when the referenced row is absent."""
        value = self._resolve(reference, "dataset_snapshot_json", list)
        if value is not None and not all(isinstance(item, dict) for item in value):
            raise SnapshotReferenceError("dataset snapshot rows must be JSON objects")
        return value
