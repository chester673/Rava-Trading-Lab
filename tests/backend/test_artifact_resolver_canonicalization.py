from __future__ import annotations

import pytest

from backend.app.artifact_resolver import SQLiteSnapshotResolver, SnapshotReferenceError
from backend.app.repository import Repository


def _snapshot_repository(tmp_path):
    repository = Repository(tmp_path / "canonical-resolver.sqlite3")
    strategy = repository.create_strategy({
        "identity": {"id": "canonical-test", "name": "Canonical test", "version": 1},
        "market": {"symbol": "XAUUSD", "timeframe": "M5"},
    })
    backtest_id = repository.create_backtest_with_snapshots(
        strategy["id"],
        {"strategy_id": strategy["id"], "bars": [{"timestamp": "2026-12-29T10:00:00Z"}]},
    )
    return repository, backtest_id


def test_resolver_rejects_noncanonical_json_even_when_json_is_parseable(tmp_path):
    repository, backtest_id = _snapshot_repository(tmp_path)
    resolver = SQLiteSnapshotResolver(repository)
    with repository.connect() as connection:
        connection.execute("DROP TRIGGER backtest_snapshots_no_update")
        connection.execute(
            "UPDATE backtest_input_snapshots SET strategy_snapshot_json = ? WHERE backtest_id = ?",
            ('{ "identity": {"id":"canonical-test","name":"Canonical test","version":1}, '
             '"market":{"symbol":"XAUUSD","timeframe":"M5"} }', backtest_id),
        )

    reference = (
        f"sqlite://backtest_input_snapshots/{backtest_id}/strategy_snapshot_json"
    )
    with pytest.raises(SnapshotReferenceError, match="canonical JCS"):
        resolver.resolve_strategy_snapshot(reference)


def test_resolver_refuses_legacy_snapshot_canonicalization_marker(tmp_path):
    repository, backtest_id = _snapshot_repository(tmp_path)
    resolver = SQLiteSnapshotResolver(repository)
    with repository.connect() as connection:
        connection.execute("DROP TRIGGER backtest_snapshots_no_update")
        connection.execute(
            "UPDATE backtest_input_snapshots SET canonicalization_version = ? WHERE backtest_id = ?",
            ("legacy-json-v0", backtest_id),
        )

    reference = (
        f"sqlite://backtest_input_snapshots/{backtest_id}/strategy_snapshot_json"
    )
    with pytest.raises(SnapshotReferenceError, match="canonicalization version"):
        resolver.resolve_strategy_snapshot(reference)
