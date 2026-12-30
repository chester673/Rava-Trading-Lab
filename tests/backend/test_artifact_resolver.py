from __future__ import annotations

import pytest

from backend.app.artifact_resolver import (
    SQLiteSnapshotResolver,
    SnapshotReferenceError,
)
from backend.app.repository import Repository
from reproducibility_manifest import canonical_sha256
from reproducibility_verification import verify_manifest_artifacts


def _repository(tmp_path):
    repository = Repository(tmp_path / "resolver.sqlite3")
    strategy = repository.create_strategy({
        "identity": {"id": "resolver-test", "name": "Resolver test", "version": 1},
        "market": {"symbol": "XAUUSD", "timeframe": "M5"},
    })
    backtest_id = repository.create_backtest_with_snapshots(
        strategy["id"],
        {
            "strategy_id": strategy["id"],
            "bars": [
                {"timestamp": "2026-12-29T10:00:00Z", "close": 100.0},
                {"timestamp": "2026-12-29T10:05:00Z", "close": 101.0},
            ],
        },
    )
    return repository, strategy, backtest_id


def test_resolver_returns_only_the_requested_snapshot_kind(tmp_path):
    repository, _, backtest_id = _repository(tmp_path)
    resolver = SQLiteSnapshotResolver(repository)

    strategy_ref = (
        f"sqlite://backtest_input_snapshots/{backtest_id}/strategy_snapshot_json"
    )
    dataset_ref = (
        f"sqlite://backtest_input_snapshots/{backtest_id}/dataset_snapshot_json"
    )

    assert resolver.resolve_strategy_snapshot(strategy_ref) == {
        "identity": {"id": "resolver-test", "name": "Resolver test", "version": 1},
        "market": {"symbol": "XAUUSD", "timeframe": "M5"},
    }
    assert resolver.resolve_dataset_snapshot(dataset_ref) == [
        {"timestamp": "2026-12-29T10:00:00Z", "close": 100.0},
        {"timestamp": "2026-12-29T10:05:00Z", "close": 101.0},
    ]


@pytest.mark.parametrize("reference", [
    "",
    "sqlite://backtest_input_snapshots/0/strategy_snapshot_json",
    "sqlite://backtest_input_snapshots/01/strategy_snapshot_json",
    "sqlite://backtest_input_snapshots/-1/strategy_snapshot_json",
    "sqlite://backtest_input_snapshots/1/strategy_snapshot_json/../../backtests",
    "sqlite://backtest_input_snapshots/1/unknown_column",
    "file:///etc/passwd",
    "https://example.invalid/snapshot",
    "sqlite://backtest_input_snapshots/9223372036854775808/strategy_snapshot_json",
    "sqlite://backtest_input_snapshots/1/strategy_snapshot_json;DROP TABLE backtests",
])
def test_resolver_rejects_noncanonical_or_unsafe_references(tmp_path, reference):
    repository, _, _ = _repository(tmp_path)
    resolver = SQLiteSnapshotResolver(repository)

    with pytest.raises(SnapshotReferenceError):
        resolver.resolve_strategy_snapshot(reference)


def test_resolver_rejects_cross_kind_reference(tmp_path):
    repository, _, backtest_id = _repository(tmp_path)
    resolver = SQLiteSnapshotResolver(repository)
    dataset_ref = (
        f"sqlite://backtest_input_snapshots/{backtest_id}/dataset_snapshot_json"
    )

    with pytest.raises(SnapshotReferenceError, match="kind"):
        resolver.resolve_strategy_snapshot(dataset_ref)


def test_resolver_returns_none_for_well_formed_missing_snapshot(tmp_path):
    repository, _, _ = _repository(tmp_path)
    resolver = SQLiteSnapshotResolver(repository)

    assert resolver.resolve_strategy_snapshot(
        "sqlite://backtest_input_snapshots/999999/strategy_snapshot_json"
    ) is None


def test_resolver_rejects_wrong_json_shape(tmp_path):
    repository, _, backtest_id = _repository(tmp_path)
    resolver = SQLiteSnapshotResolver(repository)

    with repository.connect() as connection:
        connection.execute("DROP TRIGGER backtest_snapshots_no_update")
        connection.execute(
            "UPDATE backtest_input_snapshots SET dataset_snapshot_json = ? "
            "WHERE backtest_id = ?",
            ('{"not":"an array"}', backtest_id),
        )

    reference = (
        f"sqlite://backtest_input_snapshots/{backtest_id}/dataset_snapshot_json"
    )
    with pytest.raises(SnapshotReferenceError, match="unexpected JSON shape"):
        resolver.resolve_dataset_snapshot(reference)


def test_resolver_rejects_non_object_dataset_rows(tmp_path):
    repository, _, backtest_id = _repository(tmp_path)
    resolver = SQLiteSnapshotResolver(repository)

    with repository.connect() as connection:
        connection.execute("DROP TRIGGER backtest_snapshots_no_update")
        connection.execute(
            "UPDATE backtest_input_snapshots SET dataset_snapshot_json = ? "
            "WHERE backtest_id = ?",
            ('[{"ok":true},42]', backtest_id),
        )

    reference = (
        f"sqlite://backtest_input_snapshots/{backtest_id}/dataset_snapshot_json"
    )
    with pytest.raises(SnapshotReferenceError, match="rows must be JSON objects"):
        resolver.resolve_dataset_snapshot(reference)


def test_resolver_rejects_oversized_snapshot_before_fetching_content(tmp_path):
    repository, _, backtest_id = _repository(tmp_path)
    resolver = SQLiteSnapshotResolver(repository)
    oversized = '"' + ("x" * (4 * 1024 * 1024)) + '"'

    with repository.connect() as connection:
        connection.execute("DROP TRIGGER backtest_snapshots_no_update")
        connection.execute(
            "UPDATE backtest_input_snapshots SET strategy_snapshot_json = ? "
            "WHERE backtest_id = ?",
            (oversized, backtest_id),
        )

    reference = (
        f"sqlite://backtest_input_snapshots/{backtest_id}/strategy_snapshot_json"
    )
    with pytest.raises(SnapshotReferenceError, match="size limit"):
        resolver.resolve_strategy_snapshot(reference)


def test_verification_uses_snapshot_resolver_but_stays_incomplete_without_other_evidence(tmp_path):
    repository, _, backtest_id = _repository(tmp_path)
    resolver = SQLiteSnapshotResolver(repository)
    strategy_ref = (
        f"sqlite://backtest_input_snapshots/{backtest_id}/strategy_snapshot_json"
    )
    dataset_ref = (
        f"sqlite://backtest_input_snapshots/{backtest_id}/dataset_snapshot_json"
    )
    strategy = resolver.resolve_strategy_snapshot(strategy_ref)
    dataset = resolver.resolve_dataset_snapshot(dataset_ref)
    manifest = {
        "strategy": {
            "snapshot_ref": strategy_ref,
            "specification_sha256": canonical_sha256(strategy),
        },
        "dataset": {
            "snapshot_ref": dataset_ref,
            "canonical_bars_sha256": canonical_sha256(dataset),
        },
        "runtime": {"dependency_lock_ref": None, "dependency_lock_sha256": None},
        "engine": {"engine_source_commit": None},
        "execution": {},
        "validation": {},
    }

    result = verify_manifest_artifacts(manifest, resolver)

    assert dict(result.checks)["strategy_snapshot"] == "verified"
    assert dict(result.checks)["dataset_snapshot"] == "verified"
    assert dict(result.checks)["dependency_lock"] == "unverifiable"
    assert dict(result.checks)["engine_identity"] == "unverifiable"
    assert result.status == "unverifiable"
    assert result.classification == "incomplete"
