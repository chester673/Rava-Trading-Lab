"""SQLite persistence for the backend MVP."""
from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


SPEC_ROOT = Path(__file__).resolve().parents[2] / "strategy-spec"
if str(SPEC_ROOT) not in sys.path:
    sys.path.insert(0, str(SPEC_ROOT))

from reproducibility_manifest import (  # noqa: E402
    CANONICALIZATION_VERSION,
    build_manifest,
    canonical_json_bytes,
    canonical_sha256,
    finalize_manifest,
)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _canonical_json(value: Any) -> str:
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False
    )


def _sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _canonical_snapshot_json(value: Any) -> str:
    """Serialize immutable run inputs using the manifest's versioned JCS contract."""
    return canonical_json_bytes(value, version=CANONICALIZATION_VERSION).decode("utf-8")


class SnapshotIntegrityError(RuntimeError):
    """Raised when persisted input bytes no longer match their recorded digests."""


class Repository:
    def __init__(self, path: str | Path):
        self.path = str(path)
        if self.path == ":memory:":
            raise ValueError("file-backed SQLite is required; ':memory:' is unsupported")
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self.init_schema()

    def connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        return connection

    def init_schema(self) -> None:
        with self.connect() as connection:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS strategies (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    strategy_id TEXT NOT NULL,
                    name TEXT NOT NULL,
                    version INTEGER NOT NULL,
                    symbol TEXT NOT NULL,
                    timeframe TEXT NOT NULL,
                    specification_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_strategies_created_at ON strategies(created_at DESC);

                CREATE TABLE IF NOT EXISTS backtests (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    strategy_record_id INTEGER NOT NULL REFERENCES strategies(id),
                    status TEXT NOT NULL CHECK(status IN ('running', 'succeeded', 'failed')),
                    request_json TEXT NOT NULL,
                    report_json TEXT,
                    result_sha256 TEXT CHECK(result_sha256 IS NULL OR length(result_sha256) = 64),
                    manifest_json TEXT,
                    error TEXT,
                    created_at TEXT NOT NULL,
                    finished_at TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_backtests_created_at ON backtests(created_at DESC);

                CREATE TABLE IF NOT EXISTS backtest_input_snapshots (
                    backtest_id INTEGER PRIMARY KEY REFERENCES backtests(id),
                    strategy_snapshot_json TEXT NOT NULL,
                    dataset_snapshot_json TEXT NOT NULL,
                    strategy_snapshot_sha256 TEXT NOT NULL CHECK(length(strategy_snapshot_sha256) = 64),
                    dataset_snapshot_sha256 TEXT NOT NULL CHECK(length(dataset_snapshot_sha256) = 64),
                    canonicalization_version TEXT NOT NULL DEFAULT 'legacy-json-v0',
                    reproducibility_status TEXT NOT NULL DEFAULT 'incomplete'
                        CHECK(reproducibility_status = 'incomplete')
                );
                CREATE TRIGGER IF NOT EXISTS backtest_snapshots_no_update
                BEFORE UPDATE ON backtest_input_snapshots
                BEGIN SELECT RAISE(ABORT, 'backtest input snapshots are immutable'); END;
                CREATE TRIGGER IF NOT EXISTS backtest_snapshots_no_delete
                BEFORE DELETE ON backtest_input_snapshots
                BEGIN SELECT RAISE(ABORT, 'backtest input snapshots are immutable'); END;
                """
            )
            # Additive migration for existing databases; legacy rows remain readable.
            columns = {row["name"] for row in connection.execute("PRAGMA table_info(backtests)")}
            if "result_sha256" not in columns:
                try:
                    connection.execute("ALTER TABLE backtests ADD COLUMN result_sha256 TEXT")
                except sqlite3.OperationalError:
                    # Multiple workers may initialize the same database together.
                    # Accept only the benign race where another worker added it.
                    refreshed = {
                        row["name"]
                        for row in connection.execute("PRAGMA table_info(backtests)")
                    }
                    if "result_sha256" not in refreshed:
                        raise
            if "manifest_json" not in columns:
                try:
                    connection.execute("ALTER TABLE backtests ADD COLUMN manifest_json TEXT")
                except sqlite3.OperationalError:
                    refreshed = {
                        row["name"] for row in connection.execute("PRAGMA table_info(backtests)")
                    }
                    if "manifest_json" not in refreshed:
                        raise
            snapshot_columns = {
                row["name"]
                for row in connection.execute("PRAGMA table_info(backtest_input_snapshots)")
            }
            if "canonicalization_version" not in snapshot_columns:
                try:
                    connection.execute(
                        "ALTER TABLE backtest_input_snapshots ADD COLUMN "
                        "canonicalization_version TEXT NOT NULL DEFAULT 'legacy-json-v0'"
                    )
                except sqlite3.OperationalError:
                    refreshed = {
                        row["name"]
                        for row in connection.execute(
                            "PRAGMA table_info(backtest_input_snapshots)"
                        )
                    }
                    if "canonicalization_version" not in refreshed:
                        raise

    @staticmethod
    def _strategy(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "strategy_id": row["strategy_id"],
            "name": row["name"],
            "version": row["version"],
            "symbol": row["symbol"],
            "timeframe": row["timeframe"],
            "specification": json.loads(row["specification_json"]),
            "created_at": row["created_at"],
        }

    def create_strategy(self, specification: dict[str, Any]) -> dict[str, Any]:
        identity = specification["identity"]
        market = specification["market"]
        created_at = utc_now()
        with self.connect() as connection:
            cursor = connection.execute(
                """INSERT INTO strategies
                (strategy_id, name, version, symbol, timeframe, specification_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (
                    identity["id"], identity["name"], identity["version"],
                    market["symbol"], market["timeframe"],
                    _canonical_json(specification), created_at,
                ),
            )
            row = connection.execute("SELECT * FROM strategies WHERE id = ?", (cursor.lastrowid,)).fetchone()
        return self._strategy(row)

    def list_strategies(self) -> list[dict[str, Any]]:
        with self.connect() as connection:
            rows = connection.execute("SELECT * FROM strategies ORDER BY id DESC").fetchall()
        return [self._strategy(row) for row in rows]

    def get_strategy(self, record_id: int) -> dict[str, Any] | None:
        with self.connect() as connection:
            row = connection.execute("SELECT * FROM strategies WHERE id = ?", (record_id,)).fetchone()
        return self._strategy(row) if row else None

    @staticmethod
    def _backtest(row: sqlite3.Row) -> dict[str, Any]:
        report_json = row["report_json"]
        result_digest = row["result_sha256"]
        if result_digest is not None:
            if report_json is None:
                raise SnapshotIntegrityError("backtest result digest has no report")
            if not hmac.compare_digest(_sha256_text(report_json), result_digest):
                raise SnapshotIntegrityError("backtest result digest mismatch")
        manifest_json = row["manifest_json"]
        manifest = None
        if manifest_json is not None:
            try:
                manifest = json.loads(manifest_json)
                if not hmac.compare_digest(
                    manifest_json, _canonical_snapshot_json(manifest)
                ):
                    raise SnapshotIntegrityError("manifest canonicalization mismatch")
                artifacts = manifest["artifacts"]
                manifest_digest = artifacts["manifest_sha256"]
            except (KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
                raise SnapshotIntegrityError("backtest manifest is malformed") from exc
            if manifest_digest is None:
                if row["status"] != "running" or manifest.get("execution_state") != "running":
                    raise SnapshotIntegrityError("finalized backtest has an unfinalized manifest")
            else:
                if not isinstance(manifest_digest, str):
                    raise SnapshotIntegrityError("manifest digest is invalid")
                if manifest.get("execution_state") != row["status"]:
                    raise SnapshotIntegrityError("manifest execution state mismatch")
                digest_payload = json.loads(manifest_json)
                del digest_payload["artifacts"]["manifest_sha256"]
                expected_manifest_digest = canonical_sha256(digest_payload)
                if not hmac.compare_digest(expected_manifest_digest, manifest_digest):
                    raise SnapshotIntegrityError("manifest digest mismatch")
                if artifacts.get("result_sha256") != result_digest:
                    raise SnapshotIntegrityError("manifest result digest mismatch")

        return {
            "id": row["id"],
            "strategy_id": row["strategy_record_id"],
            "status": row["status"],
            "request": json.loads(row["request_json"]),
            "report": json.loads(report_json) if report_json else None,
            "result_sha256": result_digest,
            "manifest": manifest,
            "error": row["error"],
            "created_at": row["created_at"],
            "finished_at": row["finished_at"],
        }

    def create_backtest_with_snapshots(
        self,
        strategy_record_id: int,
        request: dict[str, Any],
        *,
        manifest_context: dict[str, Any] | None = None,
    ) -> int:
        """Atomically persist run request, snapshots, and initial run manifest."""
        run_id = str(uuid.uuid4())
        created_at = utc_now()
        with self.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            strategy_row = connection.execute(
                "SELECT specification_json FROM strategies WHERE id = ?",
                (strategy_record_id,),
            ).fetchone()
            if strategy_row is None:
                raise LookupError("strategy not found")
            strategy_json = _canonical_snapshot_json(json.loads(strategy_row["specification_json"]))
            dataset_json = _canonical_snapshot_json(request["bars"])
            request_json = _canonical_json(request)
            cursor = connection.execute(
                """INSERT INTO backtests
                (strategy_record_id, status, request_json, created_at)
                VALUES (?, 'running', ?, ?)""",
                (strategy_record_id, request_json, created_at),
            )
            backtest_id = int(cursor.lastrowid)
            connection.execute(
                """INSERT INTO backtest_input_snapshots
                (backtest_id, strategy_snapshot_json, dataset_snapshot_json,
                 strategy_snapshot_sha256, dataset_snapshot_sha256, canonicalization_version)
                VALUES (?, ?, ?, ?, ?, ?)""",
                (
                    backtest_id, strategy_json, dataset_json,
                    _sha256_text(strategy_json), _sha256_text(dataset_json),
                    CANONICALIZATION_VERSION,
                ),
            )
            if manifest_context is not None:
                context = json.loads(_canonical_json(manifest_context))
                dataset_metadata = context["dataset_metadata"]
                dataset_metadata["dataset_id"] = run_id
                manifest = build_manifest(
                    run_id=run_id,
                    created_at=created_at,
                    strategy_snapshot=json.loads(strategy_json),
                    strategy_snapshot_ref=(
                        f"sqlite://backtest_input_snapshots/{backtest_id}/strategy_snapshot_json"
                    ),
                    dataset_metadata=dataset_metadata,
                    bars=json.loads(dataset_json),
                    dataset_snapshot_ref=(
                        f"sqlite://backtest_input_snapshots/{backtest_id}/dataset_snapshot_json"
                    ),
                    engine=context["engine"],
                    runtime=context["runtime"],
                    execution=context["execution"],
                    validation=context["validation"],
                )
                manifest["strategy"]["strategy_record_id"] = str(strategy_record_id)
                connection.execute(
                    "UPDATE backtests SET manifest_json = ? WHERE id = ?",
                    (_canonical_snapshot_json(manifest), backtest_id),
                )
            connection.commit()
        return backtest_id

    def get_backtest_inputs(self, backtest_id: int) -> dict[str, Any] | None:
        """Return the exact persisted inputs and verify their manifest bindings."""
        with self.connect() as connection:
            row = connection.execute(
                """SELECT b.*, s.strategy_snapshot_json, s.dataset_snapshot_json,
                          s.strategy_snapshot_sha256, s.dataset_snapshot_sha256,
                          s.canonicalization_version, s.reproducibility_status
                   FROM backtest_input_snapshots AS s
                   JOIN backtests AS b ON b.id = s.backtest_id
                   WHERE s.backtest_id = ?""",
                (backtest_id,),
            ).fetchone()
        if row is None:
            return None

        backtest = self._backtest(row)
        strategy_json = row["strategy_snapshot_json"]
        dataset_json = row["dataset_snapshot_json"]
        canonicalization_version = row["canonicalization_version"]
        if canonicalization_version == CANONICALIZATION_VERSION:
            try:
                canonical_strategy = _canonical_snapshot_json(json.loads(strategy_json))
                canonical_dataset = _canonical_snapshot_json(json.loads(dataset_json))
            except (TypeError, ValueError, json.JSONDecodeError) as exc:
                raise SnapshotIntegrityError(
                    "snapshot does not satisfy its canonicalization contract"
                ) from exc
            if (
                not hmac.compare_digest(strategy_json, canonical_strategy)
                or not hmac.compare_digest(dataset_json, canonical_dataset)
            ):
                raise SnapshotIntegrityError("snapshot canonicalization mismatch")
        elif canonicalization_version != "legacy-json-v0":
            raise SnapshotIntegrityError("unsupported snapshot canonicalization version")

        actual_strategy_digest = _sha256_text(strategy_json)
        actual_dataset_digest = _sha256_text(dataset_json)
        if not hmac.compare_digest(actual_strategy_digest, row["strategy_snapshot_sha256"]):
            raise SnapshotIntegrityError("strategy snapshot digest mismatch")
        if not hmac.compare_digest(actual_dataset_digest, row["dataset_snapshot_sha256"]):
            raise SnapshotIntegrityError("dataset snapshot digest mismatch")

        strategy_snapshot = json.loads(strategy_json)
        dataset_snapshot = json.loads(dataset_json)
        manifest = backtest["manifest"]
        if manifest is not None:
            try:
                strategy_meta = manifest["strategy"]
                dataset_meta = manifest["dataset"]
                execution = manifest["execution"]
                request = backtest["request"]
                identity = strategy_snapshot["identity"]
                market = strategy_snapshot["market"]
                risk = strategy_snapshot["risk"]

                expected_risk_sizing: dict[str, Any] = {"method": risk["sizing_method"]}
                if risk["sizing_method"] == "fixed_lot":
                    expected_risk_sizing["fixed_lot"] = risk["fixed_lot"]
                else:
                    expected_risk_sizing["risk_percent"] = risk["risk_percent"]
                if risk.get("max_lot") is not None:
                    expected_risk_sizing["max_lot"] = risk["max_lot"]

                bindings_match = (
                    strategy_meta["strategy_record_id"] == str(row["strategy_record_id"])
                    and strategy_meta["strategy_id"] == identity["id"]
                    and strategy_meta["strategy_name"] == identity["name"]
                    and strategy_meta["strategy_version"] == identity["version"]
                    and strategy_meta["specification_sha256"] == actual_strategy_digest
                    and dataset_meta["canonical_bars_sha256"] == actual_dataset_digest
                    and dataset_meta["symbol"] == market["symbol"]
                    and dataset_meta["timeframe"] == market["timeframe"]
                    and dataset_meta["bar_count"] == len(dataset_snapshot)
                    and dataset_meta["first_timestamp_utc"] == dataset_snapshot[0]["timestamp"]
                    and dataset_meta["last_timestamp_utc"] == dataset_snapshot[-1]["timestamp"]
                    and dataset_meta["all_bars_closed"] is True
                    and request["strategy_id"] == row["strategy_record_id"]
                    and request["bars"] == dataset_snapshot
                    and execution["cost_model"] == request["cost_model"]
                    and execution["initial_balance"] == request["initial_balance"]
                    and execution["point_size"] == request.get("point_size")
                    and execution["split_timestamp"] == request.get("split_timestamp")
                    and execution["risk_sizing"] == expected_risk_sizing
                    and execution["stop_loss"] == risk["stop_loss"]
                    and execution["price_basis"] == market.get("price_basis", "broker_default")
                    and execution["requested_session_filters"] == strategy_snapshot.get("session_filters", [])
                )
                if not bindings_match:
                    raise SnapshotIntegrityError("manifest binding mismatch")
            except (KeyError, TypeError, ValueError, IndexError) as exc:
                raise SnapshotIntegrityError("manifest binding mismatch") from exc

        return {
            "strategy": strategy_snapshot,
            "bars": dataset_snapshot,
            "strategy_snapshot_sha256": row["strategy_snapshot_sha256"],
            "dataset_snapshot_sha256": row["dataset_snapshot_sha256"],
            "canonicalization_version": row["canonicalization_version"],
            "reproducibility_status": row["reproducibility_status"],
        }

    def create_backtest(self, strategy_record_id: int, request: dict[str, Any]) -> int:
        """Compatibility method; new API paths must use atomic snapshot creation."""
        return self.create_backtest_with_snapshots(strategy_record_id, request)

    def finish_backtest(
        self, backtest_id: int, *, report: dict[str, Any] | None = None,
        error: str | None = None
    ) -> None:
        if (report is None) == (error is None):
            raise ValueError("exactly one of report or error is required")
        new_status = "succeeded" if report is not None else "failed"
        report_json = _canonical_json(report) if report is not None else None
        result_digest = _sha256_text(report_json) if report_json is not None else None
        with self.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            current = connection.execute(
                "SELECT manifest_json FROM backtests WHERE id = ?",
                (backtest_id,),
            ).fetchone()
            if current is None:
                raise RuntimeError("backtest is missing or already finalized")
            manifest_json = current["manifest_json"]
            if manifest_json is not None:
                try:
                    manifest = json.loads(manifest_json)
                    finalized_manifest = finalize_manifest(
                        manifest,
                        execution_state=new_status,
                        result_digest=result_digest,
                    )
                    manifest_json = _canonical_snapshot_json(finalized_manifest)
                except (AttributeError, KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
                    raise SnapshotIntegrityError("backtest manifest cannot be finalized") from exc
            cursor = connection.execute(
                """UPDATE backtests
                   SET status = ?, report_json = ?, result_sha256 = ?, manifest_json = ?,
                       error = ?, finished_at = ?
                   WHERE id = ? AND status = 'running' AND finished_at IS NULL""",
                (
                    new_status, report_json, result_digest, manifest_json,
                    error, utc_now(), backtest_id,
                ),
            )
            if cursor.rowcount != 1:
                raise RuntimeError("backtest is missing or already finalized")
            connection.commit()

    def get_backtest(self, backtest_id: int) -> dict[str, Any] | None:
        with self.connect() as connection:
            row = connection.execute("SELECT * FROM backtests WHERE id = ?", (backtest_id,)).fetchone()
        if row is None:
            return None
        result = self._backtest(row)
        if result["manifest"] is not None and self.get_backtest_inputs(backtest_id) is None:
            raise SnapshotIntegrityError("manifest binding mismatch")
        return result
