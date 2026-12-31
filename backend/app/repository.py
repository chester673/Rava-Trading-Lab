"""SQLite persistence for the backend MVP and reproducibility snapshots."""
from __future__ import annotations

import json
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SPEC_ROOT = Path(__file__).resolve().parents[2] / "strategy-spec"
if str(SPEC_ROOT) not in sys.path:
    sys.path.insert(0, str(SPEC_ROOT))

from reproducibility_manifest import canonical_sha256  # noqa: E402


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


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
                    error TEXT,
                    created_at TEXT NOT NULL,
                    finished_at TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_backtests_created_at ON backtests(created_at DESC);
                """
            )
            columns = {
                row["name"] for row in connection.execute("PRAGMA table_info(backtests)")
            }
            migrations = {
                "run_id": "ALTER TABLE backtests ADD COLUMN run_id TEXT",
                "manifest_json": "ALTER TABLE backtests ADD COLUMN manifest_json TEXT",
                "strategy_snapshot_json": "ALTER TABLE backtests ADD COLUMN strategy_snapshot_json TEXT",
                "dataset_snapshot_json": "ALTER TABLE backtests ADD COLUMN dataset_snapshot_json TEXT",
                "execution_json": "ALTER TABLE backtests ADD COLUMN execution_json TEXT",
                "result_sha256": "ALTER TABLE backtests ADD COLUMN result_sha256 TEXT",
                "manifest_sha256": "ALTER TABLE backtests ADD COLUMN manifest_sha256 TEXT",
            }
            for name, statement in migrations.items():
                if name not in columns:
                    connection.execute(statement)
            connection.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS idx_backtests_run_id ON backtests(run_id) WHERE run_id IS NOT NULL"
            )

    @staticmethod
    def _strategy(row: sqlite3.Row) -> dict[str, Any]:
        specification = json.loads(row["specification_json"])
        return {
            "id": row["id"],
            "strategy_id": row["strategy_id"],
            "name": row["name"],
            "version": row["version"],
            "symbol": row["symbol"],
            "timeframe": row["timeframe"],
            "specification": specification,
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
                    json.dumps(specification, ensure_ascii=False, separators=(",", ":")),
                    created_at,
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
    def _validated_provenance(
        row: sqlite3.Row,
    ) -> tuple[dict[str, Any], dict[str, Any], list[dict[str, Any]], dict[str, Any]] | None:
        try:
            manifest = json.loads(row["manifest_json"]) if row["manifest_json"] else None
            if manifest is None:
                provenance_columns = (
                    row["run_id"], row["strategy_snapshot_json"], row["dataset_snapshot_json"],
                    row["execution_json"], row["result_sha256"], row["manifest_sha256"],
                )
                if any(value is not None for value in provenance_columns):
                    raise ValueError("stored manifest is missing from provenance-bearing row")
                return None
            strategy_snapshot = json.loads(row["strategy_snapshot_json"])
            dataset_snapshot = json.loads(row["dataset_snapshot_json"])
            execution_snapshot = json.loads(row["execution_json"])
            report = json.loads(row["report_json"]) if row["report_json"] else None
            if manifest["run_id"] != row["run_id"]:
                raise ValueError("stored run binding integrity failure")
            if manifest["strategy"]["strategy_record_id"] != str(row["strategy_record_id"]):
                raise ValueError("stored strategy binding integrity failure")
            expected_strategy = manifest["strategy"]["specification_sha256"]
            expected_dataset = manifest["dataset"]["canonical_bars_sha256"]
            if canonical_sha256(strategy_snapshot) != expected_strategy:
                raise ValueError("stored strategy snapshot integrity failure")
            if canonical_sha256(dataset_snapshot) != expected_dataset:
                raise ValueError("stored dataset snapshot integrity failure")
            if canonical_sha256(execution_snapshot) != canonical_sha256(manifest["execution"]):
                raise ValueError("stored execution snapshot integrity failure")
            expected_result_digest = manifest["artifacts"]["result_sha256"]
            if row["result_sha256"] != expected_result_digest:
                raise ValueError("stored result digest binding integrity failure")
            if row["status"] == "succeeded":
                if report is None or expected_result_digest != canonical_sha256(report):
                    raise ValueError("stored result integrity failure")
            elif row["status"] == "failed" and (report is not None or expected_result_digest is not None):
                raise ValueError("stored failed result integrity failure")
            stored_manifest_digest = row["manifest_sha256"]
            if row["status"] in {"succeeded", "failed"} and not stored_manifest_digest:
                raise ValueError("stored finalized manifest digest is missing")
            if stored_manifest_digest is not None:
                embedded_manifest_digest = manifest["artifacts"]["manifest_sha256"]
                if embedded_manifest_digest != stored_manifest_digest:
                    raise ValueError("stored manifest digest binding integrity failure")
                digest_payload = json.loads(json.dumps(manifest))
                digest_payload["artifacts"].pop("manifest_sha256", None)
                if canonical_sha256(digest_payload) != stored_manifest_digest:
                    raise ValueError("stored manifest integrity failure")
            return manifest, strategy_snapshot, dataset_snapshot, execution_snapshot
        except (KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
            raise ValueError("stored backtest provenance is malformed") from exc

    @staticmethod
    def _backtest(row: sqlite3.Row) -> dict[str, Any]:
        provenance = Repository._validated_provenance(row)
        manifest = provenance[0] if provenance else None
        return {
            "id": row["id"],
            "strategy_id": row["strategy_record_id"],
            "run_id": row["run_id"],
            "status": row["status"],
            "request": json.loads(row["request_json"]),
            "report": json.loads(row["report_json"]) if row["report_json"] else None,
            "error": row["error"],
            "manifest": manifest,
            "manifest_digest": row["manifest_sha256"],
            "created_at": row["created_at"],
            "finished_at": row["finished_at"],
        }

    def create_backtest(
        self,
        strategy_record_id: int,
        request: dict[str, Any],
        *,
        run_id: str,
        manifest: dict[str, Any],
        strategy_snapshot: dict[str, Any],
        dataset_snapshot: list[dict[str, Any]],
        execution_inputs: dict[str, Any],
    ) -> int:
        manifest_json = json.dumps(manifest, ensure_ascii=False, separators=(",", ":"))
        with self.connect() as connection:
            cursor = connection.execute(
                """INSERT INTO backtests
                (strategy_record_id, status, request_json, manifest_json,
                 strategy_snapshot_json, dataset_snapshot_json, execution_json,
                 created_at, run_id)
                VALUES (?, 'running', ?, ?, ?, ?, ?, ?, ?)""",
                (
                    strategy_record_id,
                    json.dumps(request, ensure_ascii=False, separators=(",", ":")),
                    manifest_json,
                    json.dumps(strategy_snapshot, ensure_ascii=False, separators=(",", ":")),
                    json.dumps(dataset_snapshot, ensure_ascii=False, separators=(",", ":")),
                    json.dumps(execution_inputs, ensure_ascii=False, separators=(",", ":")),
                    utc_now(),
                    run_id,
                ),
            )
        if cursor.lastrowid is None:
            raise RuntimeError("backtest insert did not return an id")
        return int(cursor.lastrowid)

    def load_backtest_inputs(self, backtest_id: int) -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, Any]] | None:
        with self.connect() as connection:
            row = connection.execute(
                "SELECT * FROM backtests WHERE id = ?",
                (backtest_id,),
            ).fetchone()
        if row is None:
            return None
        provenance = self._validated_provenance(row)
        if provenance is None:
            return None
        _, strategy_snapshot, dataset_snapshot, execution_snapshot = provenance
        return strategy_snapshot, dataset_snapshot, execution_snapshot

    def get_backtest_manifest(self, backtest_id: int) -> dict[str, Any] | None:
        with self.connect() as connection:
            row = connection.execute(
                "SELECT manifest_json FROM backtests WHERE id = ?", (backtest_id,)
            ).fetchone()
        return json.loads(row["manifest_json"]) if row and row["manifest_json"] else None

    def finish_backtest(
        self,
        backtest_id: int,
        *,
        manifest: dict[str, Any],
        report: dict[str, Any] | None = None,
        error: str | None = None,
    ) -> None:
        status = "succeeded" if report is not None else "failed"
        manifest_json = json.dumps(manifest, ensure_ascii=False, separators=(",", ":"))
        manifest_digest = manifest.get("artifacts", {}).get("manifest_sha256")
        result_digest = manifest.get("artifacts", {}).get("result_sha256")
        with self.connect() as connection:
            cursor = connection.execute(
                """UPDATE backtests SET status = ?, report_json = ?, error = ?,
                   manifest_json = ?, manifest_sha256 = ?, result_sha256 = ?, finished_at = ?
                WHERE id = ? AND status = 'running'""",
                (
                    status,
                    json.dumps(report, ensure_ascii=False, separators=(",", ":")) if report is not None else None,
                    error,
                    manifest_json,
                    manifest_digest,
                    result_digest,
                    utc_now(),
                    backtest_id,
                ),
            )
            if cursor.rowcount != 1:
                raise RuntimeError("backtest is already finalized or missing")

    def get_backtest(self, backtest_id: int) -> dict[str, Any] | None:
        with self.connect() as connection:
            row = connection.execute("SELECT * FROM backtests WHERE id = ?", (backtest_id,)).fetchone()
        return self._backtest(row) if row else None
