"""SQLite persistence for the backend MVP."""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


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
    def _backtest(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "strategy_id": row["strategy_record_id"],
            "status": row["status"],
            "request": json.loads(row["request_json"]),
            "report": json.loads(row["report_json"]) if row["report_json"] else None,
            "error": row["error"],
            "created_at": row["created_at"],
            "finished_at": row["finished_at"],
        }

    def create_backtest(self, strategy_record_id: int, request: dict[str, Any]) -> int:
        with self.connect() as connection:
            cursor = connection.execute(
                """INSERT INTO backtests
                (strategy_record_id, status, request_json, created_at)
                VALUES (?, 'running', ?, ?)""",
                (strategy_record_id, json.dumps(request, ensure_ascii=False), utc_now()),
            )
        return int(cursor.lastrowid)

    def finish_backtest(self, backtest_id: int, *, report: dict[str, Any] | None = None, error: str | None = None) -> None:
        status = "succeeded" if report is not None else "failed"
        with self.connect() as connection:
            connection.execute(
                """UPDATE backtests SET status = ?, report_json = ?, error = ?, finished_at = ?
                WHERE id = ?""",
                (status, json.dumps(report, ensure_ascii=False) if report is not None else None, error, utc_now(), backtest_id),
            )

    def get_backtest(self, backtest_id: int) -> dict[str, Any] | None:
        with self.connect() as connection:
            row = connection.execute("SELECT * FROM backtests WHERE id = ?", (backtest_id,)).fetchone()
        return self._backtest(row) if row else None
