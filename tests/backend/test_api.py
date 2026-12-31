from __future__ import annotations

import copy
import hashlib

import pytest
import rfc8785
from fastapi.testclient import TestClient

from backend.app.repository import Repository
from backend.app.engine import build_manifest_context
from reproducibility_manifest import canonical_sha256
from backend.app.main import create_app


def strategy_payload() -> dict:
    return {
        "schema_version": "1.0.0",
        "identity": {"id": "api-test", "name": "API test", "version": 1},
        "market": {"symbol": "XAUUSD", "timeframe": "M5"},
        "indicators": [],
        "entry_rules": {
            "long": {"type": "literal", "value": True},
            "short": {"type": "literal", "value": False},
        },
        "risk": {
            "sizing_method": "fixed_lot",
            "fixed_lot": 0.10,
            "stop_loss": {"method": "fixed_distance", "distance": 1.0, "unit": "price"},
        },
        "partial_exits": [
            {"stage": 1, "target": {"unit": "r_multiple", "value": 1}, "close_percent": 25},
            {"stage": 2, "target": {"unit": "r_multiple", "value": 2}, "close_percent": 25},
            {"stage": 3, "target": {"unit": "r_multiple", "value": 3}, "close_percent": 25},
            {"stage": 4, "target": {"unit": "r_multiple", "value": 4}, "close_percent": 25},
        ],
        "session_filters": [],
        "execution_preferences": {
            "allow_long": True,
            "allow_short": True,
            "confirmation_required": True,
            "entry_mode": "signal_only",
        },
    }


def bars() -> list[dict]:
    rows = [
        ("2026-12-27T10:00:00Z", 100, 100.2, 99.8, 100),
        ("2026-12-27T10:05:00Z", 100, 100.2, 99.8, 100),
        ("2026-12-27T10:10:00Z", 100.2, 100.4, 100.0, 100.2),
        ("2026-12-27T10:15:00Z", 100.2, 100.4, 100.0, 100.2),
    ]
    return [
        {"symbol": "XAUUSD", "timeframe": "M5", "timestamp": ts, "open": o,
         "high": h, "low": low, "close": c, "volume": 1000, "is_closed": True}
        for ts, o, h, low, c in rows
    ]


def costs() -> dict:
    return {
        "spread_price": 0.20,
        "slippage_price_per_side": 0.05,
        "commission_per_lot_per_side": 3.0,
        "price_value_per_unit_per_lot": 100.0,
        "minimum_lot": 0.01,
        "lot_step": 0.01,
        "maximum_lot": 10.0,
    }


def client(tmp_path):
    return TestClient(create_app(str(tmp_path / "backend.sqlite3")))


def test_create_list_and_get_strategy(tmp_path):
    api = client(tmp_path)
    created = api.post("/api/v1/strategies", json=strategy_payload())
    assert created.status_code == 201
    record = created.json()
    assert record["strategy_id"] == "api-test"
    assert record["specification"]["schema_version"] == "1.0.0"

    listed = api.get("/api/v1/strategies")
    assert listed.status_code == 200
    assert listed.json()["count"] == 1
    fetched = api.get(f"/api/v1/strategies/{record['id']}")
    assert fetched.status_code == 200
    assert fetched.json()["id"] == record["id"]


def test_strategy_validation_and_not_found_errors(tmp_path):
    api = client(tmp_path)
    invalid = api.post("/api/v1/strategies", json={"schema_version": "wrong"})
    assert invalid.status_code == 422
    assert invalid.json()["detail"]["errors"]
    assert api.get("/api/v1/strategies/999").status_code == 404
    assert api.get("/api/v1/backtests/999").status_code == 404


def test_create_and_get_backtest_report(tmp_path):
    api = client(tmp_path)
    strategy = api.post("/api/v1/strategies", json=strategy_payload()).json()
    response = api.post("/api/v1/backtests", json={
        "strategy_id": strategy["id"],
        "bars": bars(),
        "cost_model": costs(),
        "initial_balance": 10000,
    })
    assert response.status_code == 201
    result = response.json()
    assert result["status"] == "succeeded"
    assert result["report"]["report_version"] == "1.0.0"
    assert result["report"]["assumptions"]["cost_model"]["spread_price"] == 0.20

    fetched = api.get(f"/api/v1/backtests/{result['id']}")
    assert fetched.status_code == 200
    assert fetched.json()["report"]["result"]["metrics"]["trade_count"] == 1


def test_backtest_requires_explicit_costs_and_records_failure(tmp_path):
    api = client(tmp_path)
    strategy = api.post("/api/v1/strategies", json=strategy_payload()).json()
    response = api.post("/api/v1/backtests", json={
        "strategy_id": strategy["id"],
        "bars": bars(),
        "cost_model": {"spread_price": 0.2},
        "initial_balance": 10000,
    })
    assert response.status_code == 422
    backtest_id = response.json()["detail"]["backtest_id"]
    failed = api.get(f"/api/v1/backtests/{backtest_id}")
    assert failed.json()["status"] == "failed"
    assert "missing" in failed.json()["error"]


def test_unexpected_engine_exception_is_safely_recorded(monkeypatch, tmp_path):
    api = client(tmp_path)
    strategy = api.post("/api/v1/strategies", json=strategy_payload()).json()

    def explode(*args, **kwargs):
        raise RuntimeError("database password=super-secret")

    monkeypatch.setattr("backend.app.main.run_report", explode)
    response = api.post("/api/v1/backtests", json={
        "strategy_id": strategy["id"],
        "bars": bars(),
        "cost_model": costs(),
        "initial_balance": 10000,
    })

    assert response.status_code == 500
    body = response.json()
    assert "super-secret" not in response.text
    assert body["detail"]["message"] == "backtest execution failed"
    failed = api.get(f"/api/v1/backtests/{body['detail']['backtest_id']}")
    assert failed.json()["status"] == "failed"
    assert failed.json()["error"] == "backtest execution failed"


def test_memory_sqlite_configuration_is_rejected():
    with pytest.raises(ValueError, match="file-backed SQLite"):
        Repository(":memory:")


def test_historical_bar_limit_rejects_before_engine(monkeypatch, tmp_path):
    api = TestClient(create_app(str(tmp_path / "backend.sqlite3"), max_bars=2))
    strategy = api.post("/api/v1/strategies", json=strategy_payload()).json()

    def should_not_run(*args, **kwargs):
        raise AssertionError("engine must not run for oversized history")

    monkeypatch.setattr("backend.app.main.run_report", should_not_run)
    response = api.post("/api/v1/backtests", json={
        "strategy_id": strategy["id"],
        "bars": bars(),
        "cost_model": costs(),
        "initial_balance": 10000,
    })
    assert response.status_code == 413
    assert response.json()["detail"] == "historical bar limit exceeded"


def test_request_size_limit_rejects_before_parsing(tmp_path):
    api = TestClient(create_app(str(tmp_path / "backend.sqlite3"), max_request_bytes=100))
    response = api.post("/api/v1/strategies", json=strategy_payload())
    assert response.status_code == 413
    assert response.json()["detail"] == "request body too large"


async def _asgi_request(app, body_chunks, *, content_length=None):
    import asyncio

    headers = [(b"content-type", b"application/json")]
    if content_length is not None:
        headers.append((b"content-length", str(content_length).encode("ascii")))
    messages = [
        {"type": "http.request", "body": chunk, "more_body": index < len(body_chunks) - 1}
        for index, chunk in enumerate(body_chunks)
    ]
    receive_count = 0
    response = {"status": None, "body": b""}

    async def receive():
        nonlocal receive_count
        receive_count += 1
        if messages:
            return messages.pop(0)
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        if message["type"] == "http.response.start":
            response["status"] = message["status"]
        elif message["type"] == "http.response.body":
            response["body"] += message.get("body", b"")

    await app(
        {
            "type": "http",
            "asgi": {"version": "3.0", "spec_version": "2.3"},
            "http_version": "1.1",
            "method": "POST",
            "scheme": "http",
            "path": "/api/v1/strategies",
            "raw_path": b"/api/v1/strategies",
            "query_string": b"",
            "headers": headers,
            "client": ("testclient", 123),
            "server": ("testserver", 80),
        },
        receive,
        send,
    )
    await asyncio.sleep(0)
    return response, receive_count


def test_request_size_limit_rejects_large_content_length_before_reading(tmp_path):
    import asyncio

    app = create_app(str(tmp_path / "backend.sqlite3"), max_request_bytes=100)
    response, receive_count = asyncio.run(_asgi_request(app, [b"x" * 101], content_length=101))
    assert response["status"] == 413
    assert response["body"] == b'{"detail":"request body too large"}'
    assert receive_count == 0


def test_request_size_limit_rejects_streamed_body_without_content_length(tmp_path):
    import asyncio

    app = create_app(str(tmp_path / "backend.sqlite3"), max_request_bytes=50)
    response, receive_count = asyncio.run(_asgi_request(app, [b"x" * 30, b"y" * 21]))
    assert response["status"] == 413
    assert receive_count == 2


def test_request_size_limit_rejects_after_multiple_chunks_cross_limit(tmp_path):
    import asyncio

    app = create_app(str(tmp_path / "backend.sqlite3"), max_request_bytes=50)
    response, receive_count = asyncio.run(_asgi_request(app, [b"x" * 20, b"y" * 20, b"z" * 11]))
    assert response["status"] == 413
    assert receive_count == 3


def test_request_size_limit_allows_body_exactly_at_limit(tmp_path):
    import asyncio
    import json

    body = json.dumps(strategy_payload(), separators=(",", ":")).encode()
    app = create_app(str(tmp_path / "backend.sqlite3"), max_request_bytes=len(body))
    response, receive_count = asyncio.run(_asgi_request(app, [body], content_length=len(body)))
    assert response["status"] == 201
    assert receive_count == 1


def test_request_size_limit_allows_small_valid_json(tmp_path):
    import asyncio
    import json

    body = json.dumps(strategy_payload(), separators=(",", ":")).encode()
    app = create_app(str(tmp_path / "backend.sqlite3"), max_request_bytes=len(body) + 1)
    response, _ = asyncio.run(_asgi_request(app, [body]))
    assert response["status"] == 201


def test_request_size_limit_stops_reading_after_first_oversized_chunk(tmp_path):
    import asyncio

    app = create_app(str(tmp_path / "backend.sqlite3"), max_request_bytes=50)
    response, receive_count = asyncio.run(_asgi_request(app, [b"x" * 51, b"never read" * 100]))
    assert response["status"] == 413
    assert receive_count == 1


def test_request_size_limit_does_not_log_sensitive_body(tmp_path, caplog):
    import asyncio

    secret = b"password=super-secret-token"
    app = create_app(str(tmp_path / "backend.sqlite3"), max_request_bytes=8)
    response, _ = asyncio.run(_asgi_request(app, [secret]))
    assert response["status"] == 413
    assert secret.decode() not in caplog.text


def test_backtest_persists_immutable_strategy_and_dataset_snapshots(tmp_path):
    api = client(tmp_path)
    strategy = api.post("/api/v1/strategies", json=strategy_payload()).json()
    request_payload = {
        "strategy_id": strategy["id"],
        "bars": bars(),
        "cost_model": costs(),
        "initial_balance": 10000,
    }
    response = api.post("/api/v1/backtests", json=request_payload)
    assert response.status_code == 201
    backtest_id = response.json()["id"]

    inputs = api.app.state.repository.get_backtest_inputs(backtest_id)
    assert inputs is not None
    assert inputs["strategy"] == strategy_payload()
    assert inputs["bars"] == bars()
    assert len(inputs["strategy_snapshot_sha256"]) == 64
    assert len(inputs["dataset_snapshot_sha256"]) == 64
    assert inputs["reproducibility_status"] == "incomplete"

    import sqlite3
    with pytest.raises(sqlite3.IntegrityError, match="immutable"):
        with api.app.state.repository.connect() as connection:
            connection.execute(
                "UPDATE backtest_input_snapshots SET dataset_snapshot_json = '{}' WHERE backtest_id = ?",
                (backtest_id,),
            )
    with pytest.raises(sqlite3.IntegrityError, match="immutable"):
        with api.app.state.repository.connect() as connection:
            connection.execute(
                "DELETE FROM backtest_input_snapshots WHERE backtest_id = ?",
                (backtest_id,),
            )


def test_backtest_engine_receives_reloaded_persisted_snapshots(monkeypatch, tmp_path):
    api = client(tmp_path)
    strategy = api.post("/api/v1/strategies", json=strategy_payload()).json()
    observed = {}

    def capture(specification, *, bars, cost_model, initial_balance, point_size=None, split_timestamp=None, execution_inputs=None):
        observed["strategy"] = specification
        observed["bars"] = bars
        observed["cost_model"] = cost_model
        return {"report_version": "snapshot-test", "result": {"metrics": {"trade_count": 0}}}

    monkeypatch.setattr("backend.app.main.run_report", capture)
    response = api.post("/api/v1/backtests", json={
        "strategy_id": strategy["id"],
        "bars": bars(),
        "cost_model": costs(),
        "initial_balance": 10000,
    })
    assert response.status_code == 201
    assert observed["strategy"] == strategy_payload()
    assert observed["bars"] == bars()
    assert observed["cost_model"] == costs()


def test_backtest_persists_and_executes_the_same_utc_normalized_bars(monkeypatch, tmp_path):
    api = client(tmp_path)
    strategy = api.post("/api/v1/strategies", json=strategy_payload()).json()
    supplied = bars()
    supplied[0]["timestamp"] = "2026-12-27T13:00:00+03:00"
    supplied[1]["timestamp"] = "2026-12-27T13:05:00+03:00"
    observed = {}

    def capture(specification, *, bars, cost_model, initial_balance, point_size=None, split_timestamp=None, execution_inputs=None):
        observed["bars"] = bars
        return {"report_version": "normalization-test", "result": {"metrics": {"trade_count": 0}}}

    monkeypatch.setattr("backend.app.main.run_report", capture)
    response = api.post("/api/v1/backtests", json={
        "strategy_id": strategy["id"],
        "bars": supplied,
        "cost_model": costs(),
        "initial_balance": 10000,
    })
    assert response.status_code == 201
    stored = api.app.state.repository.get_backtest_inputs(response.json()["id"])
    assert stored is not None
    assert stored["bars"][0]["timestamp"] == "2026-12-27T10:00:00Z"
    assert stored["bars"][1]["timestamp"] == "2026-12-27T10:05:00Z"
    assert observed["bars"] == stored["bars"]


@pytest.mark.parametrize("extra_fields", [
    {"bid": 99.9, "ask": 100.1},
    {"provider_sequence": 123},
])
def test_backtest_rejects_unsupported_market_data_fields_before_persistence(
    monkeypatch, tmp_path, extra_fields
):
    api = client(tmp_path)
    strategy = api.post("/api/v1/strategies", json=strategy_payload()).json()

    def should_not_run(*args, **kwargs):
        raise AssertionError("engine must not run for unsupported market-data fields")

    monkeypatch.setattr("backend.app.main.run_report", should_not_run)
    supplied = bars()
    supplied[0].update(extra_fields)
    response = api.post("/api/v1/backtests", json={
        "strategy_id": strategy["id"],
        "bars": supplied,
        "cost_model": costs(),
        "initial_balance": 10000,
    })
    assert response.status_code == 422
    assert response.json()["detail"]["message"] == "invalid market data"
    with api.app.state.repository.connect() as connection:
        count = connection.execute("SELECT COUNT(*) FROM backtests").fetchone()[0]
    assert count == 0


def test_backtest_fails_closed_when_persisted_snapshot_digest_is_tampered(monkeypatch, tmp_path):
    import sqlite3

    api = client(tmp_path)
    strategy = api.post("/api/v1/strategies", json=strategy_payload()).json()

    def should_not_run(*args, **kwargs):
        raise AssertionError("engine must not run with a corrupted snapshot")

    monkeypatch.setattr("backend.app.main.run_report", should_not_run)
    repository = api.app.state.repository
    backtest_id = repository.create_backtest_with_snapshots(strategy["id"], {
        "strategy_id": strategy["id"],
        "bars": bars(),
        "cost_model": costs(),
        "initial_balance": 10000,
    })

    # Simulate out-of-band database/file tampering that bypasses normal triggers.
    with repository.connect() as connection:
        connection.execute("DROP TRIGGER backtest_snapshots_no_update")
        connection.execute(
            "UPDATE backtest_input_snapshots SET dataset_snapshot_json = ? WHERE backtest_id = ?",
            ("[]", backtest_id),
        )

    from backend.app.repository import SnapshotIntegrityError
    with pytest.raises(SnapshotIntegrityError, match="dataset snapshot digest mismatch"):
        repository.get_backtest_inputs(backtest_id)


def test_api_marks_corrupt_snapshot_failed_without_running_engine(monkeypatch, tmp_path):
    from backend.app.repository import SnapshotIntegrityError

    api = client(tmp_path)
    strategy = api.post("/api/v1/strategies", json=strategy_payload()).json()

    def corrupt_read(self, backtest_id):
        raise SnapshotIntegrityError("dataset snapshot digest mismatch")

    def should_not_run(*args, **kwargs):
        raise AssertionError("engine must not run after snapshot integrity failure")

    monkeypatch.setattr(Repository, "get_backtest_inputs", corrupt_read)
    monkeypatch.setattr("backend.app.main.run_report", should_not_run)
    response = api.post("/api/v1/backtests", json={
        "strategy_id": strategy["id"],
        "bars": bars(),
        "cost_model": costs(),
        "initial_balance": 10000,
    })
    assert response.status_code == 500
    backtest_id = response.json()["detail"]["backtest_id"]
    repository = Repository(str(tmp_path / "backend.sqlite3"))
    with repository.connect() as connection:
        stored = connection.execute(
            "SELECT status, error FROM backtests WHERE id = ?", (backtest_id,)
        ).fetchone()
    assert stored["status"] == "failed"
    assert stored["error"] == "backtest input snapshot integrity check failed"



def test_backtest_result_digest_is_persisted_and_verified(tmp_path):
    import hashlib
    import sqlite3

    api = client(tmp_path)
    strategy = api.post("/api/v1/strategies", json=strategy_payload()).json()
    response = api.post("/api/v1/backtests", json={
        "strategy_id": strategy["id"],
        "bars": bars(),
        "cost_model": costs(),
        "initial_balance": 10000,
    })
    assert response.status_code == 201
    backtest_id = response.json()["id"]
    result_digest = response.json()["result_sha256"]
    assert isinstance(result_digest, str)
    assert len(result_digest) == 64

    repository = api.app.state.repository
    with repository.connect() as connection:
        report_json = connection.execute(
            "SELECT report_json FROM backtests WHERE id = ?", (backtest_id,)
        ).fetchone()["report_json"]
    assert hashlib.sha256(report_json.encode("utf-8")).hexdigest() == result_digest
    assert repository.get_backtest(backtest_id)["result_sha256"] == result_digest

    # A report changed without updating its recorded digest must fail closed.
    with repository.connect() as connection:
        connection.execute(
            "UPDATE backtests SET report_json = ? WHERE id = ?",
            ('{"tampered":true}', backtest_id),
        )
    from backend.app.repository import SnapshotIntegrityError
    with pytest.raises(SnapshotIntegrityError, match="backtest result digest mismatch"):
        repository.get_backtest(backtest_id)

    # Removing the report while retaining its digest is also an integrity failure.
    with repository.connect() as connection:
        connection.execute(
            "UPDATE backtests SET report_json = NULL WHERE id = ?", (backtest_id,)
        )
    with pytest.raises(SnapshotIntegrityError, match="digest has no report"):
        repository.get_backtest(backtest_id)



def test_result_digest_migration_preserves_existing_database_rows(tmp_path):
    import sqlite3

    database = tmp_path / "legacy.sqlite3"
    with sqlite3.connect(database) as connection:
        connection.executescript(
            """
            CREATE TABLE strategies (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                strategy_id TEXT NOT NULL,
                name TEXT NOT NULL,
                version INTEGER NOT NULL,
                symbol TEXT NOT NULL,
                timeframe TEXT NOT NULL,
                specification_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE backtests (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                strategy_record_id INTEGER NOT NULL REFERENCES strategies(id),
                status TEXT NOT NULL CHECK(status IN ('running', 'succeeded', 'failed')),
                request_json TEXT NOT NULL,
                report_json TEXT,
                error TEXT,
                created_at TEXT NOT NULL,
                finished_at TEXT
            );
            INSERT INTO strategies
                (id, strategy_id, name, version, symbol, timeframe, specification_json, created_at)
            VALUES (7, 'legacy', 'Legacy strategy', 1, 'XAUUSD', 'M5', '{}', '2026-12-01T00:00:00Z');
            INSERT INTO backtests
                (id, strategy_record_id, status, request_json, report_json, error, created_at, finished_at)
            VALUES (9, 7, 'succeeded', '{}', '{"legacy":true}', NULL,
                    '2026-12-01T00:00:00Z', '2026-12-01T00:01:00Z');
            """
        )

    repository = Repository(database)
    with repository.connect() as connection:
        columns = {
            row["name"] for row in connection.execute("PRAGMA table_info(backtests)")
        }
    assert "result_sha256" in columns

    legacy = repository.get_backtest(9)
    assert legacy is not None
    assert legacy["status"] == "succeeded"
    assert legacy["report"] == {"legacy": True}
    assert legacy["result_sha256"] is None


def test_input_snapshot_digests_use_manifest_rfc8785_canonical_bytes(tmp_path):
    api = client(tmp_path)
    strategy = api.post("/api/v1/strategies", json=strategy_payload()).json()
    response = api.post("/api/v1/backtests", json={
        "strategy_id": strategy["id"],
        "bars": bars(),
        "cost_model": costs(),
        "initial_balance": 10000,
    })
    assert response.status_code == 201
    backtest_id = response.json()["id"]
    repository = api.app.state.repository
    inputs = repository.get_backtest_inputs(backtest_id)

    expected_strategy = rfc8785.dumps(inputs["strategy"]).decode("utf-8")
    expected_dataset = rfc8785.dumps(inputs["bars"]).decode("utf-8")
    with repository.connect() as connection:
        row = connection.execute(
            "SELECT strategy_snapshot_json, dataset_snapshot_json, "
            "strategy_snapshot_sha256, dataset_snapshot_sha256 "
            "FROM backtest_input_snapshots WHERE backtest_id = ?",
            (backtest_id,),
        ).fetchone()

    assert inputs["canonicalization_version"] == "rfc8785-jcs-v1"
    assert row["strategy_snapshot_json"] == expected_strategy
    assert row["dataset_snapshot_json"] == expected_dataset
    assert row["strategy_snapshot_sha256"] == hashlib.sha256(
        expected_strategy.encode("utf-8")
    ).hexdigest()
    assert row["dataset_snapshot_sha256"] == hashlib.sha256(
        expected_dataset.encode("utf-8")
    ).hexdigest()


def test_existing_snapshot_rows_receive_legacy_canonicalization_marker(tmp_path):
    import json
    import sqlite3

    database = tmp_path / "legacy-snapshots.sqlite3"
    strategy_json = '{"identity":{"id":"legacy"},"market":{"symbol":"XAUUSD","timeframe":"M5"}}'
    dataset_json = '[{"timestamp":"2026-12-27T10:00:00Z"}]'
    with sqlite3.connect(database) as connection:
        connection.executescript(
            """
            CREATE TABLE strategies (
                id INTEGER PRIMARY KEY,
                strategy_id TEXT NOT NULL,
                name TEXT NOT NULL,
                version INTEGER NOT NULL,
                symbol TEXT NOT NULL,
                timeframe TEXT NOT NULL,
                specification_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE backtests (
                id INTEGER PRIMARY KEY,
                strategy_record_id INTEGER NOT NULL,
                status TEXT NOT NULL,
                request_json TEXT NOT NULL,
                report_json TEXT,
                error TEXT,
                created_at TEXT NOT NULL,
                finished_at TEXT
            );
            CREATE TABLE backtest_input_snapshots (
                backtest_id INTEGER PRIMARY KEY,
                strategy_snapshot_json TEXT NOT NULL,
                dataset_snapshot_json TEXT NOT NULL,
                strategy_snapshot_sha256 TEXT NOT NULL,
                dataset_snapshot_sha256 TEXT NOT NULL,
                reproducibility_status TEXT NOT NULL DEFAULT 'incomplete'
            );
            """
        )
        connection.execute(
            "INSERT INTO strategies VALUES (1, 'legacy', 'Legacy', 1, 'XAUUSD', 'M5', ?, '2026-12-01T00:00:00Z')",
            (strategy_json,),
        )
        connection.execute(
            "INSERT INTO backtests VALUES (1, 1, 'running', '{}', NULL, NULL, '2026-12-01T00:00:00Z', NULL)"
        )
        connection.execute(
            "INSERT INTO backtest_input_snapshots VALUES (1, ?, ?, ?, ?, 'incomplete')",
            (
                strategy_json,
                dataset_json,
                hashlib.sha256(strategy_json.encode()).hexdigest(),
                hashlib.sha256(dataset_json.encode()).hexdigest(),
            ),
        )

    repository = Repository(database)
    inputs = repository.get_backtest_inputs(1)
    assert inputs is not None
    assert inputs["strategy"]["identity"]["id"] == "legacy"
    assert inputs["bars"] == json.loads(dataset_json)
    assert inputs["canonicalization_version"] == "legacy-json-v0"


def test_jcs_snapshot_rejects_noncanonical_bytes_even_with_matching_recomputed_digest(tmp_path):
    import sqlite3

    api = client(tmp_path)
    strategy = api.post("/api/v1/strategies", json=strategy_payload()).json()
    response = api.post("/api/v1/backtests", json={
        "strategy_id": strategy["id"],
        "bars": bars(),
        "cost_model": costs(),
        "initial_balance": 10000,
    })
    assert response.status_code == 201
    backtest_id = response.json()["id"]
    repository = api.app.state.repository
    noncanonical = '[ { "timestamp" : "2026-12-27T10:00:00Z" } ]'

    with repository.connect() as connection:
        connection.execute("DROP TRIGGER backtest_snapshots_no_update")
        connection.execute(
            "UPDATE backtest_input_snapshots SET dataset_snapshot_json = ?, "
            "dataset_snapshot_sha256 = ? WHERE backtest_id = ?",
            (
                noncanonical,
                hashlib.sha256(noncanonical.encode("utf-8")).hexdigest(),
                backtest_id,
            ),
        )

    from backend.app.repository import SnapshotIntegrityError
    with pytest.raises(SnapshotIntegrityError, match="canonicalization mismatch"):
        repository.get_backtest_inputs(backtest_id)


def test_backtest_manifest_is_persisted_finalized_and_kept_incomplete(tmp_path):
    api = client(tmp_path)
    strategy = api.post("/api/v1/strategies", json=strategy_payload()).json()
    response = api.post("/api/v1/backtests", json={
        "strategy_id": strategy["id"],
        "bars": bars(),
        "cost_model": costs(),
        "initial_balance": 10000,
    })
    assert response.status_code == 201
    result = response.json()
    manifest = result["manifest"]
    inputs = api.app.state.repository.get_backtest_inputs(result["id"])

    assert inputs is not None
    assert manifest["strategy"]["specification_sha256"] == inputs["strategy_snapshot_sha256"]
    assert manifest["dataset"]["canonical_bars_sha256"] == inputs["dataset_snapshot_sha256"]
    assert manifest["run_id"]
    assert manifest["execution_state"] == "succeeded"
    assert manifest["strategy"]["snapshot_ref"].startswith("sqlite://")
    assert manifest["dataset"]["snapshot_ref"].startswith("sqlite://")
    assert manifest["reproducibility"]["status"] == "incomplete"
    assert manifest["engine"]["engine_source_commit"] is None
    assert manifest["runtime"]["dependency_lock_sha256"] is None
    assert manifest["artifacts"]["result_sha256"] == result["result_sha256"]

    digest = manifest["artifacts"]["manifest_sha256"]
    digest_payload = copy.deepcopy(manifest)
    del digest_payload["artifacts"]["manifest_sha256"]
    assert digest == canonical_sha256(digest_payload)

    fetched = api.get(f"/api/v1/backtests/{result['id']}").json()
    assert fetched["manifest"] == manifest


def test_initial_manifest_is_committed_before_engine_execution(monkeypatch, tmp_path):
    api = client(tmp_path)
    strategy = api.post("/api/v1/strategies", json=strategy_payload()).json()
    observed = {}

    def inspect_initial_manifest(*args, **kwargs):
        repository = api.app.state.repository
        with repository.connect() as connection:
            row = connection.execute(
                "SELECT id, status FROM backtests ORDER BY id DESC LIMIT 1"
            ).fetchone()
        assert row is not None
        observed["status"] = row["status"]
        observed["backtest"] = repository.get_backtest(row["id"])
        return {"report_version": "manifest-lifecycle-test", "result": {"metrics": {"trade_count": 0}}}

    monkeypatch.setattr("backend.app.main.run_report", inspect_initial_manifest)
    response = api.post("/api/v1/backtests", json={
        "strategy_id": strategy["id"],
        "bars": bars(),
        "cost_model": costs(),
        "initial_balance": 10000,
    })

    assert response.status_code == 201
    assert observed["status"] == "running"
    assert observed["backtest"]["manifest"]["execution_state"] == "running"
    assert observed["backtest"]["manifest"]["artifacts"]["manifest_sha256"] is None
    assert observed["backtest"]["manifest"]["reproducibility"]["status"] == "incomplete"


def test_failed_backtest_manifest_is_finalized_without_result_digest(tmp_path):
    api = client(tmp_path)
    strategy = api.post("/api/v1/strategies", json=strategy_payload()).json()
    response = api.post("/api/v1/backtests", json={
        "strategy_id": strategy["id"],
        "bars": bars(),
        "cost_model": {"spread_price": 0.2},
        "initial_balance": 10000,
    })
    assert response.status_code == 422
    backtest_id = response.json()["detail"]["backtest_id"]
    failed = api.get(f"/api/v1/backtests/{backtest_id}").json()

    assert failed["status"] == "failed"
    assert failed["manifest"]["execution_state"] == "failed"
    assert failed["manifest"]["reproducibility"]["status"] == "incomplete"
    assert failed["manifest"]["artifacts"]["result_sha256"] is None
    assert failed["manifest"]["artifacts"]["manifest_sha256"]


def test_backtest_manifest_digest_tampering_fails_closed(tmp_path):
    api = client(tmp_path)
    strategy = api.post("/api/v1/strategies", json=strategy_payload()).json()
    response = api.post("/api/v1/backtests", json={
        "strategy_id": strategy["id"],
        "bars": bars(),
        "cost_model": costs(),
        "initial_balance": 10000,
    })
    assert response.status_code == 201
    backtest_id = response.json()["id"]
    repository = api.app.state.repository
    tampered_manifest = response.json()["manifest"]
    tampered_manifest["engine"]["engine_version"] = "attacker-modified"
    with repository.connect() as connection:
        connection.execute(
            "UPDATE backtests SET manifest_json = ? WHERE id = ?",
            (rfc8785.dumps(tampered_manifest).decode("utf-8"), backtest_id),
        )

    from backend.app.repository import SnapshotIntegrityError
    with pytest.raises(SnapshotIntegrityError, match="manifest digest mismatch"):
        repository.get_backtest(backtest_id)


def test_runtime_dependency_inventory_is_canonical_but_not_misrepresented_as_lock():
    context = build_manifest_context(
        strategy_payload(),
        {
            "initial_balance": 10000,
            "cost_model": costs(),
            "point_size": None,
            "split_timestamp": None,
        },
    )
    runtime = context["runtime"]
    inventory = runtime["dependency_inventory"]

    assert inventory
    assert inventory == sorted(set(inventory))
    assert all("==" in item for item in inventory)
    assert runtime["dependency_inventory_sha256"] == canonical_sha256(inventory)
    assert runtime["dependency_lock_sha256"] is None
    assert runtime["dependency_lock_ref"] is None




def test_health_reports_runtime_release_identity(monkeypatch, tmp_path):
    monkeypatch.setenv("RAVA_RELEASE_ID", "release-health-test")
    monkeypatch.setenv("RAVA_SOURCE_COMMIT", "0123456789abcdef0123456789abcdef01234567")
    response = client(tmp_path).get("/health")
    assert response.status_code == 200
    assert response.json() == {
        "status": "ok",
        "release_id": "release-health-test",
        "source_commit": "0123456789abcdef0123456789abcdef01234567",
    }


def test_backtest_rejects_client_supplied_provenance_fields(tmp_path):
    api = client(tmp_path)
    strategy = api.post("/api/v1/strategies", json=strategy_payload()).json()
    response = api.post("/api/v1/backtests", json={
        "strategy_id": strategy["id"],
        "bars": bars(),
        "cost_model": costs(),
        "initial_balance": 10000,
        "engine_tree_sha256": "a" * 64,
        "manifest": {"client_claim": True},
    })
    assert response.status_code == 422


def test_engine_receives_effective_execution_snapshot_from_persisted_manifest(
    monkeypatch, tmp_path
):
    api = client(tmp_path)
    strategy = api.post("/api/v1/strategies", json=strategy_payload()).json()
    observed = {}

    def capture_report(specification, **kwargs):
        observed.update(kwargs)
        return {"report_version": "execution-snapshot-test", "result": {"ok": True}}

    monkeypatch.setattr("backend.app.main.run_report", capture_report)
    response = api.post("/api/v1/backtests", json={
        "strategy_id": strategy["id"],
        "bars": bars(),
        "cost_model": costs(),
        "initial_balance": 10000,
    })
    assert response.status_code == 201
    assert observed["execution_inputs"] == response.json()["manifest"]["execution"]


def test_unexpected_engine_exception_is_not_written_to_logs(monkeypatch, tmp_path, caplog):
    api = client(tmp_path)
    strategy = api.post("/api/v1/strategies", json=strategy_payload()).json()

    def explode(*args, **kwargs):
        raise RuntimeError("password=journal-secret filesystem=/private/rava")

    monkeypatch.setattr("backend.app.main.run_report", explode)
    response = api.post("/api/v1/backtests", json={
        "strategy_id": strategy["id"],
        "bars": bars(),
        "cost_model": costs(),
        "initial_balance": 10000,
    })
    assert response.status_code == 500
    assert "journal-secret" not in caplog.text
    assert "/private/rava" not in caplog.text


def test_get_backtest_returns_generic_error_when_manifest_integrity_fails(tmp_path):
    from fastapi.testclient import TestClient

    api = TestClient(create_app(str(tmp_path / "backend.sqlite3")), raise_server_exceptions=False)
    strategy = api.post("/api/v1/strategies", json=strategy_payload()).json()
    created = api.post("/api/v1/backtests", json={
        "strategy_id": strategy["id"],
        "bars": bars(),
        "cost_model": costs(),
        "initial_balance": 10000,
    }).json()
    repository = api.app.state.repository
    with repository.connect() as connection:
        connection.execute(
            "UPDATE backtests SET manifest_json = ? WHERE id = ?",
            ("{}", created["id"]),
        )
    response = api.get(f"/api/v1/backtests/{created['id']}")
    assert response.status_code == 500
    assert response.json()["detail"] == "backtest provenance unavailable"


def test_api_manifest_conforms_to_v1_schema(tmp_path):
    import json
    from pathlib import Path
    from jsonschema import Draft202012Validator

    api = client(tmp_path)
    strategy = api.post("/api/v1/strategies", json=strategy_payload()).json()
    response = api.post("/api/v1/backtests", json={
        "strategy_id": strategy["id"],
        "bars": bars(),
        "cost_model": costs(),
        "initial_balance": 10000,
    })
    assert response.status_code == 201
    schema_path = (
        Path(__file__).parents[2]
        / "strategy-spec"
        / "schemas"
        / "backtest-reproducibility-manifest-v1.schema.json"
    )
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    Draft202012Validator(
        schema, format_checker=Draft202012Validator.FORMAT_CHECKER
    ).validate(response.json()["manifest"])


@pytest.mark.parametrize(
    "binding",
    ["strategy_digest", "dataset_digest", "strategy_record_id", "execution_inputs"],
)
def test_get_backtest_rejects_rehashed_manifest_with_broken_bindings(
    tmp_path, binding
):
    api = client(tmp_path)
    strategy = api.post("/api/v1/strategies", json=strategy_payload()).json()
    created = api.post("/api/v1/backtests", json={
        "strategy_id": strategy["id"],
        "bars": bars(),
        "cost_model": costs(),
        "initial_balance": 10000,
    })
    assert created.status_code == 201
    manifest = created.json()["manifest"]
    if binding == "strategy_digest":
        manifest["strategy"]["specification_sha256"] = "0" * 64
    elif binding == "dataset_digest":
        manifest["dataset"]["canonical_bars_sha256"] = "0" * 64
    elif binding == "strategy_record_id":
        manifest["strategy"]["strategy_record_id"] = "999"
    else:
        manifest["execution"]["initial_balance"] = 12345

    digest_payload = copy.deepcopy(manifest)
    digest_payload["artifacts"].pop("manifest_sha256")
    manifest["artifacts"]["manifest_sha256"] = canonical_sha256(digest_payload)
    repository = api.app.state.repository
    with repository.connect() as connection:
        connection.execute(
            "UPDATE backtests SET manifest_json = ? WHERE id = ?",
            (rfc8785.dumps(manifest).decode("utf-8"), created.json()["id"]),
        )

    from backend.app.repository import SnapshotIntegrityError
    with pytest.raises(SnapshotIntegrityError, match="manifest binding mismatch"):
        repository.get_backtest(created.json()["id"])
