from __future__ import annotations

import json
import pytest
from fastapi.testclient import TestClient

from backend.app.repository import Repository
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


def test_api_manifest_conforms_to_v1_schema(tmp_path):
    from pathlib import Path
    from jsonschema import Draft202012Validator

    api = client(tmp_path)
    strategy = api.post("/api/v1/strategies", json=strategy_payload()).json()
    response = api.post("/api/v1/backtests", json={"strategy_id": strategy["id"], "bars": bars(), "cost_model": costs(), "initial_balance": 10000})
    assert response.status_code == 201
    schema_path = Path(__file__).parents[2] / "strategy-spec" / "schemas" / "backtest-reproducibility-manifest-v1.schema.json"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    Draft202012Validator(schema, format_checker=Draft202012Validator.FORMAT_CHECKER).validate(response.json()["manifest"])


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


def test_backtest_persists_manifest_and_immutable_snapshots(tmp_path):
    api = client(tmp_path)
    strategy = api.post("/api/v1/strategies", json=strategy_payload()).json()
    payload = {"strategy_id": strategy["id"], "bars": bars(), "cost_model": costs(), "initial_balance": 10000}
    response = api.post("/api/v1/backtests", json=payload)
    assert response.status_code == 201
    result = response.json()
    assert result["manifest"]["execution_state"] == "succeeded"
    assert result["manifest_digest"] == result["manifest"]["artifacts"]["manifest_sha256"]
    assert result["manifest"]["artifacts"]["result_sha256"]
    original_snapshot = result["manifest"]["strategy"]
    repository = Repository(tmp_path / "backend.sqlite3")
    with repository.connect() as connection:
        connection.execute("UPDATE strategies SET specification_json = ? WHERE id = ?", ('{"schema_version":"changed"}', strategy["id"]))
    fetched = api.get(f"/api/v1/backtests/{result['id']}").json()
    assert fetched["manifest"] == result["manifest"]
    assert fetched["manifest_digest"] == result["manifest_digest"]
    assert fetched["manifest"]["strategy"] == original_snapshot


def test_engine_receives_persisted_snapshot_not_mutated_source(monkeypatch, tmp_path):
    api = client(tmp_path)
    strategy = api.post("/api/v1/strategies", json=strategy_payload()).json()
    observed = {}

    def run_from_snapshot(specification, **kwargs):
        observed["specification"] = specification
        observed["bars"] = kwargs["bars"]
        repository = Repository(tmp_path / "backend.sqlite3")
        with repository.connect() as connection:
            connection.execute("UPDATE strategies SET specification_json = ? WHERE id = ?", ('{"schema_version":"mutated-during-run"}', strategy["id"]))
        return {"report_version": "1.0.0", "result": {"ok": True}}

    monkeypatch.setattr("backend.app.main.run_report", run_from_snapshot)
    response = api.post("/api/v1/backtests", json={"strategy_id": strategy["id"], "bars": bars(), "cost_model": costs(), "initial_balance": 10000})
    assert response.status_code == 201
    assert observed["specification"]["schema_version"] == "1.0.0"
    assert observed["bars"] == bars()


def test_failed_backtest_keeps_manifest_and_snapshots(tmp_path):
    api = client(tmp_path)
    strategy = api.post("/api/v1/strategies", json=strategy_payload()).json()
    response = api.post("/api/v1/backtests", json={"strategy_id": strategy["id"], "bars": bars(), "cost_model": {"spread_price": 0.2}, "initial_balance": 10000})
    assert response.status_code == 422
    backtest_id = response.json()["detail"]["backtest_id"]
    failed = api.get(f"/api/v1/backtests/{backtest_id}").json()
    assert failed["status"] == "failed"
    assert failed["manifest"]["execution_state"] == "failed"
    assert failed["manifest"]["artifacts"]["manifest_sha256"]
    assert failed["manifest"]["artifacts"]["result_sha256"] is None
    assert failed["manifest"]["reproducibility"]["status"] == "incomplete"


def test_client_provenance_fields_are_rejected(tmp_path):
    api = client(tmp_path)
    strategy = api.post("/api/v1/strategies", json=strategy_payload()).json()
    response = api.post("/api/v1/backtests", json={"strategy_id": strategy["id"], "bars": bars(), "cost_model": costs(), "initial_balance": 10000, "canonical_bars_sha256": "a" * 64, "engine_tree_sha256": "b" * 64})
    assert response.status_code == 422


def test_dataset_digest_is_deterministic_and_changes_with_effective_data():
    from backend.app.reproducibility import build_backtest_manifest, normalize_backtest_inputs
    specification = strategy_payload()
    first = normalize_backtest_inputs(specification, bars())
    equivalent = bars()
    equivalent[0]["timestamp"] = "2026-12-27T13:30:00+03:30"
    second = normalize_backtest_inputs(specification, equivalent)
    def make(run_id, normalized):
        return build_backtest_manifest(run_id=run_id, strategy_record_id=1, strategy_snapshot=specification, normalized_bars=normalized, cost_model=costs(), initial_balance=10000, point_size=None, split_timestamp=None)
    manifest_one = make("00000000-0000-0000-0000-000000000001", first)
    manifest_two = make("00000000-0000-0000-0000-000000000002", second)
    assert manifest_one["dataset"]["canonical_bars_sha256"] == manifest_two["dataset"]["canonical_bars_sha256"]
    changed = bars()
    changed[0]["close"] = 100.01
    changed_manifest = make("00000000-0000-0000-0000-000000000003", normalize_backtest_inputs(specification, changed))
    assert changed_manifest["dataset"]["canonical_bars_sha256"] != manifest_one["dataset"]["canonical_bars_sha256"]


def test_finalized_backtest_cannot_be_finalized_twice(tmp_path):
    api = client(tmp_path)
    strategy = api.post("/api/v1/strategies", json=strategy_payload()).json()
    created = api.post("/api/v1/backtests", json={"strategy_id": strategy["id"], "bars": bars(), "cost_model": costs(), "initial_balance": 10000}).json()
    repository = Repository(tmp_path / "backend.sqlite3")
    with pytest.raises(RuntimeError, match="already finalized"):
        repository.finish_backtest(created["id"], manifest=created["manifest"], report=created["report"])


def test_engine_uses_reloaded_persisted_execution_inputs(monkeypatch, tmp_path):
    api = client(tmp_path)
    strategy = api.post("/api/v1/strategies", json=strategy_payload()).json()
    original_load = Repository.load_backtest_inputs
    observed = {}

    def load_with_persisted_values(repository, backtest_id):
        loaded = original_load(repository, backtest_id)
        assert loaded is not None
        persisted_strategy, persisted_bars, persisted_execution = loaded
        persisted_execution["initial_balance"] = 12345.0
        persisted_execution["point_size"] = 0.25
        observed["execution"] = persisted_execution
        return persisted_strategy, persisted_bars, persisted_execution

    def capture_report(specification, **kwargs):
        observed["kwargs"] = kwargs
        return {"report_version": "1.0.0", "result": {"ok": True}}

    monkeypatch.setattr(Repository, "load_backtest_inputs", load_with_persisted_values)
    monkeypatch.setattr("backend.app.main.run_report", capture_report)
    response = api.post("/api/v1/backtests", json={"strategy_id": strategy["id"], "bars": bars(), "cost_model": costs(), "initial_balance": 10000})
    assert response.status_code == 201
    assert observed["kwargs"]["initial_balance"] == 12345.0
    assert observed["kwargs"]["point_size"] == 0.25
    assert observed["kwargs"]["execution_inputs"] == observed["execution"]


def test_unexpected_exception_is_not_written_to_logs(monkeypatch, tmp_path, caplog):
    api = client(tmp_path)
    strategy = api.post("/api/v1/strategies", json=strategy_payload()).json()

    def explode(*args, **kwargs):
        raise RuntimeError("password=log-secret filesystem=/private/path")

    monkeypatch.setattr("backend.app.main.run_report", explode)
    response = api.post("/api/v1/backtests", json={"strategy_id": strategy["id"], "bars": bars(), "cost_model": costs(), "initial_balance": 10000})
    assert response.status_code == 500
    assert "log-secret" not in caplog.text
    assert "/private/path" not in caplog.text


def test_get_fails_closed_when_stored_manifest_is_tampered(tmp_path):
    api = client(tmp_path)
    strategy = api.post("/api/v1/strategies", json=strategy_payload()).json()
    created = api.post("/api/v1/backtests", json={"strategy_id": strategy["id"], "bars": bars(), "cost_model": costs(), "initial_balance": 10000}).json()
    repository = Repository(tmp_path / "backend.sqlite3")
    with repository.connect() as connection:
        connection.execute("UPDATE backtests SET manifest_json = ? WHERE id = ?", ("{}", created["id"]))
    response = api.get(f"/api/v1/backtests/{created['id']}")
    assert response.status_code == 500
    assert response.json()["detail"] == "backtest provenance unavailable"


def test_get_fails_closed_when_new_row_manifest_is_missing(tmp_path):
    api = client(tmp_path)
    strategy = api.post("/api/v1/strategies", json=strategy_payload()).json()
    created = api.post("/api/v1/backtests", json={"strategy_id": strategy["id"], "bars": bars(), "cost_model": costs(), "initial_balance": 10000}).json()
    repository = Repository(tmp_path / "backend.sqlite3")
    with repository.connect() as connection:
        connection.execute("UPDATE backtests SET manifest_json = NULL WHERE id = ?", (created["id"],))
    response = api.get(f"/api/v1/backtests/{created['id']}")
    assert response.status_code == 500
    assert response.json()["detail"] == "backtest provenance unavailable"


def test_get_fails_closed_when_strategy_binding_is_tampered(tmp_path):
    api = client(tmp_path)
    strategy = api.post("/api/v1/strategies", json=strategy_payload()).json()
    created = api.post("/api/v1/backtests", json={"strategy_id": strategy["id"], "bars": bars(), "cost_model": costs(), "initial_balance": 10000}).json()
    repository = Repository(tmp_path / "backend.sqlite3")
    with repository.connect() as connection:
        manifest = created["manifest"]
        manifest["strategy"]["strategy_record_id"] = "999"
        connection.execute("UPDATE backtests SET manifest_json = ? WHERE id = ?", (json.dumps(manifest, separators=(",", ":")), created["id"]))
    response = api.get(f"/api/v1/backtests/{created['id']}")
    assert response.status_code == 500


def test_get_fails_closed_when_finalized_manifest_digest_is_missing(tmp_path):
    api = client(tmp_path)
    strategy = api.post("/api/v1/strategies", json=strategy_payload()).json()
    created = api.post("/api/v1/backtests", json={"strategy_id": strategy["id"], "bars": bars(), "cost_model": costs(), "initial_balance": 10000}).json()
    repository = Repository(tmp_path / "backend.sqlite3")
    with repository.connect() as connection:
        connection.execute("UPDATE backtests SET manifest_sha256 = NULL WHERE id = ?", (created["id"],))
    response = api.get(f"/api/v1/backtests/{created['id']}")
    assert response.status_code == 500


def test_get_fails_closed_when_execution_snapshot_is_tampered(tmp_path):
    api = client(tmp_path)
    strategy = api.post("/api/v1/strategies", json=strategy_payload()).json()
    created = api.post("/api/v1/backtests", json={"strategy_id": strategy["id"], "bars": bars(), "cost_model": costs(), "initial_balance": 10000}).json()
    repository = Repository(tmp_path / "backend.sqlite3")
    with repository.connect() as connection:
        execution = json.loads(connection.execute("SELECT execution_json FROM backtests WHERE id = ?", (created["id"],)).fetchone()[0])
        execution["initial_balance"] = 1.0
        connection.execute("UPDATE backtests SET execution_json = ? WHERE id = ?", (json.dumps(execution, separators=(",", ":")), created["id"]))
    response = api.get(f"/api/v1/backtests/{created['id']}")
    assert response.status_code == 500


def test_get_fails_closed_when_run_id_binding_is_tampered(tmp_path):
    api = client(tmp_path)
    strategy = api.post("/api/v1/strategies", json=strategy_payload()).json()
    created = api.post("/api/v1/backtests", json={"strategy_id": strategy["id"], "bars": bars(), "cost_model": costs(), "initial_balance": 10000}).json()
    repository = Repository(tmp_path / "backend.sqlite3")
    with repository.connect() as connection:
        connection.execute("UPDATE backtests SET run_id = ? WHERE id = ?", ("00000000-0000-0000-0000-000000000000", created["id"]))
    response = api.get(f"/api/v1/backtests/{created['id']}")
    assert response.status_code == 500


def test_get_fails_closed_when_result_digest_is_tampered(tmp_path):
    api = client(tmp_path)
    strategy = api.post("/api/v1/strategies", json=strategy_payload()).json()
    created = api.post("/api/v1/backtests", json={"strategy_id": strategy["id"], "bars": bars(), "cost_model": costs(), "initial_balance": 10000}).json()
    repository = Repository(tmp_path / "backend.sqlite3")
    with repository.connect() as connection:
        connection.execute("UPDATE backtests SET result_sha256 = ? WHERE id = ?", ("0" * 64, created["id"]))
    response = api.get(f"/api/v1/backtests/{created['id']}")
    assert response.status_code == 500


def test_tampered_execution_snapshot_is_rejected_before_engine(monkeypatch, tmp_path):
    database_path = tmp_path / "backend.sqlite3"
    api = TestClient(create_app(str(database_path)), raise_server_exceptions=False)
    strategy = api.post("/api/v1/strategies", json=strategy_payload()).json()
    original_load = Repository.load_backtest_inputs
    engine_called = False

    def tamper_then_load(repository, backtest_id):
        with repository.connect() as connection:
            connection.execute(
                "UPDATE backtests SET execution_json = ? WHERE id = ?",
                (json.dumps({"tampered": True}), backtest_id),
            )
        return original_load(repository, backtest_id)

    def should_not_run(*args, **kwargs):
        nonlocal engine_called
        engine_called = True
        raise AssertionError("engine must not run with tampered persisted inputs")

    monkeypatch.setattr(Repository, "load_backtest_inputs", tamper_then_load)
    monkeypatch.setattr("backend.app.main.run_report", should_not_run)
    response = api.post("/api/v1/backtests", json={"strategy_id": strategy["id"], "bars": bars(), "cost_model": costs(), "initial_balance": 10000})
    assert response.status_code == 500
    assert engine_called is False
