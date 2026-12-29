from __future__ import annotations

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
