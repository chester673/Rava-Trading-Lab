"""FastAPI application for the Rava Trading Lab backend MVP."""
from __future__ import annotations

import os
from typing import Any

from fastapi import FastAPI, HTTPException, Path, status
from pydantic import BaseModel, Field

from .engine import StrategyValidationError, run_report, validate_specification
from .repository import Repository


class BacktestRequest(BaseModel):
    strategy_id: int = Field(gt=0)
    bars: list[dict[str, Any]] = Field(min_length=2)
    cost_model: dict[str, Any]
    initial_balance: float = Field(gt=0)
    point_size: float | None = Field(default=None, gt=0)
    split_timestamp: str | None = None


def create_app(database_path: str | None = None) -> FastAPI:
    repository = Repository(database_path or os.getenv("RAVA_DB_PATH", "rava_backend.sqlite3"))
    app = FastAPI(title="Rava Trading Lab Backend", version="0.1.0")
    app.state.repository = repository

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/api/v1/strategies", status_code=status.HTTP_201_CREATED)
    def create_strategy(specification: dict[str, Any]) -> dict[str, Any]:
        try:
            validated = validate_specification(specification)
        except StrategyValidationError as exc:
            raise HTTPException(status_code=422, detail={"message": str(exc), "errors": exc.errors}) from exc
        return repository.create_strategy(validated)

    @app.get("/api/v1/strategies")
    def list_strategies() -> dict[str, Any]:
        items = repository.list_strategies()
        return {"items": items, "count": len(items)}

    @app.get("/api/v1/strategies/{strategy_id}")
    def get_strategy(strategy_id: int = Path(gt=0)) -> dict[str, Any]:
        item = repository.get_strategy(strategy_id)
        if item is None:
            raise HTTPException(status_code=404, detail="strategy not found")
        return item

    @app.post("/api/v1/backtests", status_code=status.HTTP_201_CREATED)
    def create_backtest(request: BacktestRequest) -> dict[str, Any]:
        strategy = repository.get_strategy(request.strategy_id)
        if strategy is None:
            raise HTTPException(status_code=404, detail="strategy not found")
        payload = request.model_dump() if hasattr(request, "model_dump") else request.dict()
        backtest_id = repository.create_backtest(request.strategy_id, payload)
        try:
            report = run_report(
                strategy["specification"],
                bars=request.bars,
                cost_model=request.cost_model,
                initial_balance=request.initial_balance,
                point_size=request.point_size,
                split_timestamp=request.split_timestamp,
            )
        except (ValueError, TypeError, KeyError) as exc:
            message = str(exc)
            repository.finish_backtest(backtest_id, error=message)
            raise HTTPException(status_code=422, detail={"message": "backtest failed", "error": message, "backtest_id": backtest_id}) from exc
        repository.finish_backtest(backtest_id, report=report)
        return repository.get_backtest(backtest_id)

    @app.get("/api/v1/backtests/{backtest_id}")
    def get_backtest(backtest_id: int = Path(gt=0)) -> dict[str, Any]:
        item = repository.get_backtest(backtest_id)
        if item is None:
            raise HTTPException(status_code=404, detail="backtest not found")
        return item

    return app


app = create_app()
