"""FastAPI application for the Rava Trading Lab backend MVP."""
from __future__ import annotations

import logging
import os
from typing import Any
from uuid import uuid4

from fastapi import FastAPI, HTTPException, Path, status
from pydantic import BaseModel, ConfigDict, Field

from .engine import StrategyValidationError, run_report, validate_specification
from .repository import Repository
from .request_limits import RequestSizeLimitMiddleware
from .reproducibility import (
    build_backtest_manifest,
    finalize_backtest_manifest,
    normalize_backtest_inputs,
)

logger = logging.getLogger(__name__)
DEFAULT_MAX_REQUEST_BYTES = 1_048_576
DEFAULT_MAX_BARS = 10_000


class BacktestRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    strategy_id: int = Field(gt=0)
    bars: list[dict[str, Any]] = Field(min_length=2)
    cost_model: dict[str, Any]
    initial_balance: float = Field(gt=0)
    point_size: float | None = Field(default=None, gt=0)
    split_timestamp: str | None = None

def _positive_limit(value: int, name: str) -> int:
    if isinstance(value, bool) or value <= 0:
        raise ValueError(f"{name} must be a positive integer")
    return value


def _env_limit(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None:
        return default
    try:
        return _positive_limit(int(raw), name)
    except ValueError as exc:
        raise ValueError(f"{name} must be a positive integer") from exc


def create_app(
    database_path: str | None = None,
    *,
    max_request_bytes: int | None = None,
    max_bars: int | None = None,
) -> FastAPI:
    repository = Repository(database_path or os.getenv("RAVA_DB_PATH", "rava_backend.sqlite3"))
    request_limit = _positive_limit(max_request_bytes, "max_request_bytes") if max_request_bytes is not None else _env_limit("RAVA_MAX_REQUEST_BYTES", DEFAULT_MAX_REQUEST_BYTES)
    bar_limit = _positive_limit(max_bars, "max_bars") if max_bars is not None else _env_limit("RAVA_MAX_BARS", DEFAULT_MAX_BARS)
    app = FastAPI(title="Rava Trading Lab Backend", version="0.1.0")
    app.state.repository = repository
    app.state.max_request_bytes = request_limit
    app.state.max_bars = bar_limit

    app.add_middleware(RequestSizeLimitMiddleware, max_bytes=request_limit)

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
        if len(request.bars) > bar_limit:
            raise HTTPException(status_code=413, detail="historical bar limit exceeded")

        run_id = str(uuid4())
        strategy_snapshot = strategy["specification"]
        try:
            normalized_bars = normalize_backtest_inputs(strategy_snapshot, request.bars)
            manifest = build_backtest_manifest(
                run_id=run_id,
                strategy_record_id=request.strategy_id,
                strategy_snapshot=strategy_snapshot,
                normalized_bars=normalized_bars,
                cost_model=request.cost_model,
                initial_balance=request.initial_balance,
                point_size=request.point_size,
                split_timestamp=request.split_timestamp,
            )
        except (ValueError, TypeError, KeyError):
            raise HTTPException(status_code=422, detail="invalid backtest inputs") from None

        payload = request.model_dump() if hasattr(request, "model_dump") else request.dict()
        backtest_id = repository.create_backtest(
            request.strategy_id,
            payload,
            run_id=run_id,
            manifest=manifest,
            strategy_snapshot=strategy_snapshot,
            dataset_snapshot=normalized_bars,
            execution_inputs=manifest["execution"],
        )
        persisted_inputs = repository.load_backtest_inputs(backtest_id)
        if persisted_inputs is None:
            raise HTTPException(status_code=500, detail="backtest initialization failed")
        persisted_strategy, persisted_bars, persisted_execution = persisted_inputs

        try:
            report = run_report(
                persisted_strategy,
                bars=persisted_bars,
                cost_model=persisted_execution["cost_model"],
                initial_balance=persisted_execution["initial_balance"],
                point_size=persisted_execution["point_size"],
                split_timestamp=persisted_execution["split_timestamp"],
                execution_inputs=persisted_execution,
            )
        except (ValueError, TypeError, KeyError):
            finalized = finalize_backtest_manifest(manifest, report=None, succeeded=False)
            repository.finish_backtest(
                backtest_id, manifest=finalized, error="backtest failed: missing or invalid input"
            )
            raise HTTPException(
                status_code=422,
                detail={"message": "backtest failed", "error": "missing or invalid input", "backtest_id": backtest_id},
            ) from None
        except Exception:
            logger.error(
                "Unexpected backtest execution failure",
                extra={"backtest_id": backtest_id, "error_category": "engine_execution"},
            )
            finalized = finalize_backtest_manifest(manifest, report=None, succeeded=False)
            repository.finish_backtest(backtest_id, manifest=finalized, error="backtest execution failed")
            raise HTTPException(
                status_code=500,
                detail={"message": "backtest execution failed", "backtest_id": backtest_id},
            ) from None

        finalized = finalize_backtest_manifest(manifest, report=report, succeeded=True)
        repository.finish_backtest(backtest_id, manifest=finalized, report=report)
        result = repository.get_backtest(backtest_id)
        if result is None:
            raise HTTPException(status_code=500, detail="backtest result unavailable")
        return result

    @app.get("/api/v1/backtests/{backtest_id}")
    def get_backtest(backtest_id: int = Path(gt=0)) -> dict[str, Any]:
        try:
            item = repository.get_backtest(backtest_id)
        except ValueError:
            raise HTTPException(status_code=500, detail="backtest provenance unavailable") from None
        if item is None:
            raise HTTPException(status_code=404, detail="backtest not found")
        return item

    return app


app = create_app()
