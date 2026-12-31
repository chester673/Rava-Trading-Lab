"""FastAPI application for the Rava Trading Lab backend MVP."""
from __future__ import annotations

import logging
import os
from typing import Any

from fastapi import FastAPI, HTTPException, Path, status
from pydantic import BaseModel, ConfigDict, Field

from .engine import (
    StrategyValidationError,
    build_manifest_context,
    normalize_completed_bars,
    run_report,
    validate_specification,
)
from .repository import Repository, SnapshotIntegrityError
from .request_limits import RequestSizeLimitMiddleware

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
        result = {"status": "ok"}
        release_id = os.environ.get("RAVA_RELEASE_ID")
        source_commit = os.environ.get("RAVA_SOURCE_COMMIT")
        if release_id:
            result["release_id"] = release_id
        if source_commit:
            result["source_commit"] = source_commit
        return result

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
        payload = request.model_dump() if hasattr(request, "model_dump") else request.dict()
        try:
            market = strategy["specification"]["market"]
            payload["bars"] = normalize_completed_bars(
                payload["bars"],
                symbol=market["symbol"],
                timeframe=market["timeframe"],
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise HTTPException(status_code=422, detail={"message": "invalid market data"}) from None
        try:
            manifest_context = build_manifest_context(strategy["specification"], payload)
            backtest_id = repository.create_backtest_with_snapshots(
                request.strategy_id,
                payload,
                manifest_context=manifest_context,
            )
        except LookupError as exc:
            raise HTTPException(status_code=404, detail="strategy not found") from exc
        except (KeyError, TypeError, ValueError) as exc:
            raise HTTPException(status_code=422, detail={"message": "backtest provenance inputs are invalid"}) from None
        # Re-read the committed snapshot and request. Engine execution must not use
        # the mutable strategy row or the in-memory HTTP request after persistence.
        try:
            inputs = repository.get_backtest_inputs(backtest_id)
        except SnapshotIntegrityError:
            logger.error("Backtest input snapshot integrity check failed", extra={"backtest_id": backtest_id})
            repository.finish_backtest(backtest_id, error="backtest input snapshot integrity check failed")
            raise HTTPException(
                status_code=500,
                detail={"message": "backtest input snapshot integrity check failed", "backtest_id": backtest_id},
            ) from None
        if inputs is None:
            raise HTTPException(status_code=500, detail="backtest input snapshot unavailable")
        try:
            persisted = repository.get_backtest(backtest_id)
        except SnapshotIntegrityError:
            logger.error("Backtest manifest integrity check failed", extra={"backtest_id": backtest_id})
            raise HTTPException(status_code=500, detail="backtest provenance unavailable") from None
        if persisted is None:
            raise HTTPException(status_code=500, detail="backtest result unavailable")
        stored_request = persisted["request"]
        manifest = persisted.get("manifest")
        if not isinstance(manifest, dict) or not isinstance(manifest.get("execution"), dict):
            logger.error("Backtest execution snapshot is unavailable", extra={"backtest_id": backtest_id})
            raise HTTPException(
                status_code=500,
                detail={"message": "backtest execution snapshot unavailable", "backtest_id": backtest_id},
            ) from None
        execution_inputs = manifest["execution"]
        try:
            report = run_report(
                inputs["strategy"],
                bars=inputs["bars"],
                cost_model=execution_inputs["cost_model"],
                initial_balance=execution_inputs["initial_balance"],
                point_size=execution_inputs["point_size"],
                split_timestamp=execution_inputs["split_timestamp"],
                execution_inputs=execution_inputs,
            )
        except (ValueError, TypeError, KeyError):
            repository.finish_backtest(backtest_id, error="backtest failed: missing or invalid input")
            raise HTTPException(
                status_code=422,
                detail={
                    "message": "backtest failed",
                    "error": "missing or invalid input",
                    "backtest_id": backtest_id,
                },
            ) from None
        except Exception:
            logger.error(
                "Unexpected backtest execution failure",
                extra={"backtest_id": backtest_id, "error_category": "engine_execution"},
            )
            repository.finish_backtest(backtest_id, error="backtest execution failed")
            raise HTTPException(
                status_code=500,
                detail={"message": "backtest execution failed", "backtest_id": backtest_id},
            ) from None
        repository.finish_backtest(backtest_id, report=report)
        try:
            result = repository.get_backtest(backtest_id)
        except SnapshotIntegrityError:
            raise HTTPException(status_code=500, detail="backtest provenance unavailable") from None
        if result is None:
            raise HTTPException(status_code=500, detail="backtest result unavailable")
        return result

    @app.get("/api/v1/backtests/{backtest_id}")
    def get_backtest(backtest_id: int = Path(gt=0)) -> dict[str, Any]:
        try:
            item = repository.get_backtest(backtest_id)
        except SnapshotIntegrityError:
            raise HTTPException(status_code=500, detail="backtest provenance unavailable") from None
        if item is None:
            raise HTTPException(status_code=404, detail="backtest not found")
        return item

    return app


app = create_app()
