"""Adapter between the HTTP API and the existing Strategy Spec v1 engine."""
from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

SPEC_ROOT = Path(__file__).resolve().parents[2] / "strategy-spec"
if str(SPEC_ROOT) not in sys.path:
    sys.path.insert(0, str(SPEC_ROOT))

from backtest_cli import build_report  # noqa: E402
from validate import validate_strategy  # noqa: E402


class StrategyValidationError(ValueError):
    def __init__(self, errors: list[str]):
        self.errors = errors
        super().__init__("invalid Strategy Specification v1: " + "; ".join(errors))


def validate_specification(specification: Any) -> dict[str, Any]:
    if not isinstance(specification, dict):
        raise StrategyValidationError(["request body must be a JSON object"])
    errors = validate_strategy(specification)
    if errors:
        raise StrategyValidationError(errors)
    return specification


def run_report(
    specification: dict[str, Any],
    *,
    bars: list[dict[str, Any]],
    cost_model: dict[str, Any],
    initial_balance: float,
    point_size: float | None = None,
    split_timestamp: str | None = None,
    execution_inputs: dict[str, Any] | None = None,
) -> dict[str, Any]:
    from backtest_costs import BacktestCostModel

    if execution_inputs is not None:
        required = {
            "initial_balance", "account_currency", "point_size", "cost_model",
            "risk_sizing", "price_basis", "trade_start_time", "split_timestamp",
            "warmup_policy", "session_timezone", "session_calendar_id", "engine_behavior",
        }
        if set(execution_inputs) != required:
            raise ValueError("effective execution snapshot is incomplete")
        cost_model = execution_inputs["cost_model"]
        initial_balance = execution_inputs["initial_balance"]
        point_size = execution_inputs["point_size"]
        split_timestamp = execution_inputs["split_timestamp"]

    return build_report(
        specification,
        bars,
        BacktestCostModel(**cost_model),
        initial_balance=initial_balance,
        point_size=point_size,
        split_timestamp=split_timestamp,
    )
