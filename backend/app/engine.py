"""Adapter between the HTTP API and the existing Strategy Spec v1 engine."""
from __future__ import annotations

import locale
import re
import platform
import sys
from datetime import datetime
from importlib.metadata import distributions
from pathlib import Path
from typing import Any

SPEC_ROOT = Path(__file__).resolve().parents[2] / "strategy-spec"
if str(SPEC_ROOT) not in sys.path:
    sys.path.insert(0, str(SPEC_ROOT))

from backtest_cli import build_report  # noqa: E402
from backtest_engine import BACKTEST_ENGINE_VERSION  # noqa: E402
from reproducibility_manifest import (  # noqa: E402
    canonical_sha256,
    normalize_completed_bars,
)
from market_data import MARKET_DATA_VALIDATOR_VERSION  # noqa: E402
from validate import STRATEGY_VALIDATOR_VERSION, validate_strategy  # noqa: E402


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
            "risk_sizing", "stop_loss", "price_basis", "trade_start_time",
            "split_timestamp", "warmup_policy", "session_timezone",
            "session_calendar_id", "requested_session_filters", "engine_behavior",
        }
        if not isinstance(execution_inputs, dict) or set(execution_inputs) != required:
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


BACKEND_ADAPTER_VERSION = "1.0.0"
ENGINE_REPOSITORY_IDENTITY = "https://github.com/chester673/Rava-Trading-Lab"


def _runtime_dependency_inventory() -> list[str]:
    """Return a stable PEP 503-normalized name/version inventory of installed distributions."""
    entries: set[str] = set()
    for distribution in distributions():
        name = distribution.metadata.get("Name")
        version = distribution.version
        if not isinstance(name, str) or not name.strip():
            continue
        if not isinstance(version, str) or not version.strip():
            continue
        normalized_name = re.sub(r"[-_.]+", "-", name.strip()).lower()
        entries.add(f"{normalized_name}=={version.strip()}")
    return sorted(entries)


def build_manifest_context(
    specification: dict[str, Any], request: dict[str, Any]
) -> dict[str, Any]:
    """Capture effective API-run inputs and truthful runtime metadata for a manifest.

    Unknown build and dependency-lock identities remain null so the manifest
    stays incomplete until an independent artifact resolver can verify them.
    """
    market = specification["market"]
    risk = specification["risk"]
    if risk["sizing_method"] == "fixed_lot":
        risk_sizing = {"method": "fixed_lot", "fixed_lot": risk["fixed_lot"]}
    else:
        risk_sizing = {"method": "risk_percent", "risk_percent": risk["risk_percent"]}
    if risk.get("max_lot") is not None:
        risk_sizing["max_lot"] = risk["max_lot"]

    try:
        locale_name = locale.getlocale()[0] or "unknown"
    except (TypeError, ValueError):
        locale_name = "unknown"
    local_timezone = datetime.now().astimezone().tzname() or "unknown"
    split_timestamp = request.get("split_timestamp")
    warmup_policy = (
        "pre-split bars are indicator and previous-bar context only; trading is gated "
        "until split; in-sample and out-of-sample runs use independent initial balances"
        if split_timestamp
        else "indicator outputs are null until each configured indicator reaches its warm-up period"
    )
    dependency_inventory = _runtime_dependency_inventory()

    return {
        "dataset_metadata": {
            "source_kind": "api_payload",
            "provider": None,
            "source_name": "backend-api",
            "source_revision": None,
            "source_artifact_sha256": None,
            "symbol": market["symbol"],
            "timeframe": market["timeframe"],
            "timestamp_policy": "offset-aware ISO-8601 normalized to UTC",
            "bar_order_policy": "oldest-to-newest",
            "closed_bar_policy": "completed bars only",
            "price_basis": market.get("price_basis", "broker_default"),
            "calendar_timezone": "UTC",
            "session_calendar_id": None,
        },
        "engine": {
            "engine_name": "rava-backtest-engine",
            "engine_version": BACKTEST_ENGINE_VERSION,
            "engine_repository_identity": ENGINE_REPOSITORY_IDENTITY,
            "engine_source_commit": None,
            "engine_tree_sha256": None,
            "application_build_digest": None,
            "adapter_version": f"backend-adapter-{BACKEND_ADAPTER_VERSION}",
        },
        "runtime": {
            "python_version": platform.python_version(),
            "implementation": platform.python_implementation(),
            "platform_system": platform.system(),
            "platform_release": platform.release() or "unknown",
            "machine_architecture": platform.machine() or "unknown",
            "dependency_lock_sha256": None,
            "dependency_lock_ref": None,
            "dependency_inventory": dependency_inventory,
            "dependency_inventory_sha256": canonical_sha256(dependency_inventory),
            "container_image_digest": None,
            "locale": locale_name,
            "timezone": local_timezone,
            "randomness_policy": "engine uses no stochastic algorithms; UUID run identifier is provenance metadata only",
        },
        "execution": {
            "initial_balance": request["initial_balance"],
            "account_currency": None,
            "point_size": request.get("point_size"),
            "cost_model": request["cost_model"],
            "risk_sizing": risk_sizing,
            "stop_loss": risk["stop_loss"],
            "price_basis": market.get("price_basis", "broker_default"),
            "trade_start_time": None,
            "split_timestamp": split_timestamp,
            "warmup_policy": warmup_policy,
            "session_timezone": None,
            "session_calendar_id": None,
            "requested_session_filters": specification.get("session_filters", []),
            "engine_behavior": {
                "signal_evaluation": "completed_bar_close",
                "market_entry_fill": "next_bar_open",
                "ohlc_price_basis": "mid",
                "spread_and_slippage": "applied_once_per_fill",
                "same_bar_stop_target_priority": "stop_first",
                "end_of_data_open_position": "liquidate_at_final_close",
                "max_open_positions_supported": 1,
                "session_filters": "non_empty_filters_rejected",
                "trailing_stops": "rejected_as_undefined",
            },
        },
        "validation": {
            "strategy_validator_version": STRATEGY_VALIDATOR_VERSION,
            "market_data_validator_version": MARKET_DATA_VALIDATOR_VERSION,
            "strategy_valid": True,
            "bars_valid": True,
            "warnings": [],
        },
    }
