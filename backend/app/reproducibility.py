"""Backend-owned reproducibility integration boundary.

This module owns API-to-manifest mapping but does not resolve external artifacts.
Engine and dependency identity remain incomplete unless independently supplied by
trusted deployment integrations in a future version.
"""
from __future__ import annotations

import copy
import platform
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import UUID

SPEC_ROOT = Path(__file__).resolve().parents[2] / "strategy-spec"
if str(SPEC_ROOT) not in sys.path:
    sys.path.insert(0, str(SPEC_ROOT))

from market_data import validate_completed_bars  # noqa: E402
from reproducibility_manifest import (  # noqa: E402
    build_manifest,
    canonical_sha256,
    finalize_manifest,
)

ADAPTER_VERSION = "backend-adapter-reproducibility-v1"
ENGINE_NAME = "rava-backtest-engine"
ENGINE_VERSION = "1.0.0"
ENGINE_BEHAVIOR = {
    "entry": "next_bar_open",
    "ambiguous_ohlc": "stop_first",
    "end_of_data": "liquidate_at_final_close",
}


def _utc_timestamp(value: str) -> str:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return parsed.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def normalize_backtest_inputs(
    strategy_snapshot: dict[str, Any], bars: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Validate once and return the exact canonical bar representation for storage."""
    market = strategy_snapshot["market"]
    validated = validate_completed_bars(
        bars, expected_symbol=market["symbol"], expected_timeframe=market["timeframe"]
    )
    normalized: list[dict[str, Any]] = []
    for bar in validated:
        normalized.append({
            "symbol": market["symbol"],
            "timeframe": market["timeframe"],
            "timestamp": _utc_timestamp(bar["timestamp"]),
            "open": float(bar["open"]),
            "high": float(bar["high"]),
            "low": float(bar["low"]),
            "close": float(bar["close"]),
            "volume": float(bar["volume"]),
            "is_closed": True,
        })
    return normalized


def effective_execution_inputs(
    *,
    strategy_snapshot: dict[str, Any],
    cost_model: dict[str, Any],
    initial_balance: float,
    point_size: float | None,
    split_timestamp: str | None,
) -> dict[str, Any]:
    risk = strategy_snapshot.get("risk", {})
    sizing_method = risk.get("sizing_method")
    sizing: dict[str, Any] = {"method": sizing_method}
    if sizing_method == "fixed_lot":
        sizing["fixed_lot"] = risk.get("fixed_lot")
    elif sizing_method == "risk_percent":
        sizing["risk_percent"] = risk.get("risk_percent")
    return {
        "initial_balance": initial_balance,
        "account_currency": None,
        "point_size": point_size,
        "cost_model": copy.deepcopy(cost_model),
        "risk_sizing": sizing,
        "price_basis": "broker_default",
        "trade_start_time": None,
        "split_timestamp": split_timestamp,
        "warmup_policy": "engine-v1-first-bar-context",
        "session_timezone": None,
        "session_calendar_id": None,
        "engine_behavior": copy.deepcopy(ENGINE_BEHAVIOR),
    }


def build_backtest_manifest(
    *,
    run_id: str | UUID,
    strategy_record_id: int,
    strategy_snapshot: dict[str, Any],
    normalized_bars: list[dict[str, Any]],
    cost_model: dict[str, Any],
    initial_balance: float,
    point_size: float | None,
    split_timestamp: str | None,
) -> dict[str, Any]:
    """Build a server-owned running manifest; no client provenance is accepted."""
    run_uuid = str(run_id)
    market = strategy_snapshot["market"]
    execution = effective_execution_inputs(
        strategy_snapshot=strategy_snapshot,
        cost_model=cost_model,
        initial_balance=initial_balance,
        point_size=point_size,
        split_timestamp=split_timestamp,
    )
    manifest = build_manifest(
        run_id=run_uuid,
        created_at=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        strategy_snapshot=copy.deepcopy(strategy_snapshot),
        strategy_snapshot_ref=f"strategy-snapshot:{run_uuid}",
        dataset_metadata={
            "dataset_id": f"dataset:{run_uuid}",
            "source_kind": "api_payload",
            "provider": None,
            "source_name": None,
            "source_revision": None,
            "source_artifact_sha256": None,
            "symbol": market["symbol"],
            "timeframe": market["timeframe"],
            "timestamp_policy": "offset-aware ISO-8601 normalized to UTC",
            "bar_order_policy": "oldest-to-newest",
            "closed_bar_policy": "completed bars only",
            "price_basis": "broker_default",
            "calendar_timezone": None,
            "session_calendar_id": None,
        },
        bars=normalized_bars,
        dataset_snapshot_ref=f"dataset-snapshot:{run_uuid}",
        engine={
            "engine_name": ENGINE_NAME,
            "engine_version": ENGINE_VERSION,
            "engine_source_commit": None,
            "engine_tree_sha256": None,
            "application_build_digest": None,
            "adapter_version": ADAPTER_VERSION,
        },
        runtime={
            "python_version": platform.python_version(),
            "implementation": platform.python_implementation(),
            "platform_system": platform.system(),
            "platform_release": platform.release(),
            "machine_architecture": platform.machine(),
            "dependency_lock_sha256": None,
            "dependency_lock_ref": None,
            "container_image_digest": None,
            "locale": "C.UTF-8",
            "timezone": "UTC",
            "randomness_policy": "not_used",
        },
        execution=execution,
        validation={
            "strategy_validator_version": "1.0.0",
            "market_data_validator_version": "1.0.0",
            "strategy_valid": True,
            "bars_valid": True,
            "warnings": [],
        },
    )
    manifest["strategy"]["strategy_record_id"] = str(strategy_record_id)
    return manifest


def finalize_backtest_manifest(
    manifest: dict[str, Any], *, report: dict[str, Any] | None, succeeded: bool
) -> dict[str, Any]:
    """Finalize exactly once, hashing only the server-produced canonical report."""
    result_digest = canonical_sha256(report) if succeeded and report is not None else None
    return finalize_manifest(
        manifest,
        execution_state="succeeded" if succeeded else "failed",
        result_digest=result_digest,
    )
