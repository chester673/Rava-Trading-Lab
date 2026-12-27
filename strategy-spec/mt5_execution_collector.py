"""Fail-closed adapter for MT5 XAUUSD demo execution fills.

This module accepts already-captured MT5 deal events. It does not connect to
MT5, send orders, inspect credentials, or persist account identifiers.
"""
from __future__ import annotations

from typing import Any, Mapping
import math

from execution_research import (
    ExecutionResearchError,
    normalize_execution_observation,
)


def _required_id(value: Any, field: str) -> str:
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        raise ExecutionResearchError(f"{field} must be a non-empty string or integer")
    result = str(value).strip()
    if not result:
        raise ExecutionResearchError(f"{field} must be a non-empty string or integer")
    return result


def _positive_price(value: Any, field: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ExecutionResearchError(f"{field} must be numeric")
    result = float(value)
    if result <= 0 or result != result or result in (float("inf"), float("-inf")):
        raise ExecutionResearchError(f"{field} must be a finite positive number")
    return result


MT5_REQUEST_CSV_FIELDS = (
    "request_time_utc", "broker", "account_type", "account_mode", "symbol",
    "side", "role", "bid", "ask", "volume_lots", "pip_size", "order_id",
    "session", "volatility_regime",
)

MT5_FILL_CSV_FIELDS = (
    "timestamp", "broker", "account_type", "account_mode", "symbol",
    "session", "side", "execution_type", "bid", "ask", "reference_price",
    "fill_price", "spread_price", "volume_lots", "pip_size",
    "volatility_regime", "deal_id", "order_id", "order_role",
    "request_time_utc", "deal_time_msc",
)


def _csv_text(row: Mapping[str, Any], field: str) -> str:
    value = row.get(field)
    if not isinstance(value, str) or not value.strip():
        raise ExecutionResearchError(f"{field} must be a non-empty CSV field")
    return value.strip()


def _csv_float(row: Mapping[str, Any], field: str) -> float:
    raw = _csv_text(row, field)
    try:
        value = float(raw)
    except ValueError as exc:
        raise ExecutionResearchError(f"{field} must be a numeric CSV value") from exc
    if not math.isfinite(value):
        raise ExecutionResearchError(f"{field} must be a finite CSV number")
    return value


def normalize_mt5_demo_csv_row(row: Mapping[str, Any]) -> dict[str, Any]:
    """Normalize one DictReader row from the EA fills CSV.

    The row must contain the complete EA fill schema. Numeric CSV strings are
    parsed explicitly, and the redundant reference/spread columns are checked
    against Bid/Ask so a malformed or mismatched export fails closed.
    """
    if not isinstance(row, Mapping):
        raise ExecutionResearchError("MT5 fill CSV row must be an object")

    missing = [field for field in MT5_FILL_CSV_FIELDS if field not in row]
    if missing:
        raise ExecutionResearchError(
            "missing required CSV field(s): " + ", ".join(missing)
        )

    role = _csv_text(row, "order_role")
    request_time = _csv_text(row, "request_time_utc")
    deal_time_msc_raw = _csv_text(row, "deal_time_msc")
    try:
        deal_time_msc = int(deal_time_msc_raw, 10)
    except ValueError as exc:
        raise ExecutionResearchError("deal_time_msc must be an integer CSV value") from exc
    if deal_time_msc < 0:
        raise ExecutionResearchError("deal_time_msc must be non-negative")

    event = {
        "timestamp": _csv_text(row, "timestamp"),
        "broker": _csv_text(row, "broker"),
        "account_type": _csv_text(row, "account_type"),
        "account_mode": _csv_text(row, "account_mode"),
        "symbol": _csv_text(row, "symbol"),
        "session": _csv_text(row, "session"),
        "side": _csv_text(row, "side"),
        "execution_type": _csv_text(row, "execution_type"),
        "bid": _csv_float(row, "bid"),
        "ask": _csv_float(row, "ask"),
        "fill_price": _csv_float(row, "fill_price"),
        "volume_lots": _csv_float(row, "volume_lots"),
        "pip_size": _csv_float(row, "pip_size"),
        "volatility_regime": _csv_text(row, "volatility_regime"),
        "deal_id": _csv_text(row, "deal_id"),
        "order_id": _csv_text(row, "order_id"),
    }

    normalized = normalize_mt5_demo_fill(event)
    exported_reference = _csv_float(row, "reference_price")
    exported_spread = _csv_float(row, "spread_price")
    if not math.isclose(
        exported_reference, normalized["reference_price"],
        rel_tol=1e-12, abs_tol=1e-9,
    ):
        raise ExecutionResearchError(
            "reference_price does not match the executable-side Bid/Ask quote"
        )
    if not math.isclose(
        exported_spread, normalized["spread_price"],
        rel_tol=1e-12, abs_tol=1e-9,
    ):
        raise ExecutionResearchError("spread_price does not match ask minus bid")

    # The role, request timestamp and deal timestamp are required CSV metadata,
    # but intentionally are not added to the execution-research observation.
    _ = role, request_time, deal_time_msc
    return normalized


def normalize_mt5_demo_fill(event: Mapping[str, Any]) -> dict[str, Any]:
    """Convert one MT5 deal/fill event into the execution research contract.

    The executable-side reference is the submission Ask for buys and Bid for
    sells. Spread is recorded separately. Each partial deal must be supplied
    as a separate event with its own deal_id and actual fill volume.

    Only allow-listed research metadata is returned; account numbers,
    passwords, tokens, server login details and arbitrary input fields are
    never copied into the normalized record.
    """
    if not isinstance(event, Mapping):
        raise ExecutionResearchError("MT5 fill event must be an object")

    account_mode = event.get("account_mode")
    if not isinstance(account_mode, str) or account_mode.strip().lower() != "demo":
        raise ExecutionResearchError("MT5 collector accepts demo accounts only")

    symbol = event.get("symbol")
    if not isinstance(symbol, str) or symbol.strip() != "XAUUSD":
        raise ExecutionResearchError("MT5 collector accepts the exact XAUUSD symbol only")

    side = event.get("side")
    if not isinstance(side, str) or side.strip().lower() not in ("buy", "sell"):
        raise ExecutionResearchError("side must be buy or sell")
    side = side.strip().lower()

    bid = _positive_price(event.get("bid"), "bid")
    ask = _positive_price(event.get("ask"), "ask")
    if ask < bid:
        raise ExecutionResearchError("ask must be greater than or equal to bid")

    reference_price = ask if side == "buy" else bid
    spread_price = ask - bid

    observation = normalize_execution_observation({
        "broker": event.get("broker"),
        "account_type": event.get("account_type"),
        "symbol": "XAUUSD",
        "session": event.get("session"),
        "side": side,
        "execution_type": event.get("execution_type"),
        "timestamp": event.get("timestamp"),
        "reference_price": reference_price,
        "fill_price": event.get("fill_price"),
        "spread_price": spread_price,
        "volume_lots": event.get("volume_lots"),
        "pip_size": event.get("pip_size"),
        "volatility_regime": event.get("volatility_regime", "unspecified"),
    })

    observation.update({
        "account_mode": "demo",
        "source_deal_id": _required_id(event.get("deal_id"), "deal_id"),
        "source_order_id": _required_id(event.get("order_id"), "order_id"),
    })
    return observation
