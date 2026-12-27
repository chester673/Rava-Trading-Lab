"""Fail-closed adapter for MT5 XAUUSD demo execution fills.

This module accepts already-captured MT5 deal events. It does not connect to
MT5, send orders, inspect credentials, or persist account identifiers.
"""
from __future__ import annotations

from typing import Any, Mapping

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
