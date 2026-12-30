"""Validation boundary for chronological, completed OHLCV market bars.

This module is pure: it validates supplied data and never fetches or mutates it.
"""
from __future__ import annotations

MARKET_DATA_VALIDATOR_VERSION = "1.0.0"

import math
from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import Any


class MarketDataError(ValueError):
    """Raised when a market-data batch violates its runtime contract."""


def _timestamp(value: Any, index: int) -> datetime:
    if not isinstance(value, str) or not value:
        raise MarketDataError(f"bar {index} timestamp must be an ISO-8601 string")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise MarketDataError(f"bar {index} timestamp is invalid") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise MarketDataError(f"bar {index} timestamp must include a timezone")
    return parsed


def _finite_price(bar: Mapping[str, Any], field: str, index: int) -> float:
    value = bar.get(field)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise MarketDataError(f"bar {index} {field} must be numeric and finite")
    number = float(value)
    if not math.isfinite(number) or number <= 0.0:
        raise MarketDataError(f"bar {index} {field} must be positive and finite")
    return number


def validate_completed_bars(
    bars: Sequence[Mapping[str, Any]],
    expected_symbol: str,
    expected_timeframe: str,
) -> list[dict[str, Any]]:
    """Return shallow copies after validating an oldest-to-newest closed-bar batch.

    At least two bars are required because cross expressions need a previous
    and a current completed bar. Timestamps must be timezone-aware and strictly
    increasing. The input sequence and its mappings are never modified.
    """
    if not isinstance(bars, Sequence) or isinstance(bars, (str, bytes)):
        raise MarketDataError("bars must be a sequence")
    if len(bars) < 2:
        raise MarketDataError("at least two completed bars are required")
    if not isinstance(expected_symbol, str) or not expected_symbol:
        raise MarketDataError("expected symbol must be non-empty")
    if not isinstance(expected_timeframe, str) or not expected_timeframe:
        raise MarketDataError("expected timeframe must be non-empty")

    validated: list[dict[str, Any]] = []
    previous_time: datetime | None = None

    for index, source in enumerate(bars):
        if not isinstance(source, Mapping):
            raise MarketDataError(f"bar {index} must be an object")
        bar = dict(source)
        if bar.get("symbol") != expected_symbol:
            raise MarketDataError(f"bar {index} symbol does not match strategy market")
        if bar.get("timeframe") != expected_timeframe:
            raise MarketDataError(f"bar {index} timeframe does not match strategy market")
        if bar.get("is_closed") is not True:
            raise MarketDataError(f"bar {index} must be marked completed (is_closed=true)")

        timestamp = _timestamp(bar.get("timestamp"), index)
        if previous_time is not None and timestamp <= previous_time:
            raise MarketDataError("bar timestamps must be strictly increasing")
        previous_time = timestamp

        prices = {
            field: _finite_price(bar, field, index)
            for field in ("open", "high", "low", "close")
        }
        if (
            prices["high"] < prices["low"]
            or prices["high"] < max(prices["open"], prices["close"])
            or prices["low"] > min(prices["open"], prices["close"])
        ):
            raise MarketDataError(f"bar {index} OHLC values are inconsistent")

        if "volume" in bar:
            volume = bar["volume"]
            if (
                isinstance(volume, bool)
                or not isinstance(volume, (int, float))
                or not math.isfinite(float(volume))
                or volume < 0
            ):
                raise MarketDataError(f"bar {index} volume must be finite and non-negative")

        has_bid, has_ask = "bid" in bar, "ask" in bar
        if has_bid != has_ask:
            raise MarketDataError(f"bar {index} bid and ask must be supplied together")
        if has_bid:
            bid = _finite_price(bar, "bid", index)
            ask = _finite_price(bar, "ask", index)
            if bid > ask:
                raise MarketDataError(f"bar {index} bid cannot exceed ask")

        validated.append(bar)

    return validated
