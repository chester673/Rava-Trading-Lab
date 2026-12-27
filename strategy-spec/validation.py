"""Chronological in-sample / out-of-sample backtest orchestration."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Mapping, Sequence

from backtest_costs import BacktestCostModel
from backtest_engine import BacktestEngineError, run_backtest
from market_data import MarketDataError, validate_completed_bars


def _utc_timestamp(value: str, field: str) -> datetime:
    if not isinstance(value, str):
        raise BacktestEngineError(f"{field} must be an ISO-8601 string")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise BacktestEngineError(f"{field} must be a valid ISO-8601 timestamp") from exc
    if parsed.tzinfo is None:
        raise BacktestEngineError(f"{field} must include a timezone offset")
    return parsed.astimezone(timezone.utc)


def run_out_of_sample_validation(
    strategy: Mapping[str, Any],
    bars: Sequence[Mapping[str, Any]],
    *,
    split_timestamp: str,
    initial_balance: float,
    cost_model: BacktestCostModel,
    point_size: float | None = None,
) -> dict[str, Any]:
    """Run isolated IS and OOS reports around an exact UTC split boundary.

    The IS segment contains bars strictly before split_timestamp. The OOS
    segment contains bars at/after the split. For OOS, the full chronological
    history is supplied to the engine as indicator warm-up/context, but
    trade_start_time prevents any pre-split signal or position from trading.
    Both segments start with the same initial balance; OOS is not compounded
    from IS performance.
    """
    try:
        normalized = validate_completed_bars(
            bars, strategy["market"]["symbol"], strategy["market"]["timeframe"]
        )
    except (MarketDataError, KeyError, TypeError, ValueError) as exc:
        raise BacktestEngineError(f"invalid historical bars: {exc}") from exc

    split = _utc_timestamp(split_timestamp, "split_timestamp")
    normalized_times = [
        _utc_timestamp(item["timestamp"], "bar timestamp") for item in normalized
    ]
    split_indices = [i for i, value in enumerate(normalized_times) if value == split]
    if len(split_indices) != 1:
        raise BacktestEngineError("split_timestamp must match exactly one historical bar")
    split_index = split_indices[0]
    in_sample_bars = normalized[:split_index]
    out_sample_bars = normalized[split_index:]
    if len(in_sample_bars) < 2:
        raise BacktestEngineError("in-sample segment must contain at least two completed bars")
    if len(out_sample_bars) < 2:
        raise BacktestEngineError("out-of-sample segment must contain at least two completed bars")

    in_sample = run_backtest(
        strategy,
        in_sample_bars,
        initial_balance=initial_balance,
        cost_model=cost_model,
        point_size=point_size,
    )
    out_sample = run_backtest(
        strategy,
        normalized,
        initial_balance=initial_balance,
        cost_model=cost_model,
        point_size=point_size,
        trade_start_time=split_timestamp,
    )

    def report(result: Any, count: int) -> dict[str, Any]:
        return {
            "bar_count": count,
            "initial_balance": result.initial_balance,
            "final_balance": result.final_balance,
            "metrics": result.metrics,
            "trade_count": len(result.trades),
            "trades": result.trades,
            "equity_curve": result.equity_curve,
        }

    return {
        "split_timestamp": split_timestamp,
        "split_policy": "IS: timestamp < split; OOS: timestamp >= split",
        "oos_warmup_policy": "pre-split bars are indicator and previous-bar context only; trading is gated until split",
        "capital_policy": "IS and OOS are independent runs with the same initial balance",
        "in_sample": report(in_sample, len(in_sample_bars)),
        "out_of_sample": report(out_sample, len(out_sample_bars)),
    }
