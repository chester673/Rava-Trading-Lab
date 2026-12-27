"""Pure integration of market data, indicators and AST rules into signals.

This module never submits orders, reads credentials, accesses a broker, or
consults the system clock. Callers must supply the signal generation timestamp.
"""
from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Mapping, Sequence

from evaluator import (
    EvalStatus,
    EvaluationContext,
    ExpressionEvaluationError,
    evaluate_expression,
)
from indicator_engine import compute_indicator_series
from market_data import MarketDataError, validate_completed_bars


class SignalEngineError(ValueError):
    """Raised when strategy inputs cannot safely produce a signal."""


_SIGNAL_NAMESPACE = uuid.UUID("ef0b4f8d-4c48-5b2a-9b6f-4f4cfc43c0d8")


def _aware_iso_timestamp(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value:
        raise SignalEngineError(f"{field} must be a timezone-aware ISO-8601 string")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise SignalEngineError(f"{field} must be a valid ISO-8601 timestamp") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise SignalEngineError(f"{field} must include a timezone")
    return value


def _rule_result(rule: Any, context: EvaluationContext):
    if rule is None:
        return None
    try:
        result = evaluate_expression(rule, context)
    except ExpressionEvaluationError as exc:
        raise SignalEngineError(f"invalid signal expression: {exc}") from exc
    if result.status is EvalStatus.AVAILABLE and not isinstance(result.value, bool):
        raise SignalEngineError("signal rules must evaluate to boolean values")
    return result


def _signal_id(
    strategy_id: str,
    strategy_version: int,
    symbol: str,
    timeframe: str,
    bar_time: str,
    direction: str,
) -> str:
    identity = "|".join((
        strategy_id, str(strategy_version), symbol, timeframe, bar_time, direction
    ))
    return str(uuid.uuid5(_SIGNAL_NAMESPACE, identity))


def generate_signal(
    strategy: Mapping[str, Any],
    bars: Sequence[Mapping[str, Any]],
    *,
    position_state: str = "flat",
    generated_at: str | None = None,
) -> dict[str, Any]:
    """Evaluate one strategy against the final two completed bars.

    position_state is one of flat, long or short. Flat evaluates entry rules;
    long evaluates only close_long; short evaluates only close_short. If either
    flat-state entry rule is unavailable, or both entry directions are true,
    the engine fails closed with direction=none.
    """
    if not isinstance(strategy, Mapping):
        raise SignalEngineError("strategy must be an object")
    if position_state not in ("flat", "long", "short"):
        raise SignalEngineError("position_state must be flat, long or short")
    if generated_at is None:
        raise SignalEngineError("generated_at must be supplied explicitly")
    generated_at = _aware_iso_timestamp(generated_at, "generated_at")

    identity = strategy.get("identity")
    market = strategy.get("market")
    entry_rules = strategy.get("entry_rules")
    if not isinstance(identity, Mapping) or not isinstance(market, Mapping):
        raise SignalEngineError("strategy identity and market objects are required")
    if not isinstance(entry_rules, Mapping):
        raise SignalEngineError("strategy entry_rules object is required")

    strategy_id = identity.get("id")
    strategy_version = identity.get("version")
    symbol = market.get("symbol")
    timeframe = market.get("timeframe")
    if not isinstance(strategy_id, str) or not strategy_id:
        raise SignalEngineError("strategy identity.id must be non-empty")
    if isinstance(strategy_version, bool) or not isinstance(strategy_version, int) or strategy_version < 1:
        raise SignalEngineError("strategy identity.version must be a positive integer")
    if not isinstance(symbol, str) or not symbol or not isinstance(timeframe, str) or not timeframe:
        raise SignalEngineError("strategy market symbol and timeframe are required")

    session_filters = strategy.get("session_filters", [])
    if session_filters:
        raise SignalEngineError("session filters are not yet supported by this signal pipeline")

    try:
        completed_bars = validate_completed_bars(bars, symbol, timeframe)
    except MarketDataError as exc:
        raise SignalEngineError(str(exc)) from exc

    definitions = strategy.get("indicators", [])
    if not isinstance(definitions, Sequence) or isinstance(definitions, (str, bytes)):
        raise SignalEngineError("strategy indicators must be an array")
    try:
        indicator_series = compute_indicator_series(definitions, completed_bars)
    except (ValueError, TypeError) as exc:
        raise SignalEngineError(f"indicator calculation failed: {exc}") from exc

    context = EvaluationContext(
        current_bar=completed_bars[-1],
        previous_bar=completed_bars[-2],
        current_indicators=indicator_series[-1],
        previous_indicators=indicator_series[-2],
    )

    preferences = strategy.get("execution_preferences", {})
    if not isinstance(preferences, Mapping):
        raise SignalEngineError("execution_preferences must be an object")

    direction = "none"
    reason = "no rule produced an actionable signal"

    if position_state == "flat":
        long_result = _rule_result(entry_rules.get("long"), context)
        short_result = _rule_result(entry_rules.get("short"), context)
        if (
            long_result is not None
            and short_result is not None
            and long_result.status is EvalStatus.AVAILABLE
            and short_result.status is EvalStatus.AVAILABLE
        ):
            long_true = long_result.value is True and preferences.get("allow_long", True) is True
            short_true = short_result.value is True and preferences.get("allow_short", True) is True
            if long_true and short_true:
                reason = "conflict: long and short entry rules are both true"
            elif long_true:
                direction, reason = "long", "long entry rule evaluated true"
            elif short_true:
                direction, reason = "short", "short entry rule evaluated true"
            elif long_result.value is True and preferences.get("allow_long", True) is not True:
                reason = "long entry is disabled by execution preferences"
            elif short_result.value is True and preferences.get("allow_short", True) is not True:
                reason = "short entry is disabled by execution preferences"
        else:
            reason = "entry rule inputs are unavailable; no signal emitted"
    elif position_state == "long":
        rule = strategy.get("exit_rules", {}).get("close_long") if isinstance(strategy.get("exit_rules", {}), Mapping) else None
        result = _rule_result(rule, context)
        if result is not None and result.status is EvalStatus.AVAILABLE and result.value is True:
            direction, reason = "close_long", "close_long exit rule evaluated true"
        elif result is None:
            reason = "no close_long exit rule is configured"
        else:
            reason = "close_long exit rule is false or unavailable"
    else:
        rule = strategy.get("exit_rules", {}).get("close_short") if isinstance(strategy.get("exit_rules", {}), Mapping) else None
        result = _rule_result(rule, context)
        if result is not None and result.status is EvalStatus.AVAILABLE and result.value is True:
            direction, reason = "close_short", "close_short exit rule evaluated true"
        elif result is None:
            reason = "no close_short exit rule is configured"
        else:
            reason = "close_short exit rule is false or unavailable"

    bar_time = completed_bars[-1]["timestamp"]
    signal = {
        "signal_id": _signal_id(strategy_id, strategy_version, symbol, timeframe, bar_time, direction),
        "strategy_id": strategy_id,
        "strategy_version": strategy_version,
        "schema_version": "1.0.0",
        "symbol": symbol,
        "timeframe": timeframe,
        "direction": direction,
        "bar_time": bar_time,
        "generated_at": generated_at,
        "reference_price": completed_bars[-1]["close"],
        "reason": reason,
    }
    return signal
