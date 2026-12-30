"""Deterministic, single-position OHLC backtest simulator.

Signals are evaluated only on completed bars and market entries/exits are
executed at the following bar's open. OHLC prices are treated as mid prices;
spread and adverse slippage are applied to fills exactly once.
"""
from __future__ import annotations

BACKTEST_ENGINE_VERSION = "1.0.0"

import math
from datetime import datetime, timezone
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

from backtest_costs import (
    BacktestCostError,
    BacktestCostModel,
    calculate_position_size,
)
from evaluator import (
    EvalStatus,
    EvaluationContext,
    ExpressionEvaluationError,
    evaluate_expression,
)
from indicator_engine import compute_indicator_series
from market_data import MarketDataError, validate_completed_bars
from validate import validate_strategy


class BacktestEngineError(ValueError):
    """Raised when a strategy or simulation input is not safely supported."""


@dataclass(frozen=True)
class BacktestResult:
    initial_balance: float
    final_balance: float
    trades: list[dict[str, Any]]
    equity_curve: list[dict[str, Any]]
    metrics: dict[str, float | int | None]


@dataclass
class _Position:
    direction: str
    entry_signal_time: str
    entry_time: str
    entry_mid_price: float
    entry_price: float
    initial_lots: float
    remaining_lots: float
    stop_price: float
    stop_price_initial: float
    initial_risk_distance: float
    entry_commission: float
    gross_profit: float
    exit_commission: float
    partial_exits: list[dict[str, Any]]
    completed_stages: set[int]
    targets: list[tuple[int, float, float, str | None]]
    last_target_price: float | None = None


def _number(value: Any, label: str, *, positive: bool = False) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise BacktestEngineError(f"{label} must be numeric")
    result = float(value)
    if not math.isfinite(result) or (positive and result <= 0):
        raise BacktestEngineError(f"{label} must be finite" + (" and positive" if positive else ""))
    return result


def _fill_price(mid: float, direction: str, *, entry: bool, costs: BacktestCostModel) -> float:
    half_spread = costs.spread_price / 2.0
    # Long entry / short exit are buys; short entry / long exit are sells.
    side = (
        "buy" if direction == "long" else "sell"
    ) if entry else (
        "sell" if direction == "long" else "buy"
    )
    slippage = costs.slippage_for_side(side)
    return (
        mid + half_spread + slippage
        if side == "buy"
        else mid - half_spread - slippage
    )


def _rule_value(rule: Any, context: EvaluationContext) -> bool | None:
    if rule is None:
        return None
    try:
        result = evaluate_expression(rule, context)
    except ExpressionEvaluationError as exc:
        raise BacktestEngineError(f"invalid strategy expression: {exc}") from exc
    if result.status is EvalStatus.UNAVAILABLE:
        return None
    if not isinstance(result.value, bool):
        raise BacktestEngineError("entry and exit rules must evaluate to boolean values")
    return result.value


def _atr_value(strategy: Mapping[str, Any], snapshots: Sequence[Mapping[str, Any]], index: int) -> float:
    stop = strategy["risk"]["stop_loss"]
    indicator_id = stop.get("indicator_id")
    value = snapshots[index].get(indicator_id, {}).get("value")
    if value is None:
        raise BacktestEngineError("ATR stop requires an available ATR value on the signal bar")
    return _number(value, "ATR value", positive=True)


def _stop_level(
    strategy: Mapping[str, Any],
    bars: Sequence[Mapping[str, Any]],
    snapshots: Sequence[Mapping[str, Any]],
    signal_index: int,
    direction: str,
    entry_price: float,
    point_size: float | None,
) -> tuple[float, float, float]:
    stop = strategy["risk"]["stop_loss"]
    method = stop["method"]
    if method == "fixed_distance":
        distance = float(stop["distance"])
        if stop.get("unit", "price") == "points":
            if point_size is None:
                raise BacktestEngineError("point_size is required for fixed_distance unit=points")
            distance *= _number(point_size, "point_size", positive=True)
        level = entry_price - distance if direction == "long" else entry_price + distance
    elif method == "atr_multiple":
        distance = _atr_value(strategy, snapshots, signal_index) * float(stop["multiplier"])
        level = entry_price - distance if direction == "long" else entry_price + distance
    elif method == "swing_structure":
        lookback = int(stop["lookback"])
        window = bars[max(0, signal_index - lookback + 1):signal_index + 1]
        buffer = float(stop.get("buffer_points", 0.0))
        if buffer:
            if point_size is None:
                raise BacktestEngineError("point_size is required for swing_structure buffer_points")
            buffer *= _number(point_size, "point_size", positive=True)
        if direction == "long":
            level = min(float(item["low"]) for item in window) - buffer
            distance = entry_price - level
        else:
            level = max(float(item["high"]) for item in window) + buffer
            distance = level - entry_price
    else:
        raise BacktestEngineError(f"unsupported stop-loss method: {method}")
    if not math.isfinite(distance) or distance <= 0 or level <= 0:
        raise BacktestEngineError("stop-loss level must be positive and on the loss side of entry")
    return level, distance, (
        _atr_value(strategy, snapshots, signal_index)
        if any(stage["target"]["unit"] == "atr_multiple" for stage in strategy["partial_exits"])
        else 0.0
    )


def _target_levels(
    strategy: Mapping[str, Any],
    direction: str,
    entry_price: float,
    risk_distance: float,
    atr_value: float,
) -> list[tuple[int, float, float, str | None]]:
    targets = []
    for stage in strategy["partial_exits"]:
        target = stage["target"]
        distance = (
            risk_distance * float(target["value"])
            if target["unit"] == "r_multiple"
            else atr_value * float(target["value"])
        )
        if distance <= 0 or not math.isfinite(distance):
            raise BacktestEngineError("partial-exit target distance must be positive")
        price = entry_price + distance if direction == "long" else entry_price - distance
        if price <= 0:
            raise BacktestEngineError("partial-exit target price must be positive")
        targets.append((int(stage["stage"]), price, float(stage["close_percent"]), stage.get("move_stop_to")))
    return targets


def _close_quantity(position: _Position, stage: int, close_percent: float, lot_step: float) -> float:
    if stage == 4:
        return position.remaining_lots
    raw = position.initial_lots * close_percent / 100.0
    quantity = math.floor(raw / lot_step + 1e-10) * lot_step
    return min(position.remaining_lots, round(quantity, 10))


def _metrics(initial: float, final: float, trades: list[dict[str, Any]], equity: list[dict[str, Any]]) -> dict[str, Any]:
    profits = [float(item["net_profit"]) for item in trades]
    winners = [value for value in profits if value > 0]
    losers = [value for value in profits if value < 0]
    peak = initial
    max_drawdown = 0.0
    for point in equity:
        value = float(point["equity"])
        peak = max(peak, value)
        if peak > 0:
            max_drawdown = max(max_drawdown, (peak - value) / peak * 100.0)
    gross_win = sum(winners)
    gross_loss = abs(sum(losers))
    return {
        "net_profit": final - initial,
        "return_percent": (final - initial) / initial * 100.0,
        "maximum_drawdown_percent": max_drawdown,
        "profit_factor": gross_win / gross_loss if gross_loss else None,
        "win_rate_percent": len(winners) / len(profits) * 100.0 if profits else 0.0,
        "expectancy_per_trade": sum(profits) / len(profits) if profits else 0.0,
        "average_r": (
            sum(float(item["net_profit"]) / float(item["initial_risk_money"]) for item in trades)
            / len(trades)
            if trades else 0.0
        ),
        "trade_count": len(trades),
    }


def run_backtest(
    strategy: Mapping[str, Any],
    bars: Sequence[Mapping[str, Any]],
    *,
    initial_balance: float,
    cost_model: BacktestCostModel,
    point_size: float | None = None,
    trade_start_time: str | None = None,
) -> BacktestResult:
    """Run a deterministic single-position backtest on completed OHLC bars.

    Signals on bar i close are executed at bar i+1 open. If stop and one or
    more targets are touched within the same OHLC bar, stop-loss wins and
    closes the full remaining size. An open trade is liquidated at final close.
    """
    balance = _number(initial_balance, "initial_balance", positive=True)
    if not isinstance(cost_model, BacktestCostModel):
        raise BacktestEngineError("cost_model must be a BacktestCostModel")
    if not isinstance(strategy, Mapping):
        raise BacktestEngineError("strategy must be an object")
    errors = validate_strategy(strategy)
    if errors:
        raise BacktestEngineError("invalid strategy: " + "; ".join(errors))
    if strategy.get("session_filters"):
        raise BacktestEngineError("session filters are not supported yet; refusing to ignore them")
    if strategy["market"].get("price_basis", "broker_default") not in ("mid", "broker_default"):
        raise BacktestEngineError("v1 OHLC simulator requires mid or broker_default price_basis")
    if strategy["risk"].get("max_open_positions", 1) != 1:
        raise BacktestEngineError("Backtest Engine v1 supports exactly one open position")
    if any("bid" in item or "ask" in item for item in bars):
        raise BacktestEngineError("v1 requires mid-price OHLC bars; bid/ask quote fields are not consumed")
    for stage in strategy["partial_exits"]:
        if stage.get("move_stop_to") == "trailing":
            raise BacktestEngineError("trailing stop semantics are not defined in Backtest Engine v1")
    if any(stage["target"]["unit"] == "atr_multiple" for stage in strategy["partial_exits"]):
        if strategy["risk"]["stop_loss"]["method"] != "atr_multiple":
            raise BacktestEngineError(
                "ATR-multiple targets require an ATR stop-loss definition to identify the ATR series"
            )
    take_profit = strategy.get("take_profit")
    if take_profit:
        final_stage = strategy["partial_exits"][-1]["target"]
        if not (
            take_profit.get("method") == "risk_multiple"
            and final_stage["unit"] == "r_multiple"
            and math.isclose(float(take_profit["value"]), float(final_stage["value"]))
        ):
            raise BacktestEngineError(
                "v1 supports take_profit only when it matches the fourth R-multiple partial target"
            )

    market = strategy["market"]
    try:
        completed = validate_completed_bars(bars, market["symbol"], market["timeframe"])
        snapshots = compute_indicator_series(strategy.get("indicators", []), completed)
    except (MarketDataError, ValueError, TypeError) as exc:
        raise BacktestEngineError(str(exc)) from exc
    start_dt = None
    if trade_start_time is not None:
        try:
            start_dt = datetime.fromisoformat(trade_start_time.replace("Z", "+00:00"))
            if start_dt.tzinfo is None:
                raise ValueError("timezone offset is required")
            start_dt = start_dt.astimezone(timezone.utc)
        except (TypeError, ValueError) as exc:
            raise BacktestEngineError("trade_start_time must be an offset-aware ISO-8601 timestamp") from exc

    trades: list[dict[str, Any]] = []
    equity_curve: list[dict[str, Any]] = []
    position: _Position | None = None
    pending: dict[str, Any] | None = None
    day_key: str | None = None
    day_start_balance = balance
    commission = cost_model.commission_per_lot_per_side
    value_per_unit = cost_model.price_value_per_unit_per_lot
    entry_rules = strategy["entry_rules"]
    exit_rules = strategy.get("exit_rules", {})
    preferences = strategy.get("execution_preferences", {})
    risk = strategy["risk"]

    def close_part(quantity: float, mid_price: float, timestamp: str, reason: str, stage: int | None = None) -> None:
        nonlocal balance, position
        if position is None or quantity <= 0:
            return
        quantity = min(quantity, position.remaining_lots)
        fill = _fill_price(mid_price, position.direction, entry=False, costs=cost_model)
        direction_sign = 1.0 if position.direction == "long" else -1.0
        gross = direction_sign * (fill - position.entry_price) * quantity * value_per_unit
        exit_fee = quantity * commission
        balance += gross - exit_fee
        position.gross_profit += gross
        position.exit_commission += exit_fee
        position.remaining_lots = round(position.remaining_lots - quantity, 10)
        if stage is not None:
            position.partial_exits.append({
                "stage": stage, "lots": quantity, "mid_price": mid_price,
                "fill_price": fill, "timestamp": timestamp, "gross_profit": gross,
                "commission": exit_fee,
            })
        if position.remaining_lots <= 1e-9:
            trades.append({
                "direction": position.direction,
                "entry_signal_time": position.entry_signal_time,
                "entry_time": position.entry_time,
                "entry_mid_price": position.entry_mid_price,
                "entry_price": position.entry_price,
                "initial_lots": position.initial_lots,
                "remaining_lots": 0.0,
                "stop_price_initial": position.stop_price_initial,
                "partial_exits": list(position.partial_exits),
                "partial_exit_count": len(position.partial_exits),
                "exit_time": timestamp,
                "exit_price": fill,
                "exit_reason": reason,
                "gross_profit": position.gross_profit,
                "entry_commission": position.entry_commission,
                "exit_commission": position.exit_commission,
                "net_profit": position.gross_profit - position.entry_commission - position.exit_commission,
                "initial_risk_money": position.initial_risk_distance * position.initial_lots * value_per_unit,
            })
            position = None

    for index, bar in enumerate(completed):
        timestamp = bar["timestamp"]
        parsed_time = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
        eligible_for_trading = start_dt is None or parsed_time.astimezone(timezone.utc) >= start_dt
        current_day = parsed_time.astimezone(timezone.utc).date().isoformat()
        if current_day != day_key:
            day_key = current_day
            day_start_balance = balance
        if pending is not None:
            action = pending
            pending = None
            if action["direction"] in ("close_long", "close_short") and position is not None:
                close_part(position.remaining_lots, float(bar["open"]), timestamp, "strategy_exit")
            elif action["direction"] in ("long", "short") and position is None:
                direction = action["direction"]
                entry_mid = float(bar["open"])
                entry_fill = _fill_price(entry_mid, direction, entry=True, costs=cost_model)
                signal_index = int(action["signal_index"])
                stop_level, risk_distance, atr_value = _stop_level(
                    strategy, completed, snapshots, signal_index, direction, entry_fill, point_size
                )
                sizing = risk.get("sizing_method")
                effective_max_lot = min(
                    cost_model.maximum_lot,
                    float(risk.get("max_lot", cost_model.maximum_lot)),
                )
                try:
                    sizing_model = BacktestCostModel(
                        spread_price=cost_model.spread_price,
                        slippage_price_per_side=cost_model.slippage_price_per_side,
                        commission_per_lot_per_side=cost_model.commission_per_lot_per_side,
                        price_value_per_unit_per_lot=cost_model.price_value_per_unit_per_lot,
                        minimum_lot=cost_model.minimum_lot,
                        lot_step=cost_model.lot_step,
                        maximum_lot=effective_max_lot,
                        buy_slippage_price_per_side=cost_model.buy_slippage_price_per_side,
                        sell_slippage_price_per_side=cost_model.sell_slippage_price_per_side,
                    )
                    lots = calculate_position_size(
                        balance=balance,
                        risk_percent=float(risk["risk_percent"]) if sizing == "risk_percent" else None,
                        fixed_lot=float(risk["fixed_lot"]) if sizing == "fixed_lot" else None,
                        stop_distance=risk_distance,
                        model=sizing_model,
                    )
                except (BacktestCostError, KeyError, TypeError, ValueError) as exc:
                    raise BacktestEngineError(f"position sizing failed: {exc}") from exc
                entry_fee = lots * commission
                balance -= entry_fee
                position = _Position(
                    direction=direction,
                    entry_signal_time=action["signal_time"],
                    entry_time=timestamp,
                    entry_mid_price=entry_mid,
                    entry_price=entry_fill,
                    initial_lots=lots,
                    remaining_lots=lots,
                    stop_price=stop_level,
                    stop_price_initial=stop_level,
                    initial_risk_distance=risk_distance,
                    entry_commission=entry_fee,
                    gross_profit=0.0,
                    exit_commission=0.0,
                    partial_exits=[],
                    completed_stages=set(),
                    targets=_target_levels(strategy, direction, entry_fill, risk_distance, atr_value),
                )

        # Conservative OHLC ambiguity: if stop and any target are both touched,
        # close the entire remainder at stop before considering partial fills.
        if position is not None:
            stop_hit = (
                float(bar["low"]) <= position.stop_price
                if position.direction == "long"
                else float(bar["high"]) >= position.stop_price
            )
            hit_targets = [
                item for item in position.targets
                if item[0] not in position.completed_stages
                and (
                    float(bar["high"]) >= item[1]
                    if position.direction == "long"
                    else float(bar["low"]) <= item[1]
                )
            ]
            if stop_hit:
                stop_mid = (
                    min(float(bar["open"]), position.stop_price)
                    if position.direction == "long"
                    else max(float(bar["open"]), position.stop_price)
                )
                close_part(position.remaining_lots, stop_mid, timestamp, "stop_loss")
            elif hit_targets:
                hit_targets.sort(key=lambda item: item[1], reverse=position.direction == "short")
                for stage, target_price, close_percent, move_stop in hit_targets:
                    if position is None:
                        break
                    quantity = _close_quantity(position, stage, close_percent, cost_model.lot_step)
                    if quantity > 0:
                        close_part(quantity, target_price, timestamp, "partial_take_profit", stage)
                    if position is not None:
                        previous_target = position.last_target_price
                        position.completed_stages.add(stage)
                        position.last_target_price = target_price
                        if move_stop == "break_even":
                            position.stop_price = position.entry_price
                        elif move_stop == "previous_target":
                            position.stop_price = previous_target if previous_target is not None else position.entry_price

        # Mark-to-market equity uses the executable liquidation side and
        # estimates the closing commission; it does not alter realized balance.
        equity = balance
        if position is not None:
            liquidation = _fill_price(float(bar["close"]), position.direction, entry=False, costs=cost_model)
            sign = 1.0 if position.direction == "long" else -1.0
            unrealized = sign * (liquidation - position.entry_price) * position.remaining_lots * value_per_unit
            equity += unrealized - position.remaining_lots * commission
        if eligible_for_trading:
            equity_curve.append({"timestamp": timestamp, "balance": balance, "equity": equity})

        # A completed bar creates an action for the next bar only.
        if eligible_for_trading and index > 0 and index < len(completed) - 1:
            context = EvaluationContext(
                current_bar=completed[index],
                previous_bar=completed[index - 1],
                current_indicators=snapshots[index],
                previous_indicators=snapshots[index - 1],
            )
            if position is None:
                long_value = _rule_value(entry_rules.get("long"), context)
                short_value = _rule_value(entry_rules.get("short"), context)
                direction = None
                if long_value is True and short_value is False and preferences.get("allow_long", True) is True:
                    direction = "long"
                elif short_value is True and long_value is False and preferences.get("allow_short", True) is True:
                    direction = "short"
                daily_limit = risk.get("daily_risk_limit_percent")
                daily_loss_percent = (
                    max(0.0, (day_start_balance - balance) / day_start_balance * 100.0)
                    if day_start_balance > 0 else 0.0
                )
                daily_limit_reached = (
                    daily_limit is not None and daily_loss_percent >= float(daily_limit)
                )
                if direction and not daily_limit_reached:
                    pending = {"direction": direction, "signal_index": index, "signal_time": timestamp}
            else:
                rule = exit_rules.get("close_long" if position.direction == "long" else "close_short")
                if _rule_value(rule, context) is True:
                    pending = {"direction": "close_long" if position.direction == "long" else "close_short"}

    if position is not None:
        close_part(position.remaining_lots, float(completed[-1]["close"]), completed[-1]["timestamp"], "end_of_data")
        if equity_curve:
            equity_curve[-1] = {
                "timestamp": completed[-1]["timestamp"],
                "balance": balance,
                "equity": balance,
            }

    metrics = _metrics(float(initial_balance), balance, trades, equity_curve)
    return BacktestResult(
        initial_balance=float(initial_balance),
        final_balance=balance,
        trades=trades,
        equity_curve=equity_curve,
        metrics=metrics,
    )
