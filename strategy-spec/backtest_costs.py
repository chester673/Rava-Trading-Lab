"""Explicit broker cost assumptions and conservative position sizing.

All monetary conversion inputs are supplied by the caller. This module does
not infer contract specifications, fetch broker metadata, or place orders.
"""
from __future__ import annotations

import math
from dataclasses import dataclass


class BacktestCostError(ValueError):
    """Raised when broker cost assumptions or sizing inputs are invalid."""


def _finite_number(value: object, field: str, *, minimum: float = 0.0, strict: bool = False) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise BacktestCostError(f"{field} must be numeric")
    number = float(value)
    if not math.isfinite(number):
        raise BacktestCostError(f"{field} must be finite")
    if (number <= minimum) if strict else (number < minimum):
        comparator = "greater than" if strict else "at least"
        raise BacktestCostError(f"{field} must be {comparator} {minimum}")
    return number


@dataclass(frozen=True)
class BacktestCostModel:
    """Broker-specific costs and contract conversion supplied by the user.

    Price units are the same units as OHLC prices. Commission is charged per
    lot per side in account currency. price_value_per_unit_per_lot converts a
    one-unit price move for one lot into account currency.
    """

    spread_price: float
    slippage_price_per_side: float
    commission_per_lot_per_side: float
    price_value_per_unit_per_lot: float
    minimum_lot: float
    lot_step: float
    maximum_lot: float
    # When both directional values are supplied they override the legacy
    # symmetric slippage value; otherwise the legacy value applies to both.
    buy_slippage_price_per_side: float | None = None
    sell_slippage_price_per_side: float | None = None

    def __post_init__(self) -> None:
        _finite_number(self.spread_price, "spread_price")
        _finite_number(self.slippage_price_per_side, "slippage_price_per_side")
        _finite_number(self.commission_per_lot_per_side, "commission_per_lot_per_side")
        _finite_number(
            self.price_value_per_unit_per_lot,
            "price_value_per_unit_per_lot",
            strict=True,
        )
        _finite_number(self.minimum_lot, "minimum_lot", strict=True)
        _finite_number(self.lot_step, "lot_step", strict=True)
        _finite_number(self.maximum_lot, "maximum_lot", strict=True)
        if self.maximum_lot < self.minimum_lot:
            raise BacktestCostError("maximum_lot must be at least minimum_lot")
        if (self.buy_slippage_price_per_side is None) != (
            self.sell_slippage_price_per_side is None
        ):
            raise BacktestCostError(
                "buy and sell slippage must be supplied together"
            )
        if self.buy_slippage_price_per_side is not None:
            _finite_number(
                self.buy_slippage_price_per_side,
                "buy_slippage_price_per_side",
            )
            _finite_number(
                self.sell_slippage_price_per_side,
                "sell_slippage_price_per_side",
            )

    def slippage_for_side(self, side: str) -> float:
        """Return the explicit adverse slippage for an executed buy or sell."""
        if (self.buy_slippage_price_per_side is None) != (
            self.sell_slippage_price_per_side is None
        ):
            raise BacktestCostError(
                "buy and sell slippage must be supplied together"
            )
        if side not in ("buy", "sell"):
            raise BacktestCostError("side must be buy or sell")
        if self.buy_slippage_price_per_side is None:
            return float(self.slippage_price_per_side)
        if side == "buy":
            return float(self.buy_slippage_price_per_side)
        return float(self.sell_slippage_price_per_side)


def estimate_round_trip_cost_per_lot(model: BacktestCostModel) -> float:
    """Estimate spread + two-sided slippage + two-sided commission per lot."""
    if not isinstance(model, BacktestCostModel):
        raise BacktestCostError("model must be a BacktestCostModel")
    price_cost = (
        model.spread_price
        + model.slippage_for_side("buy")
        + model.slippage_for_side("sell")
    ) * model.price_value_per_unit_per_lot
    commission = 2.0 * model.commission_per_lot_per_side
    total = price_cost + commission
    if not math.isfinite(total) or total < 0:
        raise BacktestCostError("estimated round-trip cost is invalid")
    return total


def _floor_to_step(value: float, step: float) -> float:
    # Small tolerance prevents binary representation noise from flooring an
    # exact step (for example 0.3 / 0.1) one increment too low.
    units = math.floor(value / step + 1e-10)
    return round(units * step, 10)


def calculate_position_size(
    *,
    balance: float,
    risk_percent: float | None,
    stop_distance: float,
    model: BacktestCostModel,
    fixed_lot: float | None = None,
) -> float:
    """Return a lot size rounded down to broker step, never rounded up.

    Exactly one sizing mode is selected: risk_percent or fixed_lot. Risk sizing
    includes estimated round-trip costs in the per-lot risk budget. The maximum
    lot cap is applied after sizing. A result below minimum_lot is rejected.
    """
    balance_value = _finite_number(balance, "balance", strict=True)
    stop_value = _finite_number(stop_distance, "stop_distance", strict=True)
    if not isinstance(model, BacktestCostModel):
        raise BacktestCostError("model must be a BacktestCostModel")

    if (risk_percent is None) == (fixed_lot is None):
        raise BacktestCostError("provide exactly one of risk_percent or fixed_lot")

    if fixed_lot is not None:
        raw_lot = _finite_number(fixed_lot, "fixed_lot", strict=True)
    else:
        risk_value = _finite_number(risk_percent, "risk_percent", strict=True)
        if risk_value > 100.0:
            raise BacktestCostError("risk_percent cannot exceed 100")
        risk_budget = balance_value * risk_value / 100.0
        per_lot_risk = (
            stop_value * model.price_value_per_unit_per_lot
            + estimate_round_trip_cost_per_lot(model)
        )
        if not math.isfinite(per_lot_risk) or per_lot_risk <= 0.0:
            raise BacktestCostError("per-lot risk must be positive and finite")
        raw_lot = risk_budget / per_lot_risk

    bounded = min(raw_lot, model.maximum_lot)
    sized = _floor_to_step(bounded, model.lot_step)
    if sized < model.minimum_lot:
        raise BacktestCostError(
            "calculated position size is below broker minimum_lot; refusing to round up"
        )
    return sized
