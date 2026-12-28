# Backtest Broker Cost Model v1

## Purpose

This document defines the first independently testable backtesting primitive: explicit broker costs and conservative lot sizing. It does not define order execution or a complete backtest yet.

## Required broker inputs

All values are supplied by the research configuration; the engine does not guess broker specifications.

- `spread_price`: spread expressed in the same price units as OHLC.
- `slippage_price_per_side`: legacy symmetric adverse-slippage fallback. This field remains required for backward-compatible construction; set it to `0` when supplying both directional values, which then take precedence.
- `buy_slippage_price_per_side` and `sell_slippage_price_per_side`: optional broker/cohort-specific adverse slippage for executed buys and sells. Supply both together; when present they override the symmetric fallback.
- `commission_per_lot_per_side`: commission in account currency, charged per lot on each side.
- `price_value_per_unit_per_lot`: account-currency value of a one-unit price move for one lot.
- `minimum_lot`, `lot_step`, `maximum_lot`: broker volume constraints.

The conversion factor is deliberately explicit because XAUUSD contract size, account currency, and broker symbol specifications can differ. The execution-research analyzer separates buy and sell cohorts; when those cohorts produce different estimates, pass them into the matching directional fields instead of averaging them.

## Round-trip cost

For one lot:

```text
round_trip_cost =
    (spread_price + buy_slippage_price_per_side + sell_slippage_price_per_side)
    * price_value_per_unit_per_lot
    + 2 * commission_per_lot_per_side

# Legacy symmetric mode:
buy_slippage_price_per_side = slippage_price_per_side
sell_slippage_price_per_side = slippage_price_per_side
```

This is a sizing estimate, not a substitute for fill-level accounting in the eventual simulator. The execution model must account for the actual entry and exit fill prices without charging the same spread or slippage twice.

## Risk-based position sizing

```text
risk_budget = account_balance * risk_percent / 100
per_lot_risk = stop_distance * price_value_per_unit_per_lot
             + round_trip_cost
raw_lots = risk_budget / per_lot_risk
lots = floor(min(raw_lots, maximum_lot) / lot_step) * lot_step
```

If the rounded size is below `minimum_lot`, sizing fails. It must never round up and silently exceed the risk budget.

Fixed-lot sizing uses the same broker maximum and step rules. It is not risk-capped by this function; the backtest engine must separately report the resulting monetary risk.

## Safety and scope

- Inputs must be finite and non-negative where appropriate; conversion, lot bounds, stop distance and selected sizing mode must be valid.
- No broker API, network, filesystem, clock, credentials, or order placement is used.
- This module is not a complete fill model. Next work must define next-bar entry, bid/ask treatment, intrabar stop/target ambiguity, partial exits, equity accounting and trade records.
- Never assume a spread, commission, slippage, contract size, or tick value for XAUUSD without the user's actual broker specification.
