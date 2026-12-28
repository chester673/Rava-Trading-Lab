# Backtest Engine v1 — OHLC simulation contract

## Scope

The first simulator supports one open position at a time, market-style next-bar execution, the three declared stop-loss methods, and four ordered partial-exit stages. It is deterministic and broker-independent; it never places orders or accesses a broker.

## Signal and execution timing

- Only completed bars are evaluated.
- The first bar is a warm-up/context bar. A signal needs a current and previous completed bar.
- A signal evaluated at bar *i* close becomes a pending action and can execute no earlier than bar *i+1* open.
- No signal from the final bar is executed because there is no next bar.
- Indicators are computed once for the complete chronological series. Each evaluation reads only the current and previous snapshots, preventing future indicator values from entering the signal context.

## Price and cost assumptions

OHLC values are interpreted as mid prices. The strategy price basis must be `mid` or `broker_default`; bid/ask quote fields are rejected rather than silently ignored.

- Long entry: open + half spread + buy-side adverse slippage.
- Short entry: open - half spread - sell-side adverse slippage.
- Long exit: reference price - half spread - sell-side adverse slippage.
- Short exit: reference price + half spread + buy-side adverse slippage.
- When directional inputs are absent, the legacy symmetric slippage value is applied to both execution sides.
- Commission is charged once per lot on entry and once per lot on each exit fill.
- Spread and slippage are reflected in fill prices; they are not subtracted again from realized P&L.

The caller must supply the broker conversion value, spread, slippage, commission and lot constraints. No XAUUSD contract specification is assumed.

## Stops and targets

- Supported stops: fixed distance (price units or points with explicit `point_size`), ATR multiple, and swing structure.
- ATR-multiple partial targets use the ATR series referenced by an ATR stop definition. Other combinations are rejected until the schema can identify the target ATR explicitly.
- Partial-exit percentages are calculated from the original position size, not the remaining size. The fourth stage closes any residual volume caused by lot-step rounding.
- `break_even` moves the stop to entry after the target fill; `previous_target` moves it to the prior target (or break-even after the first target).
- `trailing` is rejected because its exact algorithm is not yet defined.
- If an existing stop and one or more targets are both touched within the same OHLC bar, the stop wins and closes the full remaining size. No favorable intrabar ordering is inferred.
- Stop adjustments made by a target fill become effective on the next bar; OHLC data cannot establish the sequence of later price movement within that same bar.
- An open position is liquidated at the final completed bar close and labeled `end_of_data`.

## Risk and limits

- Supports `risk_percent` and `fixed_lot` sizing.
- Sizing includes spread, the independently supplied buy- and sell-side slippage estimates, and both commissions in its round-trip cost estimate. It rounds volume down to broker lot step and refuses a result below minimum lot.
- The effective maximum lot is the lower of broker maximum and strategy `risk.max_lot`, when configured.
- `daily_risk_limit_percent` is enforced as a realized-balance loss limit per UTC day: once reached, new entries are blocked for the rest of that UTC day. Existing positions continue to be managed. Unrealized drawdown does not trigger this realized-loss limit.
- Exactly one open position is supported. A strategy requesting more is rejected.
- Session filters are rejected until timezone-aware evaluation is implemented.
- `take_profit` is accepted only when it duplicates the fourth partial target as an R multiple; other independent take-profit semantics are not yet implemented.

## Reports

The result contains closed trade records, individual partial fills, a per-bar mark-to-market equity curve, and summary metrics: net profit, return, maximum equity drawdown, profit factor, win rate, expectancy, average R and trade count.

This is an engineering simulator, not evidence of strategy profitability. A full historical XAUUSD M5 dataset, actual broker contract values and spread/commission assumptions, and out-of-sample validation are still required.
