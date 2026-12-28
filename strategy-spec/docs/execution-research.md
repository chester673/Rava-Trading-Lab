# Broker Execution Research v1

## Purpose

This module measures observed broker execution quality and produces descriptive slippage statistics. It does not assume that brokers share the same execution behavior. A statement such as "three pips is common" is a research hypothesis only; it is not a default, a calibration, or a fact accepted by this project without measurements.

## Observation contract

One record represents one executed fill. A partially filled order is represented by one observation per fill, so the caller can preserve the actual fill prices and volumes.

Required fields:

- broker and account_type: broker identity and account class; do not include account numbers, passwords, API keys or other credentials.
- symbol and session: exact instrument and a caller-assigned session label.
- side: buy or sell.
- execution_type: caller-assigned order execution category, such as market, limit or stop.
- timestamp: timezone-aware ISO-8601 execution timestamp; normalized to UTC.
- reference_price: executable-side reference at order submission (Ask for buy, Bid for sell).
- fill_price: actual execution price for this fill.
- spread_price: observed spread at submission, recorded separately from slippage.
- volume_lots: executed volume for this fill.
- pip_size: explicit price distance represented by one pip for this broker's symbol specification.
- volatility_regime: optional caller-assigned label; defaults to unspecified.

The reference price is deliberately the executable side, not the mid price. This makes slippage distinct from spread and prevents spread from being counted again as slippage. Pip size is never guessed from the symbol name or decimal precision.

## Slippage sign convention

For buy fills:

`signed_slippage = fill_price - reference_price`

For sell fills:

`signed_slippage = reference_price - fill_price`

- Positive signed slippage is adverse.
- Negative signed slippage is favorable price improvement.
- adverse_slippage = max(0, signed_slippage).
- price_improvement = max(0, -signed_slippage).

Both price units and pips are reported. The raw reference price, fill price, spread and volume remain in each normalized observation.

## Cohort separation

Analysis keeps observations separate by:

- broker
- account type
- symbol
- session
- buy/sell side
- execution type
- volatility regime
- pip size

Do not combine cohorts just because they share a broker brand. Different account types, instruments, sessions and execution categories can behave differently.

## Reported measures

Each cohort reports sample count, mean and median signed slippage, mean and median adverse slippage, p90, p95 and maximum adverse slippage, adverse and favorable fill counts/rates, mean price improvement, mean spread, mean executed volume, and observation time range. Percentiles use linear interpolation.

The report does not select a default slippage assumption. A caller must explicitly select one cohort and one statistic (mean, median, p90, p95 or max) through `select_slippage_assumption`. The selected result is returned in raw price units. Select the buy cohort and pass its statistic as `BacktestCostModel.buy_slippage_price_per_side`; select the sell cohort separately and pass it as `sell_slippage_price_per_side`. The legacy `slippage_price_per_side` remains a symmetric fallback only when directional estimates are not supplied.

## Research protocol and limitations

1. Capture the submission-side executable reference and actual fill for every fill.
2. Keep demo and live observations distinct by account_type and execution metadata; never merge them without an explicit research decision.
3. Collect observations across different days and market conditions. Report sample counts and time coverage with every comparison.
4. Compare sessions, sides, order types and volatility regimes independently.
5. Inspect outliers and data quality before using a percentile in a backtest.
6. Re-measure after broker account, execution policy, symbol specification or market conditions change.

This module is a deterministic analyzer, not an MT5 connector or data store. It does not yet collect observations automatically, determine session labels, classify volatility, establish minimum statistically sufficient sample sizes, or recommend which percentile should be used for a particular strategy. Those choices require separately reviewed research policy and actual collected data. No result from synthetic fixtures is evidence about any real broker.
