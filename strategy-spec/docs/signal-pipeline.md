# Signal Pipeline v1

## Purpose

This module connects the existing Market Data, Indicator Engine and Expression
Evaluator into a deterministic, broker-independent Signal Engine. It emits a
signal document only. It never submits, modifies or cancels an order.

## Data flow

1. The caller supplies an oldest-to-newest batch of at least two market bars.
2. `validate_completed_bars` checks symbol/timeframe identity, explicit
   `is_closed=true`, timezone-aware timestamps, strict chronological order,
   finite positive OHLC values, OHLC consistency, and optional volume/quotes.
3. `compute_indicator_series` computes all declared indicators across the
   entire supplied history. Each output row remains aligned with its bar.
4. The final two completed bars and their corresponding indicator snapshots
   form one `EvaluationContext`.
5. The Signal Engine evaluates entry or exit rules and returns a v1 Signal.

The caller is responsible for supplying enough historical bars for indicator
warm-up. Missing values remain unavailable; they are never converted to zero.

## Public interfaces

```python
validate_completed_bars(
    bars: Sequence[Mapping[str, Any]],
    expected_symbol: str,
    expected_timeframe: str,
) -> list[dict[str, Any]]

generate_signal(
    strategy: Mapping[str, Any],
    bars: Sequence[Mapping[str, Any]],
    *,
    position_state: str = "flat",
    generated_at: str,
) -> dict[str, Any]
```

`position_state` is one of `flat`, `long` or `short`. Flat evaluates
`entry_rules.long` and `entry_rules.short`; long evaluates only
`exit_rules.close_long`; short evaluates only `exit_rules.close_short`.
This is a signal-evaluation context, not a position manager.

## Fail-closed semantics

- Fewer than two bars, an unclosed bar, mismatched market identity, duplicate
  timestamps, out-of-order timestamps, naive timestamps, non-finite prices,
  invalid OHLC relationships, or invalid quotes are rejected.
- If either flat-state entry expression is unavailable, the result is
  `direction=none`.
- If both enabled entry directions evaluate true on the same bar, the result
  is `direction=none` with a conflict reason.
- A disabled direction cannot emit an entry signal.
- An absent, false or unavailable exit expression cannot emit a close signal.
- Non-empty `session_filters` are explicitly rejected until a timezone-aware
  session evaluator is implemented; they are never silently ignored.
- The caller must provide timezone-aware `generated_at`. The engine does not
  read the system clock.

## Determinism and idempotency

The signal ID is UUIDv5 derived from strategy ID/version, symbol, timeframe,
completed bar timestamp and direction. Reprocessing the same strategy and bar
for the same direction yields the same ID. The output's `generated_at` is
caller-supplied, so identical inputs (including that timestamp) yield identical
signal documents.

## Safety boundary

The pipeline has no network, filesystem, broker, credential, or order API.
It does not calculate position size, stop-loss price, margin, fees, slippage,
or order quantity. Those belong to later risk/backtesting and execution layers.
Every live order remains outside this module and behind the Trading Gateway
and explicit user approval.

## Verification

Run the repository verification script:

```bash
bash scripts/verify-strategy-spec.sh
```

The test suite covers completed-bar validation, market contract schema,
indicator warm-up, AST cross evaluation, direction conflicts, position-aware
exit evaluation, deterministic signal IDs, and fail-closed behavior.
