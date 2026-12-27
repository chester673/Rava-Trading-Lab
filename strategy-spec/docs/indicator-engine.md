# Indicator Engine v1

The indicator engine calculates deterministic indicator values from a chronological
sequence of completed OHLCV bars. Input order is oldest to newest. It performs no
network, filesystem, clock, broker or order operations.

## Public API

`compute_indicator_series(definitions, bars)` returns one indicator snapshot per
input bar. Each snapshot maps the strategy's stable indicator ID to an output map:

```python
[
    {"ema_fast": {"value": None}, "atr": {"value": None}},
    {"ema_fast": {"value": 2345.6}, "atr": {"value": 4.2}},
]
```

The snapshots are compatible with `EvaluationContext.current_indicators` and
`previous_indicators`. The caller selects adjacent completed-bar snapshots.
Warm-up values are `None`; the Expression Evaluator consequently returns
`UNAVAILABLE` rather than fabricating a value.

## Supported indicators

| Type | Method | Warm-up |
|---|---|---|
| SMA | Rolling arithmetic mean | First value after period bars |
| EMA | SMA seed, then alpha = 2 / (period + 1) | First value after period bars |
| RSI | Wilder-smoothed gains and losses | First value after period + 1 closes |
| ATR | True range, then Wilder smoothing | First value after period bars |
| Volume SMA | Rolling arithmetic mean of volume | First value after period bars |

SMA, EMA and RSI use the configured `source`, defaulting to close. Volume SMA
defaults to volume. ATR uses high, low and previous close and does not accept a
custom source. Supported price sources are open, high, low, close, volume, hl2,
hlc3 and ohlc4 where applicable.

RSI edge behavior is explicit: a flat series returns 50, a series with gains and
no losses returns 100, and a series with losses and no gains returns 0.

## Boundaries and validation

- Bars must be supplied oldest to newest and must represent completed candles.
- The engine never fetches or infers future bars.
- Non-finite values, missing required source fields, negative volume, invalid
  periods, duplicate IDs and unsupported indicator types are rejected.
- MACD and Bollinger Bands are present in the Strategy Specification schema but
  are not implemented by this engine version; they fail explicitly rather than
  returning misleading partial output.
- Indicator values are outputs only; no trading signal or order is generated.
