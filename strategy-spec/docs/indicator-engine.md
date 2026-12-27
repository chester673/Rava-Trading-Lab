# Indicator Engine v1

The indicator engine calculates deterministic indicator values from a chronological
sequence of completed OHLCV bars. Input order is oldest to newest. It performs no
network, filesystem, clock, broker or order operations.

## Public API

`compute_indicator_series(definitions, bars)` returns one indicator snapshot per
input bar. Each snapshot maps the strategy's stable indicator ID to an output map.

Simple indicators retain the `{"value": number_or_null}` output. Multi-output
indicators publish named values under the same stable ID:

```python
[
    {
        "macd_main": {
            "macd": 1.25, "signal": 0.90, "histogram": 0.35
        },
        "bands": {
            "middle": 2345.0, "upper": 2350.0, "lower": 2340.0,
            "bandwidth": 0.4264, "percent_b": 0.75
        }
    }
]
```

The snapshots are compatible with `EvaluationContext.current_indicators` and
`previous_indicators`. AST indicator nodes select the output by the pair
`indicator_id` + `output`. The Expression Evaluator already maps null outputs
to `UNAVAILABLE`; no AST change is required.

## Supported indicators

| Type | Outputs | Method and warm-up |
|---|---|---|
| SMA | `value` | Rolling arithmetic mean; first value after period bars |
| EMA | `value` | SMA seed, then alpha = 2 / (period + 1) |
| RSI | `value` | Wilder-smoothed gains/losses; first value after period + 1 closes |
| ATR | `value` | True range, then Wilder smoothing; first value after period bars |
| Volume SMA | `value` | Rolling arithmetic mean of volume |
| MACD | `macd`, `signal`, `histogram` | Fast EMA minus slow EMA; signal is EMA of MACD |
| Bollinger Bands | `middle`, `upper`, `lower`, `bandwidth`, `percent_b` | SMA and population standard deviation |

SMA, EMA and RSI use the configured `source`, defaulting to close. Volume SMA
defaults to volume. ATR uses high, low and previous close and does not accept a
custom source. MACD and Bollinger Bands default to close and accept the existing
source set: open, high, low, close, volume, hl2, hlc3 and ohlc4.

### MACD parameters and semantics

- `fast_period`, `slow_period` and `signal_period` are positive integers.
- `fast_period` must be less than `slow_period`.
- Both EMAs use the engine's SMA-seeded EMA convention.
- Signal EMA is seeded from the first `signal_period` available MACD values.
- MACD first becomes available with the slow EMA; signal and histogram become
  available only after the signal warm-up is complete.

### Bollinger Bands parameters and semantics

- `period` is a positive integer; `deviation` defaults to 2.0 and must be finite
  and positive.
- Standard deviation is population standard deviation (divide by period).
- `middle` is the rolling SMA; upper/lower are middle ± deviation × standard
  deviation.
- `bandwidth` is 100 × (upper − lower) / abs(middle), and is null when middle
  is zero.
- `percent_b` is (source − lower) / (upper − lower), and is null when band
  width is zero.

RSI edge behavior is explicit: a flat series returns 50, a series with gains and
no losses returns 100, and a series with losses and no gains returns 0.

## Boundaries and validation

- Bars must be supplied oldest to newest and must represent completed candles.
- The engine never fetches or infers future bars.
- Non-finite inputs, missing required source fields, negative volume, invalid
  periods, duplicate IDs and unsupported indicator types are rejected.
- Warm-up and mathematically undefined outputs are null, never fabricated zeroes.
- Indicator values are outputs only; no trading signal or order is generated.
