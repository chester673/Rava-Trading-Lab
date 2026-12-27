# Multi-output Indicator Contract

Status: approved design; implementation is developed on
`feat/multi-output-indicators`.

## Purpose

Add MACD and Bollinger Bands without changing the existing one-snapshot-per-bar
contract or the Expression Evaluator API. A declared indicator retains one stable
strategy ID and publishes a named output map.

## Snapshot shape

```json
{
  "macd_main": {
    "macd": 1.25,
    "signal": 0.90,
    "histogram": 0.35
  },
  "bands": {
    "middle": 2345.0,
    "upper": 2350.0,
    "lower": 2340.0,
    "bandwidth": 0.4264,
    "percent_b": 0.75
  }
}
```

Every output key is present in every bar snapshot. Before its warm-up completes,
or when its mathematical denominator is undefined, its value is `null`.
The evaluator already maps null indicator outputs to UNAVAILABLE.

## MACD

Parameters:
- `fast_period`: positive integer.
- `slow_period`: integer greater than fast_period.
- `signal_period`: positive integer.
- `source`: any existing supported price source; defaults to close.

Outputs:
- `macd`: fast EMA minus slow EMA.
- `signal`: EMA of the MACD line, seeded from the first signal-period MACD values.
- `histogram`: MACD minus signal.

EMA uses the existing engine convention: first-period SMA seed, then
`alpha = 2 / (period + 1)`. The MACD line first becomes available when the slow
EMA is available. Signal and histogram remain null until signal-period MACD
values are available.

## Bollinger Bands

Parameters:
- `period`: positive integer.
- `deviation`: finite positive number; defaults to 2.0.
- `source`: any existing supported price source; defaults to close.

For each rolling window, middle is its SMA and standard deviation is the
population standard deviation (divide squared deviations by period).

Outputs:
- `middle`: rolling SMA.
- `upper`: middle + deviation × population standard deviation.
- `lower`: middle − deviation × population standard deviation.
- `bandwidth`: 100 × (upper − lower) / abs(middle); null if middle is zero.
- `percent_b`: (source − lower) / (upper − lower); null if band width is zero.

All five outputs are null during warm-up. No missing or undefined value is
substituted with zero.

## Compatibility and safety

- Existing SMA, EMA, RSI, ATR and volume-SMA output names and calculations stay
  unchanged.
- The outer snapshot remains one entry per chronological completed bar.
- The Expression Evaluator continues to reference outputs by
  `indicator_id` + `output`; no AST schema change is required.
- No network, file, clock, credential, broker or order access is introduced.
- All outputs are deterministic and aligned to the input bar index.
