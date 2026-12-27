# Chronological Validation v1

## Split boundary

The split is an explicit, timezone-aware ISO-8601 timestamp that must match exactly one completed bar.

- In-Sample (IS): bars with timestamps strictly earlier than the split.
- Out-of-Sample (OOS): bars at or later than the split.
- Each segment must contain at least two completed bars.

## OOS warm-up without leakage

The OOS run receives the full chronological bar series so rolling indicators can use historical observations from before the split. This is permitted because indicator values at time *t* depend only on current and earlier bars.

The engine receives `trade_start_time=split_timestamp`. Before that boundary:
- no pending signal is created;
- no position is opened;
- no trade is executed;
- pre-split bars serve only as indicator and previous-bar context.

At the split bar, a signal may be evaluated using that bar and its prior completed bar. Any resulting market action can execute no earlier than the next bar's open.

No future OOS bar is used to calculate an earlier signal. No OOS result is used to modify strategy parameters.

## Capital isolation

IS and OOS each start with the same explicit initial balance. OOS is not compounded from IS profit or loss. This makes the OOS result an independent holdout assessment.

## Output

The validation report includes:
- exact split timestamp and boundary policy;
- bar counts for each segment;
- separate trade lists and equity curves;
- separate performance metrics for IS and OOS;
- explicit OOS warm-up and capital policies.

## Research protocol

The split timestamp must be selected before reviewing OOS performance. Strategy rules and parameters must be frozen before the holdout run. If parameters are changed after inspecting OOS results, that OOS segment has become research data and a new untouched holdout period is required.

A one-year XAUUSD M5 evaluation still requires verified historical data, the actual broker's contract-value conversion and realistic spread, slippage and commission inputs. The validation runner does not download data or infer broker specifications.
