# Backtest CLI v1

## Purpose

The command-line runner makes the deterministic Backtest Engine usable with caller-supplied historical data. It is a local research tool, not a broker connector or trading terminal.

## Run

From the repository root:

\`\`\`bash
python strategy-spec/backtest_cli.py \
  --strategy strategy-spec/examples/xauusd_m5_research.json \
  --bars /path/to/xauusd_m5.csv \
  --costs /path/to/broker-costs.json \
  --initial-balance 10000 \
  --report /path/to/backtest-report.json
\`\`\`

Use \`--split-timestamp 2026-06-01T00:00:00Z\` to produce separate in-sample and out-of-sample reports. The split must exactly match one completed bar.

## Historical CSV contract

The CSV must contain these exact columns:

\`\`\`csv
symbol,timeframe,timestamp,open,high,low,close,volume,is_closed
XAUUSD,M5,2026-01-05T00:00:00Z,....,....,....,....,....,true
\`\`\`

- Rows must be oldest-to-newest.
- Timestamps must be timezone-aware ISO-8601.
- Every row must explicitly declare \`is_closed=true\`.
- Symbol and timeframe must match the strategy.
- OHLC values must be positive and internally consistent.
- Incomplete bars, duplicate timestamps, and out-of-order data are rejected.

## Broker cost JSON

Create a JSON object with all required values:

\`\`\`json
{
  "spread_price": 0.0,
  "slippage_price_per_side": 0.0,
  "commission_per_lot_per_side": 0.0,
  "price_value_per_unit_per_lot": 0.0,
  "minimum_lot": 0.0,
  "lot_step": 0.0,
  "maximum_lot": 0.0
}
\`\`\`

The zeros above are placeholders, not usable broker assumptions. Replace them with verified values from the broker's symbol specification and observed execution data before interpreting a result. The conversion factor must express the account-currency value of a one-unit price move for one lot. Do not infer XAUUSD contract size, tick value, spread, commission, slippage, or lot constraints.

For directional execution research, optionally provide both \`buy_slippage_price_per_side\` and \`sell_slippage_price_per_side\`. They must be supplied together and override the legacy symmetric slippage field.

## Output

The JSON report contains the Strategy Specification identity, market, dataset boundaries and bar count, explicit assumptions, and either:

- a complete backtest result with trades, partial fills, equity curve and metrics; or
- separate in-sample and out-of-sample results with split policy and independent capital.

Summary metrics include net profit, return, maximum drawdown, profit factor, win rate, expectancy, average R and trade count.

## Safety and limitations

- The CLI does not download data or call a broker.
- It does not place orders or connect to an account.
- Broker costs and contract conversion are mandatory inputs; no defaults are invented.
- Session filters, trailing stops and multiple concurrent positions remain unsupported by Backtest Engine v1 and fail closed.
- A report is not evidence of profitability. Validate data quality, costs and out-of-sample performance before drawing conclusions.
