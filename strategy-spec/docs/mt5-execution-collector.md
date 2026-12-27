# MT5 XAUUSD Execution Collector

## Python event adapter

`strategy-spec/mt5_execution_collector.py` normalizes one already-captured MT5
deal/fill event into the broker execution research contract. It does not
connect to MT5, send orders, or persist data.

For the EA's local `Rava_XAUUSD_fills.csv`, use
`normalize_mt5_demo_csv_row(row)` with each row produced by
`csv.DictReader`. The adapter parses CSV numeric strings, requires the full
fill-row schema, and verifies that the exported `reference_price` matches Ask
for buys / Bid for sells and that `spread_price` equals Ask minus Bid. It then
passes the normalized event through the same demo-only research adapter.
`MT5_FILL_CSV_FIELDS` and `MT5_REQUEST_CSV_FIELDS` are the canonical ordered
header contracts used by the offline compatibility tests.

For cross-row integrity checks, pass the fill rows and request rows from their
respective `csv.DictReader` instances to
`normalize_mt5_demo_csv_batch(fill_rows, request_rows, completed_order_ids=...)`.
The batch validator rejects duplicate deal IDs, fills without a matching
request, mismatched request metadata or pre-submission quotes, non-positive
fill volumes, and aggregate fill volume above the requested volume. An order
listed in `completed_order_ids` must have an aggregate fill volume equal to
its requested volume within a small floating-point tolerance. Orders omitted
from that set may still be in progress, so a partial aggregate is accepted
but may never exceed the request. The caller must only mark an order complete
when its lifecycle is known to have ended; this adapter does not infer order
completion from a CSV snapshot.


- Demo accounts only; real accounts fail closed.
- Exact `XAUUSD` symbol only; broker suffixes and aliases are rejected.
- Buy reference price is the submission Ask; sell reference price is the
  submission Bid. Spread remains separate.
- One observation per deal. Partial fills retain their own deal ID and actual
  volume.
- Only allow-listed research fields are returned. Credentials and account
  identifiers are not copied.
- Offline CSV compatibility tests compare both EA header rows with the Python field contracts and cover numeric parsing, quote-derived reference/spread consistency, missing fields, malformed values and demo-only rejection.


## MQL5 demo experiment EA

Source: `mt5/Rava_XAUUSD_Demo_Execution_Collector.mq5`.

The EA is an opt-in, bounded demo experiment tool. It is not a live trading
connector and contains no live-account order path.

### Fail-closed guards

- `EnableDemoExperiments=false` by default. With this value, no timer or order
  workflow is started.
- When enabled, the terminal account must report
  `ACCOUNT_TRADE_MODE_DEMO`, and the chart symbol must be exactly `XAUUSD`.
- `MaxSpreadPrice`, `StopLossDistancePrice`, and `PipSize` must each be
  explicitly configured above zero. The EA never infers pip size from digits.
  The spread cap gates new entries; timed exits prioritize reducing exposure.
- Volume must fit broker min/max/step and the configured maximum lot cap.
- `AccountTypeLabel` must be explicitly identified (for example, the broker's actual account type); the default `unspecified` value is rejected so unrelated account cohorts cannot be silently mixed.
- Maximum experiment count is capped in code at 20; default is 5.
- Only one position on XAUUSD is permitted at a time. Any existing position
  on the symbol blocks a new experiment.
- Direction alternates buy/sell. A configured server-side emergency stop is
  attached to every entry.
- Default hold time is 60 seconds; the EA then requests a market close.
  Default cooldown is 300 seconds and cannot be shorter than the hold time.
- The accepted-entry counter and last-entry time persist in terminal Global
  Variables keyed only by symbol and magic number. No account login is stored.
- If quote correlation or file persistence fails, the EA halts further entries.

### Captured data

The EA writes two CSV files to the terminal's local `MQL5/Files` directory:

- `Rava_XAUUSD_requests.csv`: pre-submission Bid/Ask snapshot, side, request
  role, requested volume, order ID, broker label and research cohort labels.
- `Rava_XAUUSD_fills.csv`: one row per deal, including partial fills, with
  matched pre-submission Bid/Ask, executable-side reference price, fill price,
  spread, actual volume, deal/order IDs and timestamps.

The fill file includes both entry and timed-exit executions. A server-side
stop-loss execution without a locally captured request snapshot is deliberately
not treated as a measured slippage observation. If a deal cannot be matched to
its pre-submission quote, it is ignored for slippage analysis and reported in
the terminal log.

The EA performs no network access and stores no account number, password,
token, or server login. The CSV files are local terminal research artifacts.
The timestamp is normalized to UTC using the terminal's current server/GMT
offset; broker timezone/DST behavior must be checked during demo validation.

## Restart-safe journal contract (Python replay layer)

`strategy-spec/mt5_execution_journal.py` defines the append-only event
journal format and replays it after a process restart. Its event rows use the
ordered `MT5_JOURNAL_FIELDS` contract, including a unique broker-visible `client_tag`, and these event types:

1. `REQUEST_PREPARED`: persist the complete executable Bid/Ask snapshot,
   request time, requested volume, broker/account cohort, side, role, pip size
   and a unique local request ID **before** calling the trade API.
2. `ORDER_ACCEPTED`: append the broker order ID returned by MT5.
3. `ORDER_RECOVERED`: append an order ID found after restart only when
   the broker order/history record carries the exact unique request tag. The
   replay parser requires the tag to equal the one in `REQUEST_PREPARED`.
4. `FILL_CAPTURED`: append each deal independently, including its deal ID,
   actual volume, fill price and deal timestamp. This event is the durable
   source from which the normal fills CSV can be rebuilt.
5. `ORDER_FINALIZED`: record that the order lifecycle is known to have
   ended; only these IDs are returned as completed orders for aggregate-volume
   validation.

The replay layer is idempotent for byte-equivalent duplicate event IDs,
rejects conflicting event-ID reuse and duplicate deal IDs, and refuses fills
that do not match an acknowledged/recovered order. Prepared requests without
a resolved order ID are returned as unresolved; they are never guessed into a
broker order. The replay result contains canonical request rows, fill rows,
completed order IDs and unresolved local request IDs. Feed those rows to
`normalize_mt5_demo_csv_batch` to retain the existing request/fill,
partial-volume and duplicate-deal checks.

The pure Python function `reconcile_execution_history(events, orders, deals)`
implements the exact-history recovery decision layer. It matches a pending
request only to one MT5 order whose comment exactly equals the persisted
client tag, then validates the ticket, exact XAUUSD symbol, side and requested
volume. It associates deals only through the exact order ticket. A deal already
in the journal is not emitted again; if its ticket exists but price, volume,
order ticket or millisecond timestamp differs, reconciliation halts. Missing
or ambiguous order matches never produce fill observations. The function
returns a status, new journal events, newly reconstructed fill rows and any
unresolved request IDs; the caller remains responsible for durably appending
returned events before rebuilding CSV exports.

**Important implementation boundary:** this commit adds and tests the Python
journal contract/replay layer only. The current MQL5 EA still writes the two
legacy CSV files and keeps quote snapshots in memory; it does not yet emit
these journal events or perform terminal-history reconciliation. Therefore
restart-safe EA behavior is **not yet implemented or claimed**. The next
engineering increment must wire pre-send journaling, unique request tags,
order-history recovery and idempotent deal persistence into the EA, then
compile it in MetaEditor and exercise it on a demo terminal before any
experiment is enabled.

### Restart safety rules

- A `REQUEST_PREPARED` record must be flushed before order submission.
- Persist a unique `client_tag` with the prepared request and put that exact tag in the broker-visible order comment so a
  crash between submission and `ORDER_ACCEPTED` can be reconciled exactly.
- On restart, resolve a pending request only from one exact tag match with
  matching magic number, symbol, side and requested volume. Zero matches stay
  unresolved; multiple matches halt collection. Never fuzzy-match by time or
  price alone.
- Persist a `FILL_CAPTURED` event before treating a deal as collected. A deal
  ID already present in the journal must not be appended again.
- CSV files are rebuildable exports; the append-only journal is authoritative.
- If the journal is malformed, truncated mid-record, inconsistent, or cannot
  be flushed, halt new entries and exclude ambiguous deals from slippage
  analysis. Do not silently skip a corrupt tail and continue.


## Operating procedure

1. Compile the EA in MetaEditor; do not attach it to a real account.
2. Attach it to an exact `XAUUSD` chart on a demo account with Algo Trading
   disabled initially.
3. Review the broker's XAUUSD contract specification and explicitly configure
   pip size, maximum acceptable spread, emergency stop distance, volume and
   cohort labels. Do not copy generic values between brokers.
4. Keep `EnableDemoExperiments=false` while reviewing all inputs.
5. Only after reviewing those broker-specific values, explicitly enable the
   experiment input on the demo chart.
6. Verify the CSV output and compare its fields with the Python adapter before
   collecting a research sample.

Changing the magic number creates a separate local experiment counter. The
counter is intentionally not reset automatically when the EA is reattached.

## Verification status and limitations

- Baseline Python suite: 87/87 passed in the user's local Termux run
  before the MQL5 EA and CSV-ingestion additions.
- The 10 focused CSV contract tests passed in an isolated offline harness.
  The actual EA request/fill header rows were separately compared with the
  Python field contracts from the branch source. The complete repository
  suite has not been rerun after the CSV-ingestion addition.
- The MQL5 EA has been source-reviewed but has **not** been compiled in
  MetaEditor or exercised in an MT5 demo terminal.
- No orders have been sent by this development work.
- Automated transport, durable quote/deal reconciliation across EA restarts,
  and the separate read-only live observer remain future work.
- GitHub Actions availability is currently constrained by the user's free
  plan quota; local test results remain the active verification evidence.
