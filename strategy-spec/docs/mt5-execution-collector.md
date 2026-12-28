# MT5 XAUUSD Execution Collector

## Scope and safety boundary

The collector is an opt-in, bounded **demo-only** XAUUSD execution-research tool.
It is not a live-trading connector and contains no live-account order path.
`EnableDemoExperiments=false` remains the default. No orders have been sent by
this development work.

The EA requires an exact MT5 DEMO account, exact `XAUUSD` symbol, an
isolated retail-hedging account, explicit broker-specific spread/stop/pip
settings, bounded lot size and experiment count, a server-side emergency stop,
and a timed exit. Netting and exchange margin modes are rejected: MT5 merges
same-symbol trades into one position in those modes, so manual or external
exposure could be included in a collector timed close. The collector permits
only one XAUUSD position at a time for new entries. Position enumeration,
identity reads and owned-position counting fail closed; an unreadable position
is never treated as an empty account or skipped during timed-exit management.
Recovery code is read-only with respect to trading:
it may inspect broker history and append journal evidence, but it does not
submit, modify, or close orders.

No network calls, broker credentials, account login, passwords, tokens, or
account identifiers are stored by the collector.

## Host-wide instance lock

`mt5/Rava_Execution_Lock.mqh` uses an exclusive file handle in MT5
`FILE_COMMON`. The lock is acquired before journal recovery and before the
timer is started, held for the EA lifetime, and released on every post-lock
initialization failure and during `OnDeinit`. The lock file is not deleted or
replaced; exclusivity is provided by the open handle, not by stale file
contents. With `EnableDemoExperiments=false`, the EA exits before acquiring
the lock or starting recovery/timer work.

This prevents competing collector instances on the **same host** that share
the MT5 common-files area. It is not a distributed lock and does not coordinate
separate physical machines or VPS hosts. The timer and trade-transaction
callbacks also check that the EA still holds a non-invalid lock handle before
processing any management or deal-capture work; if the handle is invalid, the
collector enters a halted state and returns without further execution. This
is a local handle-state guard, not an external proof that the operating system
still enforces cross-process exclusivity. Real two-terminal contention and
process-crash release remain MT5 runtime validation gates.

## Journal format and recovery

The append-only journal is the source of truth. CSV files are deterministic,
rebuildable projections.

### Version compatibility

- Python schema-v1 semantic events retain the original 23 required fields;
  `state` remains optional for legacy Python rows.
- Native MQL5 schema-v1 wire events retain the original 24 sorted string keys,
  including `state`.
- Schema v2 adds four sorted string fields:
  - `server_utc_offset_seconds`
  - `deal_time_utc`
  - `deal_server_utc_offset_seconds`
  - `deal_time_utc_status`
- Schema v3 adds five sorted string fields: `position_id`,
  `deal_reason`, `deal_reason_code`, `exit_local_request_id`, and
  `parent_local_request_id`.
- New MQL5 EA events use schema v3. Python retains legacy-shape v1/v2 append
  compatibility; both Python and native MQL5 replay accept v1, v2 and v3
  records in mixed append order. V1/v2 canonical field sets remain unchanged.
  Unknown schema versions, malformed records, checksum failures and complete
  interior corruption fail closed. Only a proven incomplete final append is
  treated as a torn tail.

### Timestamp meaning

The journal deliberately keeps three different time values separate:

- In schema v2/v3, `event_time_utc` is when the event was observed or
  recovered and recorded. In schema v1, its original value is preserved, but
  it may reflect the old current-offset conversion and is not trusted as
  execution UTC.
- `deal_time_msc`: the raw broker-server deal timestamp in milliseconds.
- `deal_time_utc`: execution UTC only when it was captured with a trustworthy
  per-deal server/GMT offset.

A schema-v2/v3 `REQUEST_PREPARED` stores the observed
`server_utc_offset_seconds` as audit evidence. It is **not** reused to infer
the UTC time of a later deal.

A live schema-v3 entry `DEAL_RECORDED` stores the exact broker
`DEAL_POSITION_ID`, the deal's observed UTC, the server offset observed at
capture, and `deal_time_utc_status="observed"`. The Python and
native validators require a canonical offset in the range −14h through +14h,
canonical UTC formatting, and agreement between raw server milliseconds,
offset and derived UTC.

**Important host-clock limitation:** MQL5 `TimeGMT()` is calculated from the
local computer clock and its time-zone/DST settings. `TimeTradeServer()` is
also calculated in the client terminal and depends on the computer's time
settings. Consequently, the offset and arithmetic checks above establish
internal consistency only; they do not independently establish absolute UTC.
If the VPS/PC clock is wrong or unsynchronized, both the derived deal UTC and
the journal observation timestamp can be wrong while still passing every
journal validation check.

Accordingly, `deal_time_utc_status="observed"` means **captured live and
derived from the MT5 host clock**, not independently verified against an
external UTC source. Before using these values for time-of-day cohorts,
session attribution, or latency conclusions, the operator must separately
verify that the host operating-system clock was synchronized to a trusted
time source for the complete capture interval and retain that verification
evidence with the research dataset. If that evidence is absent, treat even
`observed` UTC values as unverified and exclude them from UTC-based cohorts.
The journal currently does not independently attest or prove NTP/OS clock
synchronization. Raw `deal_time_msc` remains the broker-server timestamp and
must not be relabeled as UTC.

A deal discovered only during restart recovery has no provable historical
offset. Recovery therefore preserves `deal_time_msc`, leaves UTC and deal
offset empty, and records `deal_time_utc_status="unknown"`. It never converts
historical deals using the current offset or the request-time offset.

The Python reconciliation oracle requires the caller to supply a stable
`observed_at_utc` timestamp. Reuse that same timestamp when retrying the same
recovery append batch so deterministic recovery event IDs remain idempotent.

### Exact broker-history reconciliation

On startup the EA:

1. Replays and validates the journal.
2. Collects active orders, historical orders and historical deals from MT5.
3. Reconciles only by an exact persisted broker-visible comment/client tag or
   an already journaled exact order ticket.
4. Validates symbol, magic number, side and requested/filled volume.
5. Appends missing recovered order/deal/lifecycle events.
6. Replays the journal again so later steps use the post-recovery state.
7. Rebuilds the runtime quote/correlation snapshots and pending timed-exit
   guard.
8. Rebuilds the request, entry-fill and position-exit CSV projections.
9. Only after successful recovery may the timer-driven experiment workflow
   begin.

There is no fuzzy matching by timestamp, price or volume. Ambiguous or
conflicting evidence, unresolved active entry orders, a torn journal tail, or
inconsistent fill volume halts startup. Recovery never sends a trade action.

During live event capture, an unreadable deal-history record or an unknown
broker deal-entry type on an owned position halts the collector because the
event cannot be safely classified or reconciled. An owned entry deal without
its exact prepared entry snapshot also halts the collector; it is not silently
discarded and followed by another experiment.

MT5 does not guarantee the order in which trade-transaction callbacks arrive.
If a `DEAL_ENTRY_OUT` callback arrives before the entry callback has populated
the in-memory parent-position snapshot, the EA now runs the same read-only
broker-history reconciliation used at startup. It merges recovered snapshots
only when the existing request identity, role, side, quote, timestamp and
parent fields match exactly, and then requires an exact
`POSITION_EXIT_RECORDED` journal event matching the callback's deal ticket,
order ticket, position identifier and parent entry request. If reconciliation
cannot prove that complete lineage, the collector halts; it does not discard
an owned exit or infer ownership from time, price or volume. A symbol exit
that remains unowned after full reconciliation is ignored only when it does
not carry the collector's magic number. The recovery path may append missing
journal evidence and rebuild CSV projections, but never sends, modifies or
closes a trading order.

Broker-generated SL/TP or manual exits do not have an entry quote snapshot for
their own broker order. They are instead correlated through the exact
`DEAL_POSITION_ID` to the already journaled entry position. Missing or
ambiguous position lineage still halts the collector.

Native broker-history recovery validates entry requests against
`DEAL_ENTRY_IN` and timed-exit requests against `DEAL_ENTRY_OUT`. Each
entry fill establishes one exact `position_id` lineage for its parent entry
request. Broker-generated SL/TP, client/mobile/web and other position exits
are recorded as independent `POSITION_EXIT_RECORDED` events, with their own
broker order ticket, deal ticket, reason token and numeric reason code.
Ownership is resolved by exact position identifier, not by magic number and
symbol alone. Unknown future deal-entry values on an owned position are
fail-closed in both live callbacks and restart recovery; they are never treated
as an ordinary exit or silently skipped. Multiple entry/exit partial deals remain independent records;
aggregate exit volume cannot exceed the position's journaled entry volume.
A timed-exit request itself records the target `position_id` and
`parent_local_request_id`, and its exit event must match the exact bound
order ticket, parent and position. A broker deal already bound to a timed-exit
order but missing or carrying a different `position_id` halts recovery; it is
never silently ignored as an unrelated account exit. Netting-only
`DEAL_ENTRY_INOUT` and hedging close-by `DEAL_ENTRY_OUT_BY` semantics remain
unsupported and fail closed. Legacy v1/v2 entry-fill records remain replayable, but a single request
cannot mix legacy entry fills without position lineage with later v3 entry
fills. Legacy v1/v2 timed-exit records remain replayable, but native recovery
refuses to infer missing position lineage from a legacy timed-exit fill;
unresolved legacy timed exits halt startup.

Before each new entry, the EA enumerates all open positions and checks their
symbols. A zero ticket or failed/empty symbol read halts the collector instead
of being interpreted as "no XAUUSD position". The owned-position counter also
requires successful reads of every enumerated ticket, symbol and magic number;
it returns a separate success flag and halts on any read failure rather than
returning a misleading zero. This checked counter is used both by the timer
entry gate and after a reported filled timed-exit order.

Timed-exit management likewise requires successful reads of each enumerated
position's ticket, symbol, magic number and open time; any failure halts
management rather than skipping a possibly owned position. Before sending a
timed close, the exact ticket must still select successfully and its position
type and positive finite volume must be read through checked property APIs;
failure halts without sending a close request. A halted collector remains
fail-closed and does not send new timed-close requests; the configured
server-side emergency stop remains the independent protective exit. On hedging accounts,
a timed close is submitted against the exact owned position ticket. If the
broker reports the close order FILLED but any collector-owned position remains,
the collector halts for reconciliation; it does not guess which remaining
ticket to close or automatically send a second close.

## CSV contracts and Python adapter

The request CSV retains its 14-column contract.

The fill CSV retains its original 21 columns and appends exactly three
provenance columns, for 24 columns total:

- `deal_time_utc`
- `deal_server_utc_offset_seconds`
- `deal_time_utc_status`

For schema-v2/v3 rows, the existing `timestamp` column is the journal
observation/recovery time. For legacy schema-v1 rows, the original stored
`event_time_utc` value is preserved verbatim; its historical meaning may be
affected by the old current-offset conversion and must not be treated as
execution UTC. `deal_time_msc` remains the raw broker-server timestamp.

`strategy-spec/mt5_execution_collector.py` accepts both legacy 21-column
fills (treated as unknown execution UTC) and the new 24-column contract.
For v2 rows, the three provenance columns must be supplied together.
Unknown status requires empty UTC and offset. Observed status requires a
canonical UTC value, a canonical bounded offset and an exact match to raw
server milliseconds. Unknown-UTC fills remain valid price/volume observations;
they are not discarded or assigned a guessed execution time.

The normalized observation keeps `timestamp` and `deal_time_utc` as separate
fields. Any future time-of-day cohort analysis must use `deal_time_utc` only
when `deal_time_utc_status="observed"`; unknown values remain unavailable.

The independent position-exit CSV is `Rava_XAUUSD_position_exits.csv` and has
20 columns: timestamp, broker/account metadata, symbol, position ID, parent
entry request ID, optional timed-exit request ID, actual exit order/deal
tickets, reason token/code, position and exit sides, exact fill price/volume
strings, raw deal milliseconds, UTC, offset and UTC status. It is rebuilt
from the append-only journal and does not alter the legacy request or fill
CSV contracts.

The Python history-reconciliation oracle follows the same v3 position
lineage: it recovers entry deals first, preserving each exact broker
`position_id`, then resolves `DEAL_ENTRY_OUT` deals through that position.
It emits independent `POSITION_EXIT_RECORDED` events and returns the newly
recovered projection rows as `new_exit_rows`. Partial exits remain separate;
duplicate deal tickets, mismatched parent/timed-exit bindings, a bound timed
exit without exact position lineage, invalid direction or reason codes,
missing/unknown deal-entry types on owned v3 positions, and aggregate exit
volume above the journaled entry volume halt reconciliation. Unowned exits without an exact position lineage are not
guessed or attached to a request. Legacy v1/v2 entry rows retain their existing
compatibility path; v3 history requires an explicit broker entry type.

The adapter remains offline-only. It verifies executable-side reference price
(Ask for buys, Bid for sells), spread consistency, demo account mode, exact
XAUUSD symbol, request/fill correlation, duplicate deal IDs, and aggregate
partial-fill volume. It never copies credentials or account identifiers.

## Verification commands

Run these focused suites from the repository root in Termux:

```bash
python -m unittest discover -s tests/strategy_spec -p "test_mt5_journal_timestamp_integrity.py" -v
python -m unittest discover -s tests/strategy_spec -p "test_mt5_execution_journal.py" -v
python -m unittest discover -s tests/strategy_spec -p "test_mt5_journal_reconciliation.py" -v
python -m unittest discover -s tests/strategy_spec -p "test_mt5_native_recovery_source.py" -v
python -m unittest discover -s tests/strategy_spec -p "test_mt5_ea_journal_integration.py" -v
python -m unittest discover -s tests/strategy_spec -p "test_mt5_csv_contract.py" -v
python -m unittest discover -s tests/strategy_spec -p "test_mt5_mql5_wire_source.py" -v
```

Then run the full strategy-spec suite:

```bash
python -m unittest discover -s tests/strategy_spec -p "test_*.py" -v
```

## Verification status and external gate

- User-confirmed focused lock source-contract suite: **7/7 passed** on
  commit `13db647`.
- User-confirmed full Termux suite on commit `4fe2b12`: **241 tests passed**
  (`python -m unittest discover -s tests/strategy_spec -v`).
- User-confirmed focused timestamp-integrity suite on commit `6b337ea`: **16/16 passed**.
- User-confirmed full Termux suite on commit `6b337ea`: **244 tests passed**
  (`python -m unittest discover -s tests/strategy_spec -v`, 4.111 seconds).
- The schema-v2 implementation, Python/native source contracts, live capture,
  recovery provenance, CSV changes, and strict Python event-shape validation
  are included in the tested commit `6b337ea`.
- Termux is the authoritative local CI environment for this project. GitHub
  Actions runs have repeatedly returned failed jobs without step lists or
  downloadable logs; those runs are **inconclusive infrastructure evidence**,
  not proof of test failure or success.
- The source-level tests do not prove MQL5 compilation or terminal behavior.
- GitHub Actions MT5 collector test run #478 passed **246 tests** after
  test-first coverage was added for unreadable deal history and owned deals
  without quote snapshots. Strategy Specification run #649 passed **246 tests**
  and validated Strategy Specification 1.0.0 on the same head.
- The position-ownership, hedging-only, deal-role/orphan-deal and timed-close
  property contracts were added test-first; the focused source-contract suites
  produced the expected Red before each corresponding implementation.
- MT5 collector CI run #524 passed **255 tests** and Strategy Specification
  run #689 passed **255 tests**, validating Strategy Specification 1.0.0, on
  exact documented head `d4f4debeb95c4df0af0a5a1f138b90f6c829af19`.
- Test-first coverage for an out-of-order live exit was observed failing on
  the missing recovery path, then passed after exact broker-history recovery
  and snapshot-lineage merging were added. The updated GitHub Actions code head
  `1da4f670393503b7e6dcbd7c892f3fd8f349f979` passed **290 tests** in both
  MT5 Execution Collector Tests and Strategy Specification; the latter also
  validated Strategy Specification 1.0.0.
- The MQL5 source and golden scripts have not been compiled or run in MetaEditor
  or an MT5 terminal in this development environment.
- Same-host two-terminal lock contention, crash-release behavior, and live
  demo timestamp capture remain externally unverified.
- No demo or live orders have been sent by this development work.

Before enabling any experiment, a Windows/MetaEditor environment must compile
the EA and run the order-free golden scripts, then validate: two-terminal lock
contention on one host; lock acquisition after the first terminal exits or
crashes; mixed v1/v2 journal replay; live observed UTC versus restart-recovered
unknown UTC in rebuilt CSV; and the absence of trading actions during recovery.
Keep the EA disabled until those checks and broker-specific settings have been
reviewed.
