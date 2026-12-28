# MT5 Execution Collector Restart Recovery Design

**Status:** Approved by the project owner on 2026-12-28  
**Scope:** PR #4 branch `feat/mt5-xauusd-execution-collector`

**Position-exit extension:** The schema-v3 position lineage and broker-generated exit lifecycle are specified in [MT5 Position Exit Lineage v3](./mt5-position-exit-lineage-v3-design.md).

## Intent

Preserve trustworthy request-to-order-to-deal relationships when the MT5 Expert Advisor restarts. Recovery must prefer missing data over incorrectly attributing a fill: uncertain or ambiguous records are excluded from slippage analysis and surfaced for review.

## Goals

- Persist a unique request correlation identifier and the executable Bid/Ask snapshot before submitting an experiment.
- Carry the correlation identifier in the broker-visible order comment and bind it to the returned MT5 order identifier.
- Record every deal independently, including partial fills, and deduplicate by deal ticket.
- On startup, reconcile the local journal with MT5 active orders and available order/deal history.
- Recover only exact, unambiguous matches; fail closed on missing, conflicting, or duplicate correlation.
- Keep Demo-only restrictions, exact XAUUSD restriction, and the default-disabled experiment switch.

## Non-goals

- No live-account experiment submission or automated trading outside the existing explicitly enabled demo workflow.
- No network service, cloud persistence, credentials, or account-login storage.
- No inference based only on approximate time, price, volume, or side.
- No claim of runtime correctness until MetaEditor compilation and MT5 demo validation are completed.

## Approaches

1. **Local append-only journal plus exact MT5 reconciliation (selected).** Persist request intent and quote before send; persist order binding and each deal event; replay journal and reconcile with MT5 history using a unique broker-visible correlation tag and exact identifiers. This is auditable and restart-safe while keeping the collector local.
2. **Rebuild everything from MT5 history.** Simpler local state, but the history may not preserve the pre-send executable quote or a sufficiently unique client correlation. It cannot reliably reconstruct all slippage observations.
3. **Heuristic matching by time/price/volume/side.** Rejected because similar experiments can collide and silently corrupt broker-specific slippage statistics.

## Design

### Journal records

Use a versioned, append-only local journal under the MT5 terminal's Files area. Each record has a schema version, event type, unique event identifier, correlation identifier, UTC event timestamp, and the minimal event-specific fields. Required event types:

- `REQUEST_PREPARED`: unique correlation ID, symbol, side, requested volume, executable Bid/Ask, reference price, pip size, broker/account-type labels, demo mode, session/regime labels, and request timestamp.
- `ORDER_BOUND`: correlation ID, MT5 order ticket, and response timestamp.
- `DEAL_RECORDED`: correlation ID, order ticket, deal ticket, fill price, actual volume, deal timestamp, and order role.
- `REQUEST_STATE`: explicit terminal/reconciliation state when known; never infer completion merely because the EA restarted.

Do not store account login, passwords, tokens, or server credentials. Use a unique correlation ID per experiment; broker-visible comment must carry that ID within MT5 comment length limits, with a deterministic compact representation and collision check.

### Write ordering and durability

1. Generate correlation ID and capture the executable quote.
2. Append and flush `REQUEST_PREPARED`.
3. Only then submit the demo request.
4. When the order ticket is returned, append and flush `ORDER_BOUND`.
5. For each deal transaction, append and flush `DEAL_RECORDED` before updating derived CSV output.
6. If a crash occurs between broker acceptance and local order binding, startup reconciliation searches MT5 order/deal history for the exact correlation comment. Zero matches remain unresolved; multiple matches halt new experiments and require review.

Journal writes must detect incomplete trailing records. Replay may ignore only a provably incomplete final append; malformed records in the middle, invalid checksums/length framing, or conflicting duplicate IDs fail closed. Derived CSV files are rebuildable outputs, not the source of truth.

### Startup recovery

- Replay the journal and validate schema versions, event ordering, unique event IDs, unique correlation IDs, order bindings, and deal-ticket deduplication.
- Query available MT5 active orders and history for the configured symbol and relevant experiment window.
- Match only by exact correlation comment and/or already journaled order/deal ticket. Do not match by approximate price/time/volume.
- Append missing exact order/deal observations idempotently.
- Treat a deal ticket already present in the journal as a duplicate and do not emit it again.
- Preserve partial orders as partial until MT5 history establishes their final state. A completed order must satisfy the requested-vs-filled volume contract; underfill/overfill or contradictory history remains unresolved and excluded from analysis.
- Do not submit a new experiment while unresolved or ambiguous prior requests exist.

### Failure behavior

- Missing or ambiguous correlation: mark unresolved, do not create an observation.
- Duplicate correlation across distinct orders: halt new experiments.
- Duplicate deal ticket: ignore as already recorded, after verifying the existing record agrees.
- Conflicting duplicate deal ticket or order binding: halt and require review.
- Journal corruption beyond a provably incomplete final record: halt; do not silently reset or overwrite.
- MT5 history unavailable/incomplete: remain in recovery-required state; do not assume there were no fills.

## Tests and verification

Python tests cover journal replay, idempotency, exact correlation, malformed/truncated records, duplicate and conflicting IDs, partial-fill aggregation, and fail-closed recovery states. The owner-confirmed test counts below refer to their stated commits and should not be treated as verification of later heads.

The native MQL5 journal replay, exact broker-history reconciliation, runtime-state reconstruction, and CSV rebuild are now wired into the EA startup path. This is source-level integration only: MetaEditor compilation, order-free golden-script execution, and controlled MT5 demo restart/crash validation remain external gates. The experiment input remains disabled by default.

### EA write-ahead integration progress (offline source only)

The EA now includes the canonical event serializer and wire writer and has
source-level write-order integration:

- Entry requests allocate a terminal-persisted monotonic local request sequence,
  derive a broker-visible client tag, and append `REQUEST_PREPARED` before
  calling `CTrade.Buy` or `CTrade.Sell`.
- Accepted entry orders append `ORDER_BOUND` before their in-memory quote
  snapshot is made available to fill processing.
- Each fill appends `DEAL_RECORDED` before the derived CSV fill row is written.
- Timed exits verify FOK support for the symbol's execution mode, build a
  `TRADE_ACTION_DEAL` request with the exact position ticket and unique
  `client_tag` in `MqlTradeRequest.comment`, append `REQUEST_PREPARED`, then
  call `OrderSend` and append `ORDER_BOUND` after an accepted response.
- The close request uses `ORDER_FILLING_FOK`; Request/Instant execution modes
  allow FOK by definition, while Market/Exchange modes must advertise the FOK
  flag in `SYMBOL_FILLING_MODE`. Unsupported symbols fail closed before the
  intent is journaled or any close is sent.
- A per-instance pending-close guard prevents a second timed-close request
  while the first accepted request may still be executing.
- A failed append prevents the corresponding broker request. A rejected
  request leaves an unresolved prepared event and halts further requests in
  the current EA instance.
- `OnInit` acquires the same-host instance lock and invokes native startup
  recovery before restoring runtime quote snapshots or starting the timer.
  Recovery replays the journal, reads active and historical broker evidence,
  reconciles exact order/deal identities, appends missing events, replays
  again, and rebuilds CSV projections. Any ambiguity, unresolved request,
  inconsistent volume, or incomplete journal tail prevents arming.
- The timed-exit request now carries the generated `client_tag` in the
  documented `MqlTradeRequest.comment` field and the exact position ticket in
  `MqlTradeRequest.position`. Whether a specific broker preserves that
  comment in order/deal history still requires controlled demo verification.
- The pending-close guard is restored from validated journal and broker
  history during startup recovery. A crash between `REQUEST_PREPARED`,
  `OrderSend`, and `ORDER_BOUND` is recoverable only when the exact broker
  comment/ticket evidence is available; otherwise startup remains blocked.

Static Python checks cover include wiring, pre-send ordering, order binding,
fill-before-CSV ordering, persistent request IDs, native replay/reconciliation,
CSV rebuild, and fail-closed startup behavior. These checks are not MQL5
compilation or terminal execution. The EA remains disabled by default; no
runtime safety claim is made.

## Constraints

- Keep changes on `feat/mt5-xauusd-execution-collector`.
- PR #4 remains open and Draft.
- Do not merge PR #4 or alter `main` without explicit approval.
- Never send experimental orders on a real account.


### Cross-language binary wire vector

The Python writer and MQL5 writer must emit byte-identical records. This fixed
compatibility vector is the first acceptance case for the MQL5 implementation:

- Event object: `{"event_id":"WIRE-1","event_type":"REQUEST_PREPARED","event_time_utc":"2026-12-28T00:00:00Z"}`
- Canonical UTF-8 payload (sorted JSON keys, compact separators):
  `{"event":{"event_id":"WIRE-1","event_time_utc":"2026-12-28T00:00:00Z","event_type":"REQUEST_PREPARED"},"schema_version":1}`
- Payload length: `0x0000007a` (122 bytes)
- SHA-256: `2bc6c8a49dcb284a9f6db7c735ea0d6bc196f9fafba20a4c013b6616528396d9`
- Complete record: `0000007a:2bc6c8a49dcb284a9f6db7c735ea0d6bc196f9fafba20a4c013b6616528396d9:{"event":{"event_id":"WIRE-1","event_time_utc":"2026-12-28T00:00:00Z","event_type":"REQUEST_PREPARED"},"schema_version":1}` followed by one LF byte (`0x0a`).

MQL5 must use UTF-8 bytes for hashing and writing; a terminal-codepage string
conversion is not compatible. The Python test
`test_python_writer_matches_mql5_golden_wire_vector` pins this exact
record. `FileFlush` is required after each append, but it is not
claimed to provide the same crash-durability guarantee as Python `fsync`;
that boundary requires MT5 terminal crash/restart validation.


### MQL5 wire implementation progress (offline source only)

The branch now contains two MQL5 support headers:

- `mt5/Rava_Journal_Event.mqh` builds a fixed, lexically sorted event object.
  All event values are serialized as JSON strings to avoid locale-dependent
  numeric formatting. Its string quoting escapes JSON quotes, backslashes,
  and control characters while leaving ordinary Unicode text for UTF-8
  conversion.
- `mt5/Rava_Journal_Wire.mqh` wraps the event in schema version 1, converts
  the exact payload bytes to UTF-8, hashes those bytes with SHA-256, and writes
  the Python-compatible length/checksum framing followed by LF.
- Before appending, the writer checks that the existing file is empty or ends
  at an LF record boundary. It refuses to append behind a torn final record,
  because doing so would turn a recoverable incomplete tail into interior
  corruption.
- `mt5/tests/Rava_Journal_Wire_Golden.mq5` is an order-free MT5 Script for
  comparing the produced bytes with the pinned Python golden vector.
- `tests/strategy_spec/test_mt5_mql5_wire_source.py` performs offline static
  source-contract checks and verifies that the pinned vector is accepted by
  the Python journal reader.

The source-level tests do not compile or execute MQL5. `FileFlush` is the
documented MQL5 buffer-flush operation but does not expose a success return
value and is not asserted to provide Python `fsync`-equivalent crash
durability. Native startup replay and exact broker-history reconciliation
are now integrated in source, but actual terminal restart/crash behavior
remains unverified; no runtime safety claim is made.


### Offline CSV rebuild implementation

The Python journal module now provides `write_recovered_csvs(recovery, request_path, fill_path)` for deterministic regeneration of the request and fill CSV projections. It requires a complete replay result with no unresolved request IDs, validates every required column, writes UTF-8 with fixed field order and LF line endings, stages both files before replacement, flushes each staged file, and atomically replaces each destination individually. Repeating the export from the same replay produces byte-identical files. A crash between the two destination replacements can temporarily leave mixed generations; rerunning from the journal repairs both. The journal remains the only source of truth. The Python exporter remains an offline oracle; the EA has a separate native MQL5 CSV projection that is invoked by startup recovery.

Focused Python tests cover fixed headers, row content, byte-identical repeated exports, refusal to export unresolved recovery, incomplete rows, and identical destination paths. Native MQL5 CSV projection and startup invocation are covered by source-contract tests; they still require compilation and terminal execution.


### Python startup recovery gate (orchestration only)

The Python module now exposes `run_mt5_recovery_gate(...)`. It requires an explicit `history_complete=True` confirmation from its future MT5 adapter; absent payloads or unconfirmed history fail closed. On confirmed history it replays the journal, runs exact order/deal reconciliation, appends recovered events idempotently, replays the durable journal again, rebuilds both CSV projections, and returns `ready=True` only when no prepared request remains unresolved. It never submits an order. Four focused tests cover unconfirmed history, missing history payload, confirmed empty history, and a prepared request with no exact broker-order match.

This Python helper is an offline orchestration oracle, not the EA's production startup adapter. The EA now performs native replay and broker-history collection directly in `OnInit` through `RavaRunNativeStartupRecovery`. The helper's `ready=True` remains a unit-testable consistency result, not permission to trade; the EA still requires its default-disabled experiment switch and external MT5 validation.


### Native MQL5 CSV projection implementation (offline source only)

The branch now contains `mt5/Rava_Journal_Csv.mqh`. It projects the validated journal into the existing 14-column request and 24-column entry-fill schemas, plus the separate 20-column position-exit schema defined by v3:

- Request rows are reconstructed from `REQUEST_PREPARED` plus the exact `ORDER_BOUND` / `ORDER_RECOVERED` event for that local request.
- Each entry `DEAL_RECORDED` event produces its own fill row. Each `POSITION_EXIT_RECORDED` event produces its own independent exit row. Partial deals are not aggregated or collapsed.
- The exporter requires a successful native recovery state, zero unresolved requests, and no incomplete journal tail before writing.
- Headers and rows use fixed field order, RFC-style quote escaping, UTF-8 bytes, and LF line endings. Price fields use the active XAUUSD chart precision; lot and pip values use eight decimal places.
- All three projections are rendered and written to staging files before any existing CSV destination is replaced. Each destination replacement is a separate `FileMove`; the set is not transactionally atomic. If the process stops between replacements, the journal remains authoritative and the next complete recovery/export repairs all projections.
- MQL5 `FileFlush` has no success return value. The writer checks the number of bytes written and the staged file size, but this is not equivalent to Python `fsync` durability and remains subject to terminal crash/restart validation.

Restart-recovered deals preserve the raw broker `deal_time_msc` but keep `deal_time_utc` and the historical offset empty with `deal_time_utc_status="unknown"` when the historical offset cannot be proven. `event_time_utc` records the recovery observation time, not the execution time. CSV regeneration reuses those persisted fields so repeated exports remain deterministic.

The native exporter is now called by the EA startup recovery path after successful replay and exact broker reconciliation, before runtime timer work is enabled. These remain source-level changes only: no MetaEditor compile or MT5 terminal execution has been performed. The experiment switch remains disabled by default.
