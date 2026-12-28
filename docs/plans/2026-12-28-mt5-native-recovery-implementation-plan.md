# MT5 Native Journal Recovery Implementation Plan

> **For agentic workers:** Use the host's available task-by-task implementation workflow. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add native, deterministic, fail-closed journal replay and MT5 history reconciliation to the XAUUSD demo collector so a restart can recover exact request/order/deal relationships before the EA is allowed to arm.

**Architecture:** Implement the recovery path in MQL5, with a strict reader for the existing Python-compatible binary journal, a normalized snapshot of active and historical MT5 orders/deals, and exact-ID reconciliation. Rebuild the existing request/fill CSV projections from the journal only after reconciliation succeeds, then integrate the recovery result into `OnInit` and restore in-memory position snapshots. Keep the Python recovery implementation as the offline behavioral oracle and extend it where parity tests expose gaps.

**Tech Stack:** MQL5, existing `CTrade` EA, MQL5 file/trade-history APIs, Python 3 `unittest`, GitHub Actions.

## Global Constraints

- Work only on `feat/mt5-xauusd-execution-collector`; PR #4 remains open and Draft.
- Do not merge PR #4, change `main`, or alter parent PRs.
- Never submit an experimental order on a real account. Recovery itself must never send, modify, or close any order.
- Preserve `EnableDemoExperiments=false` as the default.
- Keep exact `XAUUSD` and demo-account restrictions.
- Keep the journal as the only source of truth; CSV files are derived projections.
- Match only by exact broker-visible client tag and exact order/deal ticket relationships. No fuzzy matching by time, price, volume, or side.
- Any ambiguous, contradictory, unavailable, or incomplete broker evidence must prevent arming.
- Preserve every partial fill as an independent deal record. Aggregate fill volume may not exceed requested volume; terminal/finalized orders must reconcile to requested volume within the existing (1e-8) tolerance.
- Do not store account login, passwords, tokens, or server credentials.
- No network, external process, Python runtime, or cloud dependency in the EA.
- Do not claim MQL5 compilation or terminal runtime validation until MetaEditor and an MT5 demo terminal have actually run the code.

---

### Task 1: Strict MQL5 journal reader and semantic replay

**Files:**
- Create: `mt5/Rava_Journal_Recovery.mqh`
- Modify: `mt5/Rava_Journal_Event.mqh`
- Modify: `strategy-spec/mt5_execution_journal.py`
- Test: `mt5/tests/Rava_Journal_Recovery_Golden.mq5`
- Test: `tests/strategy_spec/test_mt5_native_recovery_source.py`
- Test: `tests/strategy_spec/test_mt5_mql5_wire_source.py`
- Test: `tests/strategy_spec/test_mt5_execution_journal.py`

**Interfaces:**
- Consumes: `RavaJournalEvent`, `RAVA_JOURNAL_FILE`, `RAVA_JOURNAL_SCHEMA_VERSION`, and the existing 74-byte header / UTF-8 payload / LF record framing.
- Produces:
  - `bool RavaJournalReplay(RavaJournalReplayResult &result, string &reason)`
  - `bool RavaJournalValidateReplay(const RavaJournalReplayResult &result, string &reason)`
  - `RavaJournalReplayResult` contains the ordered event array, valid byte boundary, and an incomplete-final-record flag.
- Proposed replay record fields mirror the existing 24-field `RavaJournalEvent`; all event values remain strings.

- [ ] **Step 1: Add focused failing source and golden tests**

Add source assertions and an order-free MQL5 script covering:
1. A valid single-record WIRE golden vector.
2. Multiple valid records and preservation of append order.
3. Wrong length, malformed hexadecimal length, malformed checksum text, checksum mismatch, missing LF, unsupported schema version, malformed JSON, non-object envelope/event, and missing/duplicate event keys.
4. Exact duplicate event ID with identical content is idempotent; same ID with different content fails.
5. A short/incomplete final record is identified separately from corruption in an earlier complete record.
6. All five event types are accepted only with their existing event-specific required fields.
7. Escaped quotes, backslashes, control characters, Persian BMP text, and a non-BMP Unicode character round-trip correctly.
8. Python `append_event` refuses to append after an incomplete final record and leaves the original bytes unchanged.

- [ ] **Step 2: Verify the relevant failure**

Run: `python -m unittest discover -s tests/strategy_spec -p "test_mt5_native_recovery_source.py" -v`

Expected: the new source-contract tests fail because no MQL5 reader/replay implementation exists yet.

- [ ] **Step 3: Implement the minimum reader and replay**

Implement a bounded byte-oriented reader in `Rava_Journal_Recovery.mqh`:
1. Read the journal in binary mode; parse the 8-character hexadecimal payload length and 64-character lowercase SHA-256 digest.
2. Verify the payload byte count, SHA-256, UTF-8 decoding, exact envelope version, and terminating LF before accepting a complete record.
3. Parse the canonical JSON object strictly. Support JSON string escapes, including valid UTF-16 surrogate pairs; reject malformed escapes and duplicate keys rather than silently accepting ambiguous content.
4. Preserve event order and the full fixed event field set emitted by `Rava_Journal_Event.mqh`.
5. Distinguish an incomplete final append from any malformed complete/interior record. Do not silently rewrite, truncate, reset, or append behind an incomplete tail. If recovery would need to append while a torn tail exists, return not-ready and preserve the original journal.
6. Validate duplicate event IDs, duplicate local request IDs, request-to-order uniqueness, order-to-request uniqueness, deal-ticket uniqueness, legal event ordering, and the existing demo/XAUUSD event contract.
7. Keep the reader read-only. It must not call any trade operation.
8. Update Python `append_event` to detect a torn final record after replay and raise `MT5JournalError` rather than append behind it; add a regression test proving the journal bytes remain unchanged.

Update `Rava_Journal_Event.mqh` only where needed to make JSON string escaping correctly preserve Unicode surrogate pairs and to keep the serializer/parser field contract identical.

- [ ] **Step 4: Verify the focused pass**

Run: `python -m unittest discover -s tests/strategy_spec -p "test_mt5_native_recovery_source.py" -v`

Expected: all new source-contract tests pass. The MQL5 golden script must be present and compile/run later in MetaEditor; source assertions are not a substitute for that runtime check.

- [ ] **Step 5: Run the affected integration check**

Run:
```bash
python -m unittest discover -s tests/strategy_spec -p "test_mt5_mql5_wire_source.py" -v
python -m unittest discover -s tests/strategy_spec -p "test_mt5_execution_journal.py" -v
```

Expected: existing Python/MQL5 golden-wire and serializer tests remain green, and the torn-tail append regression passes.

- [ ] **Step 6: Commit the passing deliverable**

```bash
git add mt5/Rava_Journal_Recovery.mqh mt5/Rava_Journal_Event.mqh strategy-spec/mt5_execution_journal.py mt5/tests/Rava_Journal_Recovery_Golden.mq5 tests/strategy_spec/test_mt5_native_recovery_source.py tests/strategy_spec/test_mt5_mql5_wire_source.py tests/strategy_spec/test_mt5_execution_journal.py
git commit -m "feat: add native MT5 journal replay"
```

---

### Task 2: Normalize complete MT5 broker state

**Files:**
- Modify: `mt5/Rava_Journal_Recovery.mqh`
- Test: `mt5/tests/Rava_Journal_Recovery_Golden.mq5`
- Test: `tests/strategy_spec/test_mt5_native_recovery_source.py`
- Test: `tests/strategy_spec/test_mt5_recovery_gate.py` (Python reference parity)

**Interfaces:**
- Consumes: validated `RavaJournalReplayResult`.
- Produces:
  - `bool RavaCollectBrokerHistory(RavaBrokerSnapshot &snapshot, string &reason)`
  - `RavaBrokerSnapshot` contains normalized active orders, historical orders, and historical deals.
  - Order records include ticket, comment, symbol, order side/type, initial volume, state, magic number, and active/history origin.
  - Deal records include deal ticket, originating order ticket, symbol, deal side/type, actual volume, execution price, millisecond timestamp, and magic number.

- [ ] **Step 1: Add focused failing tests**

Add source assertions and Python parity fixtures for:
1. `HistorySelect(0, TimeCurrent())` failure.
2. Successful selection with zero history rows.
3. Active pending orders discovered independently from historical orders.
4. Historical orders and deals enumerated without resetting the selected history lists during iteration.
5. Failed property reads and zero tickets.
6. Unrelated symbols/magic numbers ignored for collector matching, while matching-tag records with conflicting metadata halt.
7. Multiple broker records with the same client tag remain visible as an ambiguity, not silently deduplicated.

- [ ] **Step 2: Verify the relevant failure**

Run: `python -m unittest discover -s tests/strategy_spec -p "test_mt5_native_recovery_source.py" -v`

Expected: the tests fail until the native history collector and its required API calls exist.

- [ ] **Step 3: Implement the broker snapshot adapter**

Use the documented MT5 APIs:
- `OrdersTotal` / `OrderGetTicket` for current active orders.
- `HistorySelect` followed by `HistoryOrdersTotal` / `HistoryOrderGetTicket` for historical orders.
- `HistoryDealsTotal` / `HistoryDealGetTicket` for historical deals.

Do not call `HistoryOrderSelect` or `HistoryDealSelect` while iterating the selected global lists; those selection calls can reset the lists. Check every ticket and required property read. Normalize buy/sell consistently from the corresponding order/deal enum values. Preserve initial requested order volume separately from deal fill volumes. Use the broker comment exactly as returned; do not trim, case-fold, or repair it for correlation.

The history query must cover the available account history from the earliest supported time through current server time. A successful `HistorySelect` means the API call succeeded, not that the broker retained every historical record ever created. Missing evidence for a prepared request therefore remains unresolved.

- [ ] **Step 4: Verify the focused pass**

Run: `python -m unittest discover -s tests/strategy_spec -p "test_mt5_native_recovery_source.py" -v`

Expected: source assertions prove active and historical order/deal enumeration, explicit selection-failure handling, and property-read checks are present.

- [ ] **Step 5: Run the affected integration check**

Run: `python -m unittest discover -s tests/strategy_spec -p "test_mt5_recovery_gate.py" -v`

Expected: Python reference fixtures remain green and continue to model failed history acquisition separately from confirmed empty history.

- [ ] **Step 6: Commit the passing deliverable**

```bash
git add mt5/Rava_Journal_Recovery.mqh mt5/tests/Rava_Journal_Recovery_Golden.mq5 tests/strategy_spec/test_mt5_native_recovery_source.py tests/strategy_spec/test_mt5_recovery_gate.py
git commit -m "feat: normalize MT5 order and deal history"
```

---

### Task 3: Exact request/order/deal reconciliation and restart state

**Files:**
- Modify: `mt5/Rava_Journal_Recovery.mqh`
- Modify: `mt5/Rava_Journal_Event.mqh`
- Modify: `mt5/Rava_XAUUSD_Demo_Execution_Collector.mq5`
- Test: `tests/strategy_spec/test_mt5_native_recovery_source.py`
- Test: `tests/strategy_spec/test_mt5_ea_journal_integration.py`
- Test: `tests/strategy_spec/test_mt5_recovery_gate.py`

**Interfaces:**
- Consumes: `RavaJournalReplayResult` and `RavaBrokerSnapshot`.
- Produces:
  - `bool RavaReconcileExecutionHistory(const RavaJournalReplayResult &journal, const RavaBrokerSnapshot &broker, RavaRecoveryResult &result, string &reason)`
  - `RavaRecoveryResult` includes readiness, unresolved request IDs, reconstructed quote snapshots, pending timed-exit state, and recovered experiment-role metadata.
  - `bool RavaAppendRecoveredOrder(const RavaJournalEvent &prepared, const ulong order_ticket)`
  - `bool RavaAppendRecoveredDeal(const RavaJournalEvent &prepared, const RavaBrokerDeal &deal, const ulong order_ticket)`

- [ ] **Step 1: Add focused failing tests**

Cover:
1. Prepared request matched to exactly one order by exact client tag.
2. Already-bound request matched only to its exact recorded order ticket, with exact comment verification.
3. No match remains unresolved; two matches halt.
4. Wrong comment, symbol, side, initial volume, magic number, or ticket relationship halts.
5. One order with several partial deals produces one recovered event per distinct deal ticket.
6. Existing identical deal records are not appended again; conflicting price, volume, time, or order ticket halts.
7. Duplicate deal tickets in broker history halt.
8. Aggregate overfill halts; an active/unfinished partial order remains partial; a terminal order with underfilled aggregate volume halts.
9. Repeated recovery emits no duplicate event IDs and does not change journal bytes after the first successful recovery.
10. Entry and timed-exit requests are distinguished by their persisted `role`; an already-active timed-exit order restores the pending-close guard.
11. An open collector position restores its original quote snapshot so subsequent fills are not silently discarded after restart.

- [ ] **Step 2: Verify the relevant failure**

Run: `python -m unittest discover -s tests/strategy_spec -p "test_mt5_native_recovery_source.py" -v`

Expected: tests fail because no native exact-history reconciler or restart snapshot restoration exists.

- [ ] **Step 3: Implement exact reconciliation**

For every `REQUEST_PREPARED` event:
1. If an order ticket is already journaled, inspect only that ticket and require its exact comment to equal the stored client tag.
2. Otherwise, search active and historical orders for the exact client tag. Require exactly one match.
3. Verify exact `XAUUSD`, buy/sell direction, matching magic number, and initial volume equal to the prepared request within (1e-8).
4. Append deterministic `ORDER_RECOVERED` only when no binding event already exists.
5. Associate each broker deal only through its exact originating order ticket. Verify symbol, side, ticket, positive finite price/volume, non-negative millisecond time, and uniqueness.
6. Append one deterministic `DEAL_RECORDED` per missing deal ticket, preserving each partial fill independently.
7. Verify aggregate fill volume for each order. Active/incomplete orders may remain partial. When MT5 reports a terminal order state, append `REQUEST_STATE(state="finalized")`; the existing semantic contract then rejects underfill and overfill rather than treating a canceled/expired partial as a complete sample.
8. Any unresolved prepared request, ambiguous match, missing property, or conflicting event leaves `ready=false`.

Reconstruct `QuoteSnapshot` entries from each prepared request plus its recovered order binding. Restore the pending timed-exit guard when a matching active exit order exists. Do not fabricate snapshots for deals without a corresponding prepared request and exact order mapping.

- [ ] **Step 4: Verify the focused pass**

Run: `python -m unittest discover -s tests/strategy_spec -p "test_mt5_native_recovery_source.py" -v`

Expected: all new exact-match, duplicate, partial-fill, terminal-underfill, and restart-state assertions pass.

- [ ] **Step 5: Run the affected integration check**

Run:
```bash
python -m unittest discover -s tests/strategy_spec -p "test_mt5_ea_journal_integration.py" -v
python -m unittest discover -s tests/strategy_spec -p "test_mt5_recovery_gate.py" -v
```

Expected: the EA continues to write REQUEST_PREPARED before requests, ORDER_BOUND after acceptance, and DEAL_RECORDED before fill export; Python reference tests remain green.

- [ ] **Step 6: Commit the passing deliverable**

```bash
git add mt5/Rava_Journal_Recovery.mqh mt5/Rava_Journal_Event.mqh mt5/Rava_XAUUSD_Demo_Execution_Collector.mq5 tests/strategy_spec/test_mt5_native_recovery_source.py tests/strategy_spec/test_mt5_ea_journal_integration.py tests/strategy_spec/test_mt5_recovery_gate.py
git commit -m "feat: reconcile MT5 journal with broker history"
```

---

### Task 4: Deterministic native CSV reconstruction

**Files:**
- Create: `mt5/Rava_Journal_Csv.mqh`
- Modify: `mt5/Rava_Journal_Recovery.mqh`
- Test: `mt5/tests/Rava_Journal_Recovery_Golden.mq5`
- Test: `tests/strategy_spec/test_mt5_native_recovery_source.py`
- Test: `tests/strategy_spec/test_mt5_recovery_csv_export.py`

**Interfaces:**
- Consumes: validated replay events and a fully recovered `RavaRecoveryResult`.
- Produces:
  - `bool RavaRebuildRequestCsv(const RavaJournalReplayResult &journal, string &reason)`
  - `bool RavaRebuildFillCsv(const RavaJournalReplayResult &journal, string &reason)`
  - `bool RavaRebuildRecoveredCsvs(const RavaJournalReplayResult &journal, string &reason)`

- [ ] **Step 1: Add focused failing tests**

Cover:
1. Exact existing request and fill headers and column order.
2. Multiple partial deals produce multiple fill rows, each exactly once.
3. Repeated rebuilds produce byte-identical files.
4. CSV fields containing commas, quotes, CR/LF, and Unicode are escaped correctly.
5. Failed recovery does not truncate or overwrite either existing CSV.
6. Failure writing either projection prevents readiness; the next successful rebuild repairs both projections from the journal.
7. Missing required journal fields or unresolved requests prevent export.

- [ ] **Step 2: Verify the relevant failure**

Run: `python -m unittest discover -s tests/strategy_spec -p "test_mt5_native_recovery_source.py" -v`

Expected: source-contract tests fail until the native exporter is implemented.

- [ ] **Step 3: Implement the native exporter**

Create `Rava_Journal_Csv.mqh` with the exact field order already pinned in `_REQUEST_FIELDS` and `_FILL_FIELDS` in `strategy-spec/mt5_execution_journal.py`. Generate rows from journal events, never from pre-existing CSV contents. Use a binary UTF-8 writer with standard CSV quoting and LF line endings so broker/account labels are not corrupted by the terminal code page. Pin numeric formatting in golden fixtures: price values use the symbol's configured digits; lot volumes use eight decimal places; millisecond deal timestamps remain exact integers.

Only begin export after journal and broker reconciliation is complete. If any row cannot be rendered or either file cannot be fully written/flushed, return failure and keep the EA unarmed. The journal remains authoritative; a subsequent startup reruns both exports to repair a partial projection update.

- [ ] **Step 4: Verify the focused pass**

Run: `python -m unittest discover -s tests/strategy_spec -p "test_mt5_native_recovery_source.py" -v`

Expected: all native CSV source-contract and field-order checks pass.

- [ ] **Step 5: Run the affected integration check**

Run: `python -m unittest discover -s tests/strategy_spec -p "test_mt5_recovery_csv_export.py" -v`

Expected: Python exporter behavior and golden CSV semantics remain green.

- [ ] **Step 6: Commit the passing deliverable**

```bash
git add mt5/Rava_Journal_Csv.mqh mt5/Rava_Journal_Recovery.mqh mt5/tests/Rava_Journal_Recovery_Golden.mq5 tests/strategy_spec/test_mt5_native_recovery_source.py tests/strategy_spec/test_mt5_recovery_csv_export.py
git commit -m "feat: rebuild MT5 CSV exports from journal"
```

---

### Task 5: Gate EA startup on native recovery and restore runtime state

**Files:**
- Modify: `mt5/Rava_XAUUSD_Demo_Execution_Collector.mq5`
- Modify: `mt5/Rava_Journal_Recovery.mqh`
- Test: `tests/strategy_spec/test_mt5_ea_journal_integration.py`
- Test: `tests/strategy_spec/test_mt5_native_recovery_source.py`
- Test: `mt5/tests/Rava_Journal_Recovery_Golden.mq5`

**Interfaces:**
- Consumes: `RavaJournalReplay`, `RavaCollectBrokerHistory`, `RavaReconcileExecutionHistory`, and `RavaRebuildRecoveredCsvs`.
- Produces: a single startup orchestration function:
  - `bool RavaRunNativeStartupRecovery(RavaRecoveryResult &result, string &reason)`

- [ ] **Step 1: Add focused failing integration tests**

Assert that:
1. `OnInit` invokes native recovery before `LoadPersistentCount`, `EventSetTimer`, or any path that can submit an experiment.
2. `EnableDemoExperiments=false` still returns safely without enabling any order workflow.
3. A missing journal is treated as an empty journal only when file inspection succeeds.
4. Any journal parse, history selection, property read, matching, append, or CSV export failure returns `INIT_FAILED`.
5. No unresolved request or active timed-exit ambiguity can arm the EA.
6. Successful recovery restores quote snapshots and pending-close state before the timer starts.
7. Recovery code contains no `OrderSend`, `CTrade.Buy`, `CTrade.Sell`, `PositionClose`, or other trade-submission calls.

- [ ] **Step 2: Verify the relevant failure**

Run: `python -m unittest discover -s tests/strategy_spec -p "test_mt5_ea_journal_integration.py" -v`

Expected: new assertions fail because `OnInit` still refuses all non-empty journals and does not call native recovery.

- [ ] **Step 3: Integrate the recovery gate**

Replace only the temporary prior-journal refusal with this ordered startup flow:
1. If experiments are disabled, retain the current safe no-order return.
2. Validate demo account, exact XAUUSD chart, and explicit collector configuration.
3. Run native journal replay.
4. Acquire active orders and selected broker history; any failed API call or required property read fails closed.
5. Reconcile exact order/deal state and append missing recovery events.
6. Re-read/revalidate the journal after appends.
7. Rebuild both CSV projections.
8. Restore `g_snapshots`, `g_timed_close_submitted`, and any required experiment state.
9. Load and validate persistent experiment count/cooldown.
10. Only then configure the timer and report the collector armed.

Do not alter the existing default-disabled input or any real-account guard. Recovery must not call trading APIs that submit or modify orders.

- [ ] **Step 4: Verify the focused pass**

Run: `python -m unittest discover -s tests/strategy_spec -p "test_mt5_ea_journal_integration.py" -v`

Expected: all startup-ordering and no-trade-call assertions pass.

- [ ] **Step 5: Run the complete Python suite**

Run: `python -m unittest discover -s tests/strategy_spec -v`

Expected: all repository Python tests pass, including the existing 165-test baseline plus the new recovery tests.

- [ ] **Step 6: Commit the passing deliverable**

```bash
git add mt5/Rava_XAUUSD_Demo_Execution_Collector.mq5 mt5/Rava_Journal_Recovery.mqh tests/strategy_spec/test_mt5_ea_journal_integration.py tests/strategy_spec/test_mt5_native_recovery_source.py mt5/tests/Rava_Journal_Recovery_Golden.mq5
git commit -m "feat: gate MT5 startup on native recovery"
```

---

## Required verification before enabling experiments

The offline Python suite and source-contract tests are necessary but not sufficient. Before setting `EnableDemoExperiments=true` in any MT5 terminal:
1. Compile the EA and both order-free MQL5 golden scripts in MetaEditor with zero errors and warnings reviewed.
2. Run the golden scripts against the exact journal wire vectors and verify byte-for-byte output.
3. On an MT5 demo account only, test an empty journal, clean restart, restart after REQUEST_PREPARED, restart after broker acceptance but before ORDER_BOUND, restart after one or more partial fills, active timed exit, completed exit, malformed checksum, incomplete final append, and broker history unavailable.
4. Verify repeated restarts do not duplicate order/deal journal events or CSV rows.
5. Verify the EA never submits a new experiment while any request remains unresolved.
6. Keep the experiment switch disabled until all above checks have been recorded.

The current environment has no MetaEditor/Windows MT5 terminal access, so these compile/runtime checks remain an explicit external acceptance gate; static source tests must never be reported as equivalent.

## Unresolved externally observable decisions

- **Broker comment retention:** whether the selected MT5 broker preserves the full client tag unchanged on both entry and timed-exit order history. Recommendation: treat any truncation or rewrite as an unresolved request and halt; never fall back to fuzzy matching.
- **History retention:** the exact minimum broker history retention period is not controlled by the EA. Recommendation: query the broadest available history and fail closed whenever an older prepared request has no exact match.
- **Terminal-state policy:** the existing semantic contract treats `REQUEST_STATE(state="finalized")` as requiring exact requested-volume reconciliation. This plan recommends using it only after MT5 reports a terminal order state; terminal underfill remains a hard failure, not a valid partial sample.
- **Historical server-time offset:** `DEAL_TIME_MSC` is preserved exactly. Conversion to UTC for the CSV timestamp must use the existing server/GMT offset helper and be documented as potentially ambiguous across broker DST changes; do not alter the raw millisecond timestamp.
- **CSV numeric precision:** recommendation is symbol digits for price values and eight decimal places for lot volumes, pinned by golden fixtures. Python/MQL5 output should match semantically and deterministically; byte-for-byte parity is required for the journal wire format, not assumed for CSV until the fixtures establish it.

## Reference documentation

- [MQL5 HistorySelect](https://www.mql5.com/en/docs/trading/historyselect)
- [MQL5 HistoryOrderGetTicket](https://www.mql5.com/en/docs/trading/historyordergetticket)
- [MQL5 HistoryOrdersTotal](https://www.mql5.com/en/docs/trading/historyorderstotal)
- [MQL5 HistoryDealGetTicket](https://www.mql5.com/en/docs/trading/historydealgetticket)
- [MQL5 OrderGetTicket](https://www.mql5.com/en/docs/trading/ordergetticket)
- [MQL5 OrderGetString](https://www.mql5.com/en/docs/trading/ordergetstring)
- [MQL5 OrderGetInteger](https://www.mql5.com/en/docs/trading/ordergetinteger)
- [MQL5 Deal Properties](https://www.mql5.com/en/docs/constants/tradingconstants/dealproperties)
- [MQL5 File Functions](https://www.mql5.com/en/docs/files)
