# MT5 Collector Lock and Timestamp Integrity Implementation Plan

> **For agentic workers:** Execute task-by-task in RED-GREEN order. Keep the work on feat/mt5-xauusd-execution-collector. Do not merge the PR.

**Goal:** Prevent duplicate collector instances on one host and preserve the distinction between broker-server deal time, journal observation time, and proven execution UTC.

**Architecture:** Add a host-wide exclusive common-file handle held for the EA lifetime. Upgrade the append-only journal reader/writer to schema v2 while retaining strict schema-v1 replay. Live-captured deals persist their UTC and observed server offset; recovered deals without persisted UTC retain raw server time and explicitly report UTC as unknown. CSV is a deterministic projection of these distinct timestamps.

**Tech Stack:** MQL5, Python 3.12+, unittest, Termux local CI/CD. GitHub Actions is non-authoritative for this project.

## Global Constraints

- Work only on feat/mt5-xauusd-execution-collector; leave main untouched.
- Keep PR #4 open and Draft; never merge it.
- EnableDemoExperiments remains false by default. Do not send orders or enable experiments.
- Exact demo account and exact XAUUSD guards remain unchanged.
- Recovery remains read-only with respect to trading; no OrderSend, Buy, Sell, or PositionClose from recovery code.
- No credentials, account login, password, tokens, or account identifiers in lock files or journal metadata.
- No fuzzy timestamp/price/volume correlation.
- Preserve schema-v1 readability and never fabricate historical UTC.
- Every behavior change follows a demonstrated failing test before production code.
- Python source tests complement but do not replace MetaEditor compilation and MT5 runtime validation.
- Do not claim MQL5 compilation or two-terminal lock validation unless actually run in MT5.

---

### Task 1: Exclusive host-wide collector lock

**Files:**
- Create: mt5/Rava_Execution_Lock.mqh
- Modify: mt5/Rava_XAUUSD_Demo_Execution_Collector.mq5
- Test: tests/strategy_spec/test_mt5_execution_lock_source.py
- Modify: tests/strategy_spec/test_mt5_ea_journal_integration.py

**Interfaces:**
- RavaExecutionLockAcquire(int &handle, string &reason) returns true only when the exclusive FILE_COMMON handle is acquired.
- RavaExecutionLockRelease(int &handle) closes a valid handle and resets it to INVALID_HANDLE.
- EA global lock handle owns the lock from before startup recovery until OnDeinit.

- [ ] **Step 1: Add focused failing tests**

Add source-contract tests asserting:
1. lock helper uses FILE_COMMON, FILE_READ, FILE_WRITE, FILE_BIN;
2. neither FILE_SHARE_READ nor FILE_SHARE_WRITE is present in the lock open flags;
3. successful acquisition preserves the handle; release calls FileClose and resets it;
4. enabled OnInit acquires the lock before RavaRunNativeStartupRecovery and before EventSetTimer;
5. every post-acquisition OnInit failure releases the handle;
6. OnDeinit releases the lock;
7. disabled mode still returns before acquiring the lock and does not start recovery/timer.

- [ ] **Step 2: Verify red**

Run: python -m unittest tests.strategy_spec.test_mt5_execution_lock_source tests.strategy_spec.test_mt5_ea_journal_integration -v
Expected: the new lock tests fail because the lock helper and OnInit ownership integration do not yet exist; existing integration tests remain otherwise green.

- [ ] **Step 3: Implement minimum lock behavior**

Create the helper around a fixed common-files filename. Do not delete the file. Hold the returned handle globally. Acquire only after the disabled-mode early return and configuration validation, but before journal recovery. On every subsequent failure path close the handle before returning INIT_FAILED. Close it in OnDeinit. If the handle is invalid when a timer callback is about to proceed, halt without submitting new work.

- [ ] **Step 4: Verify focused green**

Run: python -m unittest tests.strategy_spec.test_mt5_execution_lock_source tests.strategy_spec.test_mt5_ea_journal_integration -v
Expected: all focused tests pass.

- [ ] **Step 5: Run affected integration suite**

Run: python -m unittest discover -s tests/strategy_spec -p "test_mt5_*source.py" -v
Expected: all native source-contract tests pass. This does not prove real cross-terminal exclusivity.

- [ ] **Step 6: Commit**

Commit message: feat: add exclusive MT5 collector lock

---

### Task 2: Schema-v2 event model and Python journal replay

**Files:**
- Modify: strategy-spec/mt5_execution_journal.py
- Modify: mt5/Rava_Journal_Event.mqh
- Modify: mt5/Rava_Journal_Wire.mqh
- Modify: mt5/Rava_Journal_Recovery.mqh
- Test: tests/strategy_spec/test_mt5_journal_timestamp_integrity.py
- Modify: tests/strategy_spec/test_mt5_native_recovery_source.py

**Interfaces:**
- Schema v1 preserves each existing boundary exactly: Python semantic replay requires its current 23 fields and treats `state` as optional; the native MQL5 canonical event wire carries 24 fields including `state`. Schema v2 adds four timestamp-provenance fields to the native wire and extends Python semantic validation without retroactively requiring `state` in legacy Python rows.
- Schema v2 adds server_utc_offset_seconds, deal_time_utc, deal_server_utc_offset_seconds, and deal_time_utc_status.
- New appends emit schema v2; replay accepts v1 and v2.
- DEAL_RECORDED status is observed only when deal UTC and the deal-capture offset are both present and validated; recovered records without historical UTC use unknown and empty UTC/offset fields.

- [ ] **Step 1: Add focused failing tests**

Test v1 replay compatibility; v2 REQUEST_PREPARED offset validation; v2 DEAL_RECORDED observed UTC round-trip; unknown recovered deal acceptance with raw deal_time_msc preserved; malformed offset rejection; observed status with missing UTC rejection; unknown status with fabricated UTC rejection; and canonical schema version/key ordering.

- [ ] **Step 2: Verify red**

Run: python -m unittest tests.strategy_spec.test_mt5_journal_timestamp_integrity -v
Expected: tests fail because the current parser only accepts the v1 field contract and has no explicit deal UTC status.

- [ ] **Step 3: Implement minimum replay/schema behavior**

Keep a strict v1 parser path with the exact existing key order and v1 semantic rules. Add a v2 path with the four explicit timestamp metadata fields. The Python replay result must preserve raw deal_time_msc, event_time_utc (journal observation time), deal_time_utc, deal_server_utc_offset_seconds, and deal_time_utc_status independently. Validate offsets as signed base-10 integer seconds in a bounded civil-offset range (−14h through +14h). Validate observed UTC using the existing canonical YYYY-MM-DDTHH:MM:SSZ rule. For unknown status, require empty UTC and empty deal offset. Do not infer deal UTC from the request-time offset. New appends use v2 only.

- [ ] **Step 4: Verify focused green**

Run: python -m unittest tests.strategy_spec.test_mt5_journal_timestamp_integrity -v
Expected: all timestamp replay tests pass.

- [ ] **Step 5: Run journal regression suite**

Run: python -m unittest tests.strategy_spec.test_mt5_execution_journal tests.strategy_spec.test_mt5_journal_reconciliation tests.strategy_spec.test_mt5_journal_timestamp_integrity -v
Expected: existing journal/reconciliation behavior and new v1/v2 timestamp behavior all pass.

- [ ] **Step 6: Commit**

Commit message: feat: version MT5 journal timestamp metadata

---

### Task 3: Native MQL5 schema-v2 reader and deal timestamp capture/recovery

**Files:**
- Modify: mt5/Rava_Journal_Event.mqh
- Modify: mt5/Rava_Journal_Wire.mqh
- Modify: mt5/Rava_Journal_Recovery.mqh
- Modify: mt5/Rava_XAUUSD_Demo_Execution_Collector.mq5
- Modify: mt5/tests/Rava_Journal_Recovery_Golden.mq5
- Modify: tests/strategy_spec/test_mt5_native_recovery_source.py
- Modify: tests/strategy_spec/test_mt5_ea_journal_integration.py

**Interfaces:**
- RavaJournalEvent carries the schema-v2 timestamp metadata.
- Native replay branches by envelope schema version and validates the exact matching field set.
- Live OnTradeTransaction DEAL_RECORDED events persist deal UTC and observed deal offset.
- Native restart reconciliation writes recovered DEAL_RECORDED with raw server milliseconds and unknown UTC metadata; it never uses the current offset or request offset to invent execution UTC.

- [ ] **Step 1: Add focused failing source tests**

Assert schema-v1 and v2 parser paths; exact v2 keys and schema constant; event-specific validation for observed/unknown metadata; OnTradeTransaction captures deal offset and UTC before append; recovery path emits unknown UTC without calling RavaRecoveryDealTimestampUtc; and recovery remains free of trading APIs.

- [ ] **Step 2: Verify red**

Run: python -m unittest tests.strategy_spec.test_mt5_native_recovery_source tests.strategy_spec.test_mt5_ea_journal_integration -v
Expected: new assertions fail on missing schema-v2 fields and the current recovery conversion that uses the current server/GMT offset.

- [ ] **Step 3: Implement native behavior**

Update event struct/serializer and reader while preserving canonical v1 replay. For v2, enforce exact sorted keys and envelope version. Capture the deal's server timestamp, current observed offset, and derived UTC in one live event. For recovery-created deal events, preserve deal_time_msc, set UTC/offset empty, status unknown, and set event_time_utc to recovery observation time. Remove the current-offset historical conversion helper once all call sites are migrated.

- [ ] **Step 4: Verify focused green**

Run: python -m unittest tests.strategy_spec.test_mt5_native_recovery_source tests.strategy_spec.test_mt5_ea_journal_integration -v
Expected: all focused source-contract tests pass.

- [ ] **Step 5: Run journal and native integration regressions**

Run: python -m unittest tests.strategy_spec.test_mt5_journal_timestamp_integrity tests.strategy_spec.test_mt5_native_recovery_source tests.strategy_spec.test_mt5_ea_journal_integration -v
Expected: all tests pass, with existing recovery ordering and fail-closed behavior unchanged.

- [ ] **Step 6: Commit**

Commit message: feat: preserve MT5 deal timestamp certainty in recovery

---

### Task 4: CSV timestamp provenance

**Files:**
- Modify: mt5/Rava_Journal_Csv.mqh
- Modify: strategy-spec/mt5_execution_collector.py
- Modify: strategy-spec/mt5_execution_journal.py
- Modify: tests/strategy_spec/test_mt5_native_recovery_source.py
- Modify: tests/strategy_spec/test_mt5_execution_collector.py
- Modify: tests/strategy_spec/test_mt5_journal_timestamp_integrity.py
- Modify: mt5/tests/Rava_Journal_Recovery_Golden.mq5

**Interfaces:**
- Preserve CSV timestamp as journal observation time for compatibility.
- Add deal_time_utc, deal_server_utc_offset_seconds, and deal_time_utc_status to fill CSV rows.
- Preserve deal_time_msc unchanged.
- Time-of-day cohort analysis must only use observed deal_time_utc; unknown values remain unavailable, never silently replaced by timestamp or current offset.

- [ ] **Step 1: Add focused failing tests**

Test exact new CSV field order in Python and MQL5; observed fill projection; unknown recovered fill projection with empty UTC/offset; raw deal_time_msc unchanged; and adapter behavior that excludes unknown execution UTC from time-of-day cohort fields while retaining price/volume observations.

- [ ] **Step 2: Verify red**

Run: python -m unittest tests.strategy_spec.test_mt5_journal_timestamp_integrity tests.strategy_spec.test_mt5_execution_collector -v
Expected: new tests fail because the existing fill CSV contract has only 21 fields and does not expose timestamp certainty.

- [ ] **Step 3: Implement CSV projection**

Increase the fill contract by exactly three fields and update both language contracts together. Keep timestamp equal to event_time_utc. Put the exact persisted execution UTC, deal offset, and status in their own columns. Update CSV normalizers to validate status consistency and retain unknown UTC as empty. Do not drop a valid fill solely because execution UTC is unknown.

- [ ] **Step 4: Verify focused green**

Run: python -m unittest tests.strategy_spec.test_mt5_journal_timestamp_integrity tests.strategy_spec.test_mt5_execution_collector -v
Expected: all CSV and adapter tests pass.

- [ ] **Step 5: Run CSV and native source regressions**

Run: python -m unittest tests.strategy_spec.test_mt5_execution_collector tests.strategy_spec.test_mt5_native_recovery_source tests.strategy_spec.test_mt5_journal_timestamp_integrity -v
Expected: all affected tests pass.

- [ ] **Step 6: Commit**

Commit message: feat: export MT5 deal timestamp provenance

---

### Task 5: Final audit, documentation, and verification

**Files:**
- Modify: strategy-spec/docs/mt5-execution-collector.md
- Modify: PR #4 description after verified status is known.

- [ ] **Step 1: Audit implementation against the design**

Check every lock acquisition/release path, disabled-mode path, journal v1/v2 parse path, live and recovered deal metadata, CSV column order, and all no-trading recovery boundaries.

- [ ] **Step 2: Run full Python suite**

Run: python -m unittest discover -s tests/strategy_spec -p "test_*.py" -v
Expected: complete suite passes with zero failures.

- [ ] **Step 3: Record local CI evidence**

Use the full test output produced in Termux as the authoritative CI evidence. Record the exact commit, command, test count, and exit status. GitHub Actions may be inspected for supplemental information, but its result must not replace or override Termux evidence when runner logs/steps are unavailable.

- [ ] **Step 4: Refresh documentation and PR body**

Replace obsolete restart-recovery claims and stale test counts with exact current implementation status. Clearly label MQL5 compilation, two-terminal lock contention, and MT5 demo runtime as unverified until run in MetaEditor/MT5.

- [ ] **Step 5: Final verification and commit**

Re-fetch every changed file and PR metadata. Confirm PR #4 is still open, Draft, and unmerged; confirm EnableDemoExperiments=false. Commit only verified changes.

## External validation gate

The current development environment has no verified MetaEditor/MT5 runtime. Before enabling any demo experiment, a Windows/MetaEditor environment must compile the EA and run:
1. Two separate MT5 terminal installations on the same host; second EA instance must fail before recovery/timer while the first holds the lock.
2. Close/crash first terminal; second instance must acquire the lock.
3. Restart recovery with a previously journaled live fill and an unjournaled recovered fill; observed UTC and unknown UTC must remain distinct in rebuilt CSV.
4. Verify no trade action occurs during recovery and the EA input remains disabled until all broker-specific settings are reviewed.

## Review focus

- Cross-terminal lock semantics and all OnInit early-return release paths.
- File handle ownership and no deletion/replacement of the lock file.
- Exact v1/v2 wire-format compatibility and canonical key ordering.
- No accidental current-offset conversion of historical broker timestamps.
- CSV observation time vs execution UTC semantics.
- Unknown-UTC fills remain usable for price/volume research but excluded from time cohorts.
- No new trading path, no change to default disarmed state, no live-account order capability.
