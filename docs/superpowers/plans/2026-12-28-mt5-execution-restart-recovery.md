# MT5 Execution Collector Restart Recovery Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make the MT5 demo collector recover request/order/deal relationships after EA restart without losing or duplicating slippage observations.

**Architecture:** A versioned append-only local journal is the source of truth; CSV files are derived exports. Startup replays the journal and reconciles it with MT5 active orders and history using exact correlation comments and broker ticket IDs only. Ambiguous or incomplete recovery blocks new experiments and excludes uncertain fills from analysis.

**Tech Stack:** MQL5 Expert Advisor, Python 3 standard library, existing unittest suite.

**Spec:** `strategy-spec/docs/mt5-execution-recovery-design.md`

## Global Constraints

- Work only on `feat/mt5-xauusd-execution-collector`; PR #4 remains open and Draft; never merge or modify `main`.
- Demo-only; exact `XAUUSD`; `EnableDemoExperiments=false` remains the default.
- Never store account login, passwords, tokens, or server credentials.
- No heuristic matching by approximate time, price, volume, or side.
- Do not claim MQL5 runtime verification until MetaEditor compilation and MT5 demo testing actually occur.
- Use Python unittest; do not rely on GitHub Actions availability.

## Review Focus

- Crash after broker accepts request but before local order binding: exact comment reconciliation must recover it or leave it unresolved.
- Repeated transaction/history delivery: one deal ticket must produce at most one observation.
- Same comment on multiple orders or conflicting ticket bindings: halt new experiments.
- Truncated final journal append versus corruption in the middle: only a provably incomplete tail may be ignored.
- Partial fill with missing/incomplete history: retain unresolved/partial state; never mark complete or export a false completed observation.

---

### Task 1: Versioned append-only journal

**Files:**
- Modify: `strategy-spec/mt5_execution_journal.py`
- Test: `tests/strategy_spec/test_mt5_execution_journal.py`

**Interfaces:**
- Provide `append_event(path, event) -> None`, `replay_journal(path) -> list[dict]`, and deterministic validation/replay errors.
- Preserve compatibility with the current journal API unless tests show a necessary migration; update callers in the same task.

- [ ] Add failing tests for versioned event framing, incomplete trailing append recovery, middle-record corruption rejection, and conflicting duplicate event IDs.
- [ ] Run the focused journal tests and confirm the expected failures.
- [ ] Implement append/flush and replay with explicit schema version and integrity framing; do not silently reset a corrupt journal.
- [ ] Run `python -m unittest tests.strategy_spec.test_mt5_execution_journal -v` and confirm pass.
- [ ] Commit the journal implementation and tests.

### Task 2: Idempotent request/order/deal reconciliation in Python

**Files:**
- Modify: `strategy-spec/mt5_execution_journal.py`
- Modify: `strategy-spec/mt5_execution_collector.py`
- Test: `tests/strategy_spec/test_mt5_execution_journal.py`
- Test: `tests/strategy_spec/test_mt5_batch_integrity.py`

**Interfaces:**
- Add `reconcile_execution_history(journal_events, mt5_orders, mt5_deals) -> RecoveryResult`.
- RecoveryResult must distinguish recovered, partial, unresolved, and halted states and return only newly accepted deal observations.
- Use exact correlation comment and existing order/deal tickets; deduplicate by deal ticket.

- [ ] Add failing tests for exact comment recovery, no-match unresolved state, multiple-match halt, duplicate deal idempotency, conflicting duplicate deal, and partial-fill under/overfill.
- [ ] Run focused tests and confirm expected failures.
- [ ] Implement deterministic reconciliation; never use approximate market fields as identity.
- [ ] Run journal and batch-integrity tests.
- [ ] Commit reconciliation logic and tests.

### Task 3: MQL5 durable write ordering and correlation

**Files:**
- Modify: `mt5/Rava_XAUUSD_Demo_Execution_Collector.mq5`
- Update: `strategy-spec/docs/mt5-execution-collector.md`

**Interfaces:**
- Generate a unique compact correlation ID for each experiment.
- Persist `REQUEST_PREPARED` and flush before calling the trade API.
- Include the correlation ID in the order comment.
- Persist `ORDER_BOUND` after obtaining the order ticket.
- Persist each `DEAL_RECORDED` before updating derived CSV output.
- Keep existing `OnTradeTransaction` behavior for independent partial fills, now backed by durable journal records.

- [ ] Add/extend tests for the Python journal event contract consumed by EA export/replay, including missing correlation and duplicate tickets.
- [ ] Verify those tests fail before changing the EA-facing contract.
- [ ] Implement MQL5 journal append/flush helpers and unique comment generation; preserve current demo/XAUUSD/default-disabled guards.
- [ ] Perform source-level review of write ordering, file handling, comment length, and error paths.
- [ ] Update documentation with journal location, event contract, and failure behavior.
- [ ] Commit EA and documentation changes.

### Task 4: Startup recovery gate and safe CSV rebuild

**Files:**
- Modify: `mt5/Rava_XAUUSD_Demo_Execution_Collector.mq5`
- Modify: `strategy-spec/mt5_execution_journal.py`
- Test: `tests/strategy_spec/test_mt5_execution_journal.py`
- Update: `strategy-spec/docs/mt5-execution-collector.md`

**Interfaces:**
- Startup recovery must finish before any new experiment timer/workflow is enabled.
- Reconcile active orders and available history for the configured symbol using exact correlation and ticket identifiers.
- Rebuild CSV exports idempotently from accepted journal events.
- Keep unresolved recovery state as a hard block on new experiments.

- [ ] Add failing tests for startup unresolved gate, idempotent CSV rebuild, and history-unavailable behavior.
- [ ] Run focused tests and confirm expected failures.
- [ ] Implement recovery gate and rebuild behavior.
- [ ] Run the full suite with `python -m unittest discover -s tests/strategy_spec -p "test_*.py" -v`.
- [ ] Commit recovery gate, tests, and docs.

### Task 5: Verification and handoff

**Files:**
- Review: all files changed in Tasks 1–4.
- Update: PR #4 description with verified scope and limitations.

- [ ] Review the final diff for accidental credential/account-number logging, live-order paths, non-XAUUSD acceptance, and default-enabled experiments.
- [ ] Run the complete Python suite in Termux; report the exact test count and output.
- [ ] Do not claim MetaEditor compilation or MT5 runtime validation unless the owner performs/provides those results.
- [ ] Confirm PR #4 remains open, Draft, and unmerged.
