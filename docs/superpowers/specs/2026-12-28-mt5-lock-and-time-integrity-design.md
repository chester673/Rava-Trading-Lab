# MT5 Collector Singleton Lock and Timestamp Integrity Design

**Status:** Approved for implementation by the repository owner on 2026-12-28.

## Intent

Harden the MT5 XAUUSD demo execution collector against concurrent EA instances on one host and prevent broker-server timestamps from being presented as reliable UTC when the historical server offset is unknown. The collector is research infrastructure: duplicated experiments and mis-timestamped fills can corrupt broker-specific slippage evidence.

## Goals

- At most one instance of this collector may own the shared journal/CSV workflow on a single machine at a time, including across separate MT5 terminal installations on that machine.
- A second instance must fail closed before journal replay, broker-history reconciliation, timer activation, or any trading path.
- The lock must be released automatically when the owning terminal process exits or crashes.
- Preserve the raw broker-server deal timestamp exactly.
- Record the observed broker-server UTC offset at request preparation and, when a deal is captured live, at deal capture.
- Distinguish an actually observed deal UTC timestamp from a recovered deal for which UTC cannot be proven.
- Continue reading schema-v1 journals without inventing historical UTC data.
- Keep the EA disarmed by default and do not add live-account execution.

## Non-goals

- A distributed lock spanning separate physical hosts/VPS instances.
- A broker timezone database or historical DST inference service.
- Rewriting old schema-v1 timestamps as if they were verified UTC.
- Changing execution strategy, order sizing, experiment caps, or the user's demo-only operating policy.
- Enabling the EA or placing any order during this implementation.

## Approaches considered

### A. Terminal Global Variable mutex

Atomic within one MT5 client terminal, but does not coordinate two independent terminal installations sharing the same machine. Rejected because the risk is cross-terminal duplication.

### B. Exclusive shared-file handle

Open one fixed lock file in the MT5 common files area with FILE_COMMON and without either file-sharing flag; keep the handle open for the EA lifetime. MQL5's exclusive-open semantics coordinate all terminal processes on that host, and the OS releases the handle when a process exits. **Selected** because it matches the required host-wide boundary and avoids stale lock-state recovery. The lock file is never deleted as part of normal release; the open handle, not file existence, is the lock.

### C. External service/distributed lease

Would coordinate across VPS hosts, but requires network/service availability and a lease/fencing protocol. Rejected for this local collector increment; multi-host coordination is a separate architecture change.

## Lock behavior

- Proposed new file: mt5/Rava_Execution_Lock.mqh.
- Use one fixed, collector-wide lock filename in the MT5 common files area; do not include account login, broker account ID, password, token, or other credentials in the name or contents.
- Open read/write binary with FILE_COMMON; do not set FILE_SHARE_READ or FILE_SHARE_WRITE.
- A successful open returns the owning handle. A failed open means ownership was not obtained; startup must fail.
- Acquire before RavaRunNativeStartupRecovery and before any timer or trading workflow.
- Retain the handle in a global variable until deinitialization. Close it on every failed initialization path and in OnDeinit.
- Never delete, truncate, rename, or replace the lock file while holding the lock. File existence after release is expected and does not indicate an active lock.
- The lock is a single-machine guarantee only. Two distinct physical machines remain independent and require a future distributed coordination design.
- No stale PID or timestamp is written; stale lock-file contents cannot block acquisition because exclusivity is based on the open handle.

## Timestamp integrity model

### Raw source timestamp

deal_time_msc remains the broker-server timestamp in milliseconds, preserved exactly as returned by MT5. It is not a UTC epoch and must not be relabeled as one.

### Request-time offset

Schema v2 adds server_utc_offset_seconds to REQUEST_PREPARED. The EA captures the observed TimeTradeServer() - TimeGMT() offset at request preparation. This is useful audit evidence and can be compared with the deal-capture offset; it is not, by itself, proof that every later deal used the same offset.

### Live-captured deal UTC

Schema v2 adds deal_time_utc, deal_server_utc_offset_seconds, and deal_time_utc_status to DEAL_RECORDED:
- For a live OnTradeTransaction capture, derive UTC from the deal's server timestamp using the offset observed at capture, persist the exact offset and the resulting UTC in the same journal event, and mark status observed.
- Validate the resulting timestamp's canonical UTC syntax and the numeric offset.
- **Trust boundary:** MQL5 `TimeGMT()` and `TimeTradeServer()` depend on the client computer's clock/time settings. The captured offset and arithmetic validation prove internal consistency, not absolute UTC accuracy. The status `observed` means live-captured and host-clock-derived; it does not prove OS/NTP synchronization. UTC cohort analysis requires separately retained external evidence that the host clock was synchronized throughout the capture interval. The journal does not currently attest this condition.
- Preserve deal_time_msc independently; never replace it with a converted value.

### Restart-recovered deal without a journaled capture

If broker history contains a deal absent from the journal, the recovery process cannot prove which historical server offset applied to that deal merely from the current terminal offset or the request-time offset. It must append the recovered deal with:
- exact raw deal_time_msc;
- empty deal_time_utc;
- empty deal_server_utc_offset_seconds;
- deal_time_utc_status=unknown.

The recovery timestamp in event_time_utc records when recovery observed/appended the fact; it must not be confused with deal execution time. CSV exports retain this distinction. The CSV timestamp field represents journal observation time for compatibility; the new explicit deal_time_utc field is the execution UTC field and may be empty when unknown. Time-based execution cohorts must use only rows whose status is observed.

### Schema-v1 compatibility

- Replay schema-v1 payloads using the exact existing v1 key set and semantics.
- Replay schema-v2 payloads using the expanded canonical key set.
- Do not silently reinterpret v1 deal_time_msc as UTC and do not backfill v1 deal UTC from the current offset.
- For v1 fills, export deal_time_utc empty and status unknown; preserve their original event timestamp as observation time.
- New appends use schema v2 only. The reader must accept both versions, but the writer must never append v2 records behind a malformed/torn journal tail.
- If mixed v1/v2 replay is not representable without weakening canonical validation, fail closed with a specific unsupported/mixed-version diagnostic rather than guessing.

## Failure behavior

- Lock acquisition failure: initialization fails before recovery or timer creation.
- Lock handle loss/invalidity: collector halts and does not submit more orders.
- Journal framing/checksum/schema/semantic corruption: halt; do not reset or skip.
- Missing historical UTC evidence: preserve raw server timestamp and mark UTC unknown; do not fabricate.
- Conflicting request/deal offset or malformed UTC metadata: fail closed for the affected journal record; never silently downgrade an explicitly observed timestamp.
- CSV rebuild failure: startup fails before the EA can arm.
- No recovery function may submit, modify, or close a trade.

## Verification requirements

- Source-level tests verify lock acquisition occurs before startup recovery/timer creation, lock handle lifetime and release paths, fixed common-file scope, and absence of share flags.
- Tests verify the second instance cannot own the same exclusive lock using an MT5 integration harness where available. Source-level assertions are not a substitute for this runtime test.
- Python replay tests cover v1 compatibility, v2 round trips, observed UTC, unknown recovered UTC, malformed offsets, and mixed-version policy.
- CSV tests verify raw deal_time_msc, observation timestamp, execution UTC, and status remain distinct.
- Run the full Python strategy-spec test suite after changes.
- MQL5 source must be compiled in MetaEditor and tested on a demo terminal before any experiment is enabled. The current development environment has no verified MetaEditor/MT5 runtime, so this gate remains external and must be reported as unverified until performed.
- Do not merge PR #4. Keep it open and Draft. Keep EnableDemoExperiments=false.

## Implementation calls

- A single fixed host-wide lock is intentionally conservative and serializes collector instances even when they target different MT5 accounts on the same machine.
- UTC certainty is deliberately stricter than availability: recovered deals without persisted deal-time UTC are still useful for price/volume analysis but must be excluded from time-of-day cohort calculations.
- The old CSV timestamp field remains the journal observation timestamp; explicit deal_time_utc carries execution UTC when proven.
