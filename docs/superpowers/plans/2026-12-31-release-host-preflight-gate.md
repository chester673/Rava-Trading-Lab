# Release Host Preflight Gate Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** Make read-only host Preflight a mandatory fail-closed gate before Release Promotion orchestration can install, recover, or activate a release.

**Architecture:** Invoke the existing Preflight from the shared deployment orchestration entrypoint using the fixed systemd config path. Reject malformed reports and any FAIL count; preserve the full report in successful results and typed failures.

**Tech Stack:** Python 3.12+, pytest, existing host_preflight module.

**Spec:** `docs/superpowers/specs/2026-12-31-release-host-preflight-gate-design.md`

## Global Constraints

- No bypass flag, optional callback, caller-supplied report, or alternate production config path.
- Run preflight before all deployment side effects, including journal recovery and ACTIVE confirmation.
- FAIL and malformed reports block; WARN is preserved.
- No systemd mutation, host provisioning, real VPS deployment, merge, or main modification.

## Review Focus

- Malformed/missing summary or boolean/negative counts must fail closed.
- Preflight exceptions must prevent installation and all journal/Supervisor operations.
- Retry/recovery states must not bypass the gate.
- WARN-only reports must proceed and remain available to the caller.
- The production config path must not be caller-overridable.

---

### Task 1: Mandatory gate, result evidence, and regression tests

**Files:**
- Modify: `scripts/release/deployment.py`
- Test: `tests/build_provenance/test_release_deployment.py`
- Modify: `docs/operations/release-promotion-v1-runbook.md`

**Interfaces:**
- `HostPreflightFailed(RuntimeError)` exposes `.report`.
- `DeploymentResult.host_preflight_report: dict[str, Any] | None`.
- Internal gate calls `run_preflight(Path("/etc/rava/supervisor.json"))` and validates `rava.host-preflight/v1` plus non-negative integer summary counters.

- [x] Write failing tests proving FAIL blocks before installer invocation and malformed reports fail closed.
- [x] Run the focused tests and confirm the expected missing-gate failures.
- [x] Implement the mandatory gate and typed error; preserve the report in every successful DeploymentResult.
- [x] Add tests proving WARN-only reports proceed, reports are retained, and preflight runs before interrupted-recovery handling.
- [x] Update the runbook with the mandatory pre-install gate and report-retention requirement.
- [x] Run focused and complete pytest suites; inspect both CI workflows for the exact final branch HEAD.
- [x] Commit the task on `feat/release-promotion-contract-v1`.

## Execution Record

- TDD RED: commit `3c92e683` observed the expected failure: the deployment function did not raise when host Preflight reported a FAIL (1 failed, 450 passed).
- TDD RED: commit `f34bc11b` observed four expected gate failures: FAIL was not blocked, malformed summary was not blocked, WARN report was not retained, and interrupted recovery was not gated (4 failed, 450 passed).
- TDD GREEN: commit `c256446f` passed the mandatory gate and report-retention cases (454 passed, 1 warning).
- TDD RED: commit `6b8681be` exposed an unhashable malformed status raising raw TypeError instead of the typed fail-closed error (1 failed, 454 passed).
- TDD GREEN: commit `4175ebe7` validates status types before membership checks; complete suite passed: 455 passed, 1 warning.
- The gate calls the real `run_preflight(Path("/etc/rava/supervisor.json"))` before installer, journal, or Supervisor work. FAIL/malformed reports raise `HostPreflightFailed`; WARN-only reports are retained in `DeploymentResult.host_preflight_report`.
- Final exact-HEAD CI at `4f53697a04b810e53c9c3f92ccf677dfdd8876ee`: both workflows succeeded; `455 passed, 1 warning`; Strategy Specification example validated as `1.0.0`.
- Final review at the pre-redirect-fix HEAD was self-review only; no independent reviewer tool was available. A subsequent security pass identified that the loopback health probe followed HTTP redirects; this was reproduced by a regression test and fixed by disabling redirects.
- TDD RED: commit `179110d6` reproduced the redirect issue (1 failed, 455 passed); TDD GREEN: commit `dfe58406` passed the complete suite (456 passed, 1 warning).
- Code-level CI at `dfe5840643369a3bc3a0a12f6312f614512af687`: Strategy Specification and Hashed Runtime/Development Dependency Locks workflows succeeded; Strategy Specification example validated as `1.0.0`.
- TDD RED: commit `22e24f5f` exposed mutable action references in `strategy-spec.yml` (1 failed, 456 passed).
- TDD GREEN: commits `8dc9617a`, `29d80b96`, and `49a35afe` integrated the hardened workflow definitions from PR #35. All external actions in the three security-critical workflows are pinned to full commit SHAs; Strategy and Dependency Lock CI use the hash-pinned toolchain and least-privilege settings.
- Latest code-bearing HEAD `49a35afe96f5bd3a1faaf5243582827f6edaad7d`: both Strategy Specification and Hashed Runtime/Development Dependency Locks PR workflows succeeded; **457 tests passed, 1 warning**; Strategy Specification example validated; verified lock candidates published.
- Runbook documents the mandatory gate and evidence retention.
- No host VPS was available or authorized for live validation; no real-host run is claimed.
- PR #42 remains Draft/open and unmerged; `main` remains unchanged.


- Security review finding: `PromotionJournal.verify_event_chain()` previously validated the hash over each JSON payload but did not compare the separately stored SQLite `event_type`, `promotion_id`, or `recorded_at_utc` columns with the hashed payload. This allowed row metadata to diverge while the chain still returned valid.
- TDD RED: commit `b0ae10c9` reproduced the metadata-integrity gap (3 failed, 457 passed; the promotion-ID mutation case was initially blocked by SQLite foreign-key enforcement, while event-type and timestamp mutations demonstrated the defect).
- TDD GREEN: commit `8aa3a567` added strict JSON parsing, exact payload-key validation, canonical-byte enforcement, and row-to-payload metadata binding; the complete suite passed: **462 passed, 1 warning**.
- Defense in depth: `promote_and_install()` now verifies the journal chain before trusting or accepting a promotion, and the Unix Supervisor IPC handler refuses activation when the chain is invalid.
- TDD RED/GREEN for IPC integration: commit `a810b008` exposed one incorrect test expectation (462 passed, 1 failed); commit `512f35cf` corrected the expected pre-activation state. Final exact code HEAD `512f35cfb9e73e29c4f7cc66bace13a9d8cfca85` passed **463 tests, 1 warning** in Strategy Specification CI and **463 tests, 1 warning** in the Hashed Runtime/Development Dependency Locks push workflow; the Strategy Specification example validated and lock candidates were published.
- The event-chain check is now applied before both first-time promotion acceptance and Supervisor activation. This closes the initial-deployment gap where no external checkpoint existed yet.


- Backend reconciliation against PR #36: retained PR #42's existing immutable `backtest_input_snapshots` table and RFC 8785/JCS contract rather than importing the divergent alternate repository schema or duplicating its adapter module. The backend now reloads the persisted strategy and dataset snapshots, then supplies the persisted manifest's effective execution snapshot to the engine. API requests reject client-supplied provenance fields; public errors and logs no longer expose raw engine exception text; GET fails closed on manifest-integrity errors.
- Added API-level tests for persisted effective execution inputs, client provenance rejection, secret-free error logging, GET integrity failure, and full manifest JSON Schema conformance.
- Schema conformance RED: commit `9e03c246` exposed that `strategy_record_id` was emitted as an integer although the v1 schema requires a string or null. Commit `2cd45398` corrected the stored representation; the next run exposed a second contract mismatch: unknown `engine_source_commit` and `engine_tree_sha256` were emitted as null while the schema required non-null values. Commit `b7dd321b` made those two fields explicitly nullable while retaining SHA-1/SHA-256 format validation when present. This matches the existing design: unknown build identity must remain unknown, not be fabricated.
- Final code-bearing HEAD `b7dd321b71bea62e5818620bdb75ff4712058580`: **468 passed, 1 warning** in Strategy Specification and Hashed Runtime/Development Dependency Locks workflows; both push and pull-request workflow paths passed, the Strategy Specification example validated, and verified lock candidates were published.
- PR #36's separate branch remains open and must not be merged independently without reconciliation; its useful behavior is now represented in PR #42's current backend path while preserving the latter's snapshot architecture.


- Snapshot/manifest cross-binding review: `_backtest()` previously verified the manifest's own digest and result digest but did not verify that its strategy/dataset hashes, strategy record ID, and effective execution values matched the separately persisted immutable snapshots and request. A modified manifest with a freshly recomputed self-digest could therefore remain internally valid while describing different inputs.
- TDD RED: commit `b9d2b9fb` added four rehashed-manifest tampering cases; all four failed as expected (468 passed, 4 failed). Cases changed the strategy snapshot digest, dataset snapshot digest, strategy record ID, and effective initial balance while recomputing `manifest_sha256`.
- TDD GREEN: commit `cb3c0580` added cross-binding checks in `get_backtest_inputs()` and made `get_backtest()` require and verify the bound snapshots for manifest-bearing rows. The checks bind strategy identity and digest, dataset digest/symbol/timeframe/count/timestamp bounds/closed-bar state, request bars and strategy ID, and effective execution inputs back to the persisted request and strategy risk/market settings. Commit `bd8faa4e` updated an existing integrity-failure test to inspect the stored failure row directly because normal GET now correctly re-runs the integrity gate.
- Final code and regression-test HEAD `bd8faa4ef5accd30a8888294bd088a6f6f98964a`: **472 passed, 1 warning** in Strategy Specification and Hashed Runtime/Development Dependency Locks workflows; both push and pull-request workflow paths passed, the Strategy Specification example validated, and verified lock candidates were published.


- Parent-chain revalidation: the complete base ancestry is PR #2 → #16 → #3 → #13 → #17 → #18 → #19 → #20 → #21 → #22 → #23 → #24 → #25 → #26 → #27 → #28 → #29 → #30 → #31 → #32 → #33 → #34 → #42. PR #1 is already merged. The root and intermediate PRs remain open/unmerged; PR #2 is Ready for Review and PRs #3, #13, #16, and #17–#34 remain Draft.
- Re-ran the previously failing Strategy Specification PR checks on PR #2 head `1afb86f6` and PR #3 head `1f30b307`; both reruns completed successfully. PR #13 and #16 exact-head checks were already green. This removes the observed CI failure at the root of the release stack, but does not substitute for independent review or ordered merge approval.
- PR #34 security review follow-up: backported the verifier/report evidence fixes already present in PR #42 to the parent branch. Both previously unresolved review threads are now resolved. Exact PR #34 head `e350af87cba499efcccd02d1267537be363d1bfd` passed both PR workflows; lock workflow reported 305 passed, 1 warning.
- PR #42 exact head `739c6f0fb2f02fdd7f728acd4dbec81f786afcd3` was rechecked: Strategy Specification and Hashed Runtime/Development Dependency Locks PR workflows both completed successfully.
- GitHub branch-protection/ruleset details could not be read with the connected integration (403). Do not infer that branch protection is absent; confirm required checks and review policy in repository settings before any merge. PR #42 has no submitted review from an independent reviewer.


- Manifest-store symlink side-effect review: `_store_verified_manifest()` previously called `chmod(manifest_root, 0755)` before checking whether the path was a symlink. A symlinked store therefore caused an unintended permission change on its target before rejection.
- TDD RED: commit `a83defd5` added a regression test using a symlink to a mode-0700 directory. The test reproduced the side effect: **472 passed, 1 failed**; the target permissions were changed to 0755 even though the function rejected the symlink.
- Fix: commit `1c930ed5` now lstat-checks the store as a real directory, opens it with `O_DIRECTORY | O_NOFOLLOW`, verifies the opened descriptor, and applies permissions with `fchmod` to that descriptor. This prevents following a substituted final-component symlink.
- Final verification at test HEAD `6306b39a33c0cfdbf6d113d22ef118543e45d69e`: **473 passed, 1 warning**. Both Strategy Specification and Hashed Runtime/Development Dependency Locks passed on push and pull-request workflows; Strategy Specification example validation passed and verified lock candidates were published.
