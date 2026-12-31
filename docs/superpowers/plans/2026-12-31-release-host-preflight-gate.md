# Release Host Preflight Gate Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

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

- [ ] Write failing tests proving FAIL blocks before installer invocation and malformed reports fail closed.
- [ ] Run the focused tests and confirm the expected missing-gate failures.
- [ ] Implement the mandatory gate and typed error; preserve the report in every successful DeploymentResult.
- [ ] Add tests proving WARN-only reports proceed, reports are retained, and preflight runs before interrupted-recovery handling.
- [ ] Update the runbook with the mandatory pre-install gate and report-retention requirement.
- [ ] Run focused and complete pytest suites; inspect both CI workflows for the exact final branch HEAD.
- [ ] Commit the task on `feat/release-promotion-contract-v1`.

## Completion Notes

- No host VPS was available or authorized for live validation; do not claim a real-host run.
- PR #42 remains Draft/open and unmerged; `main` remains unchanged.
