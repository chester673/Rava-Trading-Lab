# Linux Host Preflight Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox syntax for tracking.

**Goal:** Add a read-only Linux host preflight CLI that detects deployment blockers and reports machine-readable PASS/WARN/FAIL results.

**Architecture:** A standalone scripts/release/host_preflight.py imports the existing strict Supervisor config validator and isolates OS commands/account lookups behind injected boundaries. A fixture root remaps host paths for unprivileged tests without changing validation semantics.

**Tech Stack:** Python 3.12+, stdlib argparse/json/pathlib/stat/subprocess/pwd/grp, pytest.

**Spec:** docs/superpowers/specs/2026-12-31-linux-host-preflight-design.md

## Global Constraints

- No writes or privileged mutations; only systemctl is-enabled and systemd-analyze verify may be executed.
- No shell=True; subprocess calls have a bounded timeout.
- Do not assume example UID/GID values.
- Preserve Supervisor strict config schema as the authoritative parser.
- Backend is not boot-enabled; Supervisor is the only expected enabled unit.
- Test without root and without starting systemd services.

## Review Focus

- A symlink in any configured path ancestor must not redirect inspection outside the host root.
- Missing/malformed config must fail closed without throwing an unstructured traceback.
- UID/GID mismatch must be reported against resolved service accounts, not example values.
- Backend EnvironmentFile mismatch or unsafe systemd directives must fail.
- systemctl/systemd-analyze errors and timeouts must not be interpreted as successful state.

---

### Task 1: Read-only preflight report and filesystem checks

**Files:**
- Create: scripts/release/host_preflight.py
- Create: tests/build_provenance/test_host_preflight.py

**Interfaces:**
- Consumes: validate_config from scripts.release.supervisor_service.
- Produces: run_preflight(config_path, *, root=Path('/'), command_runner=None, account_resolver=None) -> dict and main(argv=None) -> int.
- Report schema: {schema:'rava.host-preflight/v1', summary:{pass,warn,fail}, checks:[{id,status,message,evidence?}]}

- [x] Write tests for a valid fixture report and symlink-ancestor rejection.
- [x] Run focused tests and confirm the expected missing-module failure.
- [x] Implement path remapping, strict config loading, symlink-safe inspection, and report aggregation.
- [x] Run focused tests; add tests for wrong owner/mode and malformed config.
- [x] Run the complete pytest suite.

### Task 2: Host identity and systemd policy

**Files:**
- Modify: scripts/release/host_preflight.py
- Modify: tests/build_provenance/test_host_preflight.py

**Interfaces:**
- Account resolver returns account/group metadata for named accounts and numeric IDs.
- Command runner accepts an argv list, timeout and capture flags; no shell invocation.

- [x] Add failing tests for runtime UID/GID, installer UID existence, identity directory/file permissions, EnvironmentFile binding, backend enabled state, and Supervisor enabled state.
- [x] Implement account, runtime identity and unit-policy checks.
- [x] Add tests for missing accounts, backend enabled, missing systemd-analyze and invalid unit verification.
- [x] Verify no command other than the two read-only allow-listed forms can be emitted.
- [x] Run focused and full pytest suites.

### Task 3: CLI, documentation and final verification

**Files:**
- Modify: scripts/release/host_preflight.py
- Modify: deploy/systemd/README.md
- Modify: docs/operations/release-promotion-v1-runbook.md
- Modify: tests/build_provenance/test_host_preflight.py

- [x] Add --config, --root and --json CLI behavior and exit-code tests.
- [x] Document invocation, report semantics and explicit no-mutation guarantee.
- [x] Run full pytest suite and both existing CI workflows on the exact final branch HEAD.
- [x] Inspect PR #42 state and ensure main remains unchanged; do not merge or deploy.

## Execution record

- TDD RED: initial test collection failed because scripts.release.host_preflight did not exist; expected missing-feature failure observed.
- TDD GREEN: initial implementation reached 430 passing tests; subsequent security-policy regressions were demonstrated by focused CI failures and corrected.
- Final CI on the implementation branch: 450 passed, 1 pre-existing Starlette/httpx deprecation warning; Strategy Specification validation passed.
- No real host commands were run against a target VPS. Unit command behavior was verified with injected read-only command fakes. Tests cover symlinked journal rejection, path overlap and parent-chain checks, drop-in rejection, backend data isolation, exact Supervisor/backend launcher bindings, trusted EnvironmentFile ordering, backend.env override rejection, exact service-unit config/launcher bindings, required dependency ordering, rejection of unapproved systemd directives and execution hooks, single-target Supervisor enablement, shipped systemd unit conformance, static/indirect/unknown systemd states, CLI JSON/exit behavior, and the strict read-only command allow-list.
- The branch remains a Draft PR and is not a production deployment authorization.
