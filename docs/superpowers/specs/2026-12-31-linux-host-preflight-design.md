# Linux Host Preflight — Design

**Status:** Approved working direction from the existing project continuation request; implementation remains a non-deployment validation tool.

## Intent

Provide a read-only command that reports whether a Linux host is prepared to run the Rava Supervisor/backend systemd pair. It must detect unsafe filesystem, identity, configuration and unit-state conditions before anyone attempts deployment.

## Goals

- Validate Linux/systemd prerequisites and required executable availability.
- Reuse the Supervisor's strict configuration schema and reject malformed or unsafe configuration.
- Inspect configured paths, symlink ancestry, object types, ownership and permission modes.
- Resolve the runtime account/group and configured installer UIDs/GIDs without assuming sample numeric IDs.
- Verify runtime identity directory/file ownership and modes.
- Verify backend EnvironmentFile binding, unit hardening, Supervisor RuntimeDirectory/ReadWritePaths and boot-enable policy.
- Use only read-only systemctl queries and systemd-analyze verification.
- Emit human-readable and JSON reports with PASS/WARN/FAIL; return nonzero on FAIL.
- Support a root-prefix fixture mode for tests without requiring root.
- Never install, enable, disable, start, stop, reload, chown, chmod, create or modify host state.

## Non-goals

- No host provisioning or deployment.
- No automatic repair.
- No secrets, signing keys, checkpoint credentials or broker credentials.
- No claim that a host is production-ready merely because preflight passes.

## Approaches

1. Extend supervisor_service.py: reuses config parsing, but couples diagnostic behavior to the privileged service entrypoint and risks importing lifecycle code in an audit tool.
2. Standalone preflight module (chosen): scripts/release/host_preflight.py imports only the strict config validator and exposes injectable read-only boundaries. It keeps the root service lifecycle separate and is easier to test on unprivileged CI.
3. Shell-only script: simpler initially, but weaker structured reporting, JSON validation reuse and safe path inspection; rejected.

## Design

- Public API: run_preflight(config_path, *, root=Path('/'), command_runner=subprocess.run, account_resolver=...) -> dict.
- CLI: python -m scripts.release.host_preflight --config PATH [--root PATH] [--json].
- --root remaps absolute host paths into an isolated fixture tree; it does not relax checks or execute privileged commands.
- Checks are independent records with stable IDs, status, message and evidence. Missing optional inspection utilities produce WARN only where safe inspection remains possible; missing mandatory tools or mismatched security invariants produce FAIL.
- The report includes a summary count and checks; FAIL determines exit code 1, otherwise 0. Warnings do not mask failures.
- Commands are allow-listed to systemctl is-enabled and systemd-analyze verify; command execution is bounded by timeout and never uses a shell.

## Constraints

- Keep existing Supervisor config validation authoritative.
- Never infer or hardcode target UID/GID values from the example JSON.
- The backend unit must remain non-enabled for unconditional boot; Supervisor is the only unit expected to be enabled.
- Host checks are observational only. No mutation or automatic remediation.
- Tests use temporary fixtures and mocked command/account boundaries; no systemd service is started.