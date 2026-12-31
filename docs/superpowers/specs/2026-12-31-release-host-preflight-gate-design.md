# Release Host Preflight Gate Design

## Intent

Prevent the Release Promotion orchestration from installing or activating a release when the target Linux host fails its read-only deployment readiness checks.

## Goals

- Execute the existing `run_preflight` against `/etc/rava/supervisor.json` before any install, journal recovery, or activation work in `promote_install_and_activate`.
- Fail closed when the report schema/summary is malformed or contains one or more FAIL checks.
- Preserve WARN results without silently converting them to PASS.
- Return the complete successful preflight report with every DeploymentResult; attach the complete failed report to a typed exception.
- Keep the preflight read-only; do not add systemd mutation commands or provisioning.

## Non-goals

- No remote host orchestration, SSH, provisioning, service enable/start/stop, key provisioning, or release installation changes.
- No bypass flag, optional preflight callback, or caller-supplied report.
- No changes to the standalone Preflight CLI semantics.

## Architecture

The mandatory gate belongs at the first line of `promote_install_and_activate`, the shared deployment orchestration boundary. It calls the real `run_preflight(Path("/etc/rava/supervisor.json"))`; a typed `HostPreflightFailed` carries the report and prevents all downstream side effects when validation fails. Successful reports are retained on `DeploymentResult.host_preflight_report`.

A report is acceptable only when its schema is `rava.host-preflight/v1`, its summary contains non-negative integer `pass`, `warn`, and `fail` counts (booleans are not integers for this contract), and `fail == 0`. WARN is retained and does not block; FAIL or malformed output blocks. Exceptions raised by the preflight itself are wrapped in `HostPreflightFailed` with no report and block deployment.

## Constraints

- Run preflight on every orchestration invocation, including interrupted activation recovery and ACTIVE-state confirmation.
- Preflight must run before `promote_and_install`, journal state transitions, and Supervisor calls.
- Keep the production API non-bypassable: no injected callback, report, skip flag, or alternate root.
- Tests may monkeypatch the OS-inspection boundary; standalone preflight tests remain responsible for real validation semantics.
