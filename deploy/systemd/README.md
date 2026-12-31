# Linux systemd deployment templates

These files are templates only. They have not been installed or exercised on a real VPS.

## Required filesystem layout

```text
/etc/rava/
    backend.env                 # root:rava-runtime, 0640; secrets if required
    supervisor.json             # root:root, 0600
/var/lib/rava/runtime-identity/
    runtime.env                 # pre-created root:rava-runtime 0640; atomically replaced by Supervisor
/usr/local/lib/rava/
    run_active_backend.py       # root:root, 0755
    scripts/release/            # trusted Supervisor/bootstrap modules, root-owned
/var/lib/rava/
    active/current              # atomic symlink to releases/<release-id>
    data/                       # writable only by rava-runtime
    releases/<release-id>/      # immutable application source
    runtime/<release-id>/       # immutable per-release Python venv
    manifests/<release-id>.json
    state/promotion-journal.db
/run/rava/supervisor.sock
```

The runtime account must be able to read the active release, its manifest and its venv, but must not be able to modify any of them. Only the data directory is writable by the backend process.

## Provisioning requirements

1. Create dedicated `rava-runtime`, `rava-installer` and `rava-control` accounts/groups. Resolve their actual numeric UID/GID values on the target host.
2. Replace the example UID/GID values in `supervisor.example.json`; do not copy the sample IDs blindly.
3. Install the trusted launcher and Supervisor package under `/usr/local/lib/rava`, root-owned and not writable by either service account.
4. Create `/etc/rava/supervisor.json` as root-owned mode `0600`. The Supervisor refuses a symlink, non-root-owned file, or group/world-writable config. Create `/var/lib/rava/runtime-identity/` as root-owned mode `0750` with the configured backend group. Pre-create `runtime.env` there as a regular root-owned file with mode `0640`; the Supervisor atomically replaces it with the verified Release ID and Source Commit before starting the backend.
5. Create `/etc/rava/backend.env` as root-owned and readable only by the backend service group. Do not put private signing keys in it.
6. Provision the initial Trust Anchor, Operator public keys and external Checkpoint source independently. The private keys must remain outside the VPS.
7. Build a per-release venv from the approved offline wheelhouse with `runtime_environment.py`; do not use an online package index during production installation.
8. Install the unit files and reload systemd. Explicitly disable any previously enabled `rava-backend.service`, then enable only the Supervisor. The backend unit intentionally has no boot-install target; it must be started only by the Supervisor after an accepted Promotion and through the Supervisor IPC path.
9. The Supervisor unit bounds capabilities to `CAP_CHOWN` only (file ownership changes for the runtime-identity file and IPC socket) and sets `AmbientCapabilities=CAP_CHOWN` so the capability survives `NoNewPrivileges=true` for the root process. The backend unit sets an empty `CapabilityBoundingSet=` and must run with no capabilities. Both units set `PrivateDevices=true`, `ProtectKernelLogs=true`, `RestrictNamespaces=true`, and `IPAddressDeny=any` with `IPAddressAllow=localhost` (loopback-only traffic: the Supervisor health probe to `127.0.0.1` and the backend listener on `127.0.0.1:8000`). Do not add capabilities or broaden the IP allow list without a reviewed preflight change.
10. `RuntimeDirectoryGroup=` is not a valid `systemd.exec(5)` directive and must not be added to the Supervisor unit; systemd ignores unknown keys. The `/run/rava` group is instead enforced by the Supervisor itself, which `chown`s the runtime directory and the IPC socket to the configured `socket_gid` and sets modes `0750`/`0660`. The preflight `unit.supervisor_hardening` check rejects the unknown directive.
11. Stop timeouts are explicit: Supervisor `TimeoutStopSec=300s` and backend `TimeoutStopSec=75s`. The Supervisor handles activation synchronously (`serve_once` -> `_handle` -> `activate_runtime`), so SIGTERM only sets a stop event that is checked after the in-flight request finishes; it does not interrupt `subprocess.run(systemctl ...)` or the health-check loop. Verified worst case from implementation constants (shipped `drain_timeout_seconds=60`): drain subprocess timeout 80 s (`max(drain+5, 80)` in `systemd_backend.py` `drain()` — the 80 s floor covers the backend `TimeoutStopSec=75s` stop job plus margin, so a backend stop taking 65–75 s no longer spuriously times out into `resume(previous)` while the stop job is still in flight) + candidate start 60 s (`systemd_backend.py` `start`) + candidate health 32.5 s (30 s deadline + final 2.0 s probe + 0.5 s sleep) + rollback start 60 s + rollback health 32.5 s = **265 s**, leaving 35 s margin under 300 s. Do not raise `drain_timeout_seconds` toward the schema maximum (600) without raising `TimeoutStopSec`: at 600 the raw worst case is 790 s. Host preflight `unit.supervisor_hardening` now FAILs configs whose raw worst case exceeds 300 s. If `TimeoutStopSec` ever expires first, systemd SIGKILLs the Supervisor, the journal remains in `ACTIVATING`, and recovery reconciles on next start — correct but slower than graceful completion, so keep the margin. `systemd-analyze verify` must report no unknown-key warnings for either shipped unit before enablement.

## Important limitations

- The example Supervisor config uses placeholder numeric IDs.
- The backend unit references a root-provisioned launcher; copying and permissioning it is a bootstrap responsibility.
- The systemd units have not been validated against the exact target distribution, systemd version, filesystem or security profile.
- The Windows MT5 connector has a separate lifecycle and is not managed by these Linux units.
- Do not enable these units on a production host until a target-host test and independent security review are complete.
## Read-only host preflight

Run the preflight after provisioning the filesystem, accounts and unit files, but before enabling or activating the deployment:

```sh
sudo /usr/bin/python3 -m scripts.release.host_preflight --config /etc/rava/supervisor.json
sudo /usr/bin/python3 -m scripts.release.host_preflight --config /etc/rava/supervisor.json --json
```

The command performs read-only checks only. It does not create directories or files, change ownership or permissions, reload systemd, or enable/disable/start/stop a unit. Its only external commands are `systemctl --version`, `systemctl is-enabled`, and `systemd-analyze verify`; all are invoked without a shell and with a timeout. Exit status is non-zero if any check is FAIL. WARN means a condition needs operator attention but is not itself a failed security invariant (for example, the Supervisor is not yet enabled, or the transient `/run/rava` directory will be created by systemd at service start).

The JSON report uses schema `rava.host-preflight/v1` and contains stable check IDs plus PASS/WARN/FAIL counts. It checks privilege-boundary path separation and root-owned parent chains, the journal database and IPC socket object, the private backend data directory, resolved runtime/installer/control account and group membership, and rejects unreviewed systemd drop-in overrides or unapproved unit directives/execution hooks. Unknown systemd unit state is a FAIL; a static backend unit is accepted as not boot-enabled. A passing report is a prerequisite check, not a production-readiness certification. Re-run it after any host, account, path or unit-file change. Do not use `--root` on a real host; that option exists only for isolated fixture tests and does not emulate host account databases or ownership.


**Environment precedence:** load optional `/etc/rava/backend.env` before `/var/lib/rava/runtime-identity/runtime.env`; the trusted runtime identity file must be the final `EnvironmentFile`. Do not define `RAVA_DB_PATH` in `backend.env` because the unit pins it to `/var/lib/rava/data/rava.sqlite3` and preflight rejects overrides.
