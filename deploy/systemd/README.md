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

## Important limitations

- The example Supervisor config uses placeholder numeric IDs.
- The backend unit references a root-provisioned launcher; copying and permissioning it is a bootstrap responsibility.
- The systemd units have not been validated against the exact target distribution, systemd version, filesystem or security profile.
- The Windows MT5 connector has a separate lifecycle and is not managed by these Linux units.
- Do not enable these units on a production host until a target-host test and independent security review are complete.
