# Release Promotion v1 — Operator Runbook

## Scope and safety boundary

This runbook describes the current reference implementation on the feature branch. It is not an authorization to deploy. The repository contains reference implementations for authenticated Installer-to-Supervisor IPC and activation recovery. It does not yet provide a production-ready installer CLI, a provisioned systemd unit, or a production checkpoint service.

Never run a promotion against a real trading environment until every production gate in this document is satisfied and independently reviewed. The current branch has not been merged into `main`, and no production release has been created.

## Supervisor bootstrap configuration

The reference configuration is `deploy/systemd/supervisor.example.json`. Its numeric UID/GID values are examples only, not approved host identities. Before provisioning, replace every UID/GID with values resolved on the target host and verify the Installer account, backend runtime group and socket access policy independently. Do not copy the example values into production unchanged.

Install the actual configuration as a root-owned regular file, preferably mode `0600`, at the configured Supervisor config path. The service rejects a non-root-owned config and any group/world-writable config. Every configured filesystem path must be absolute. Provision the socket directory as root-owned with the intended Installer group, and ensure the journal, release tree and verified manifest store have distinct, least-privilege ownership. The Supervisor unit must set `RuntimeDirectoryGroup=rava-installer`; host preflight verifies that this group resolves to the configured `socket_gid`, so systemd creates `/run/rava` with the intended Installer group and mode `0750`.

The backend systemd unit must load the exact same runtime identity file configured by `identity_env_path` using `EnvironmentFile=`. The reference layout places it at `/var/lib/rava/runtime-identity/runtime.env`, separate from the read-only Supervisor configuration directory. The Supervisor atomically updates this file with the active Release ID and Source Commit before starting the backend. A unit that loads a different path cannot provide release-bound health verification and must not be enabled.

The Supervisor launcher is intended to run as root; the backend service should run under a dedicated unprivileged account with read-only access to the installed release and the runtime identity file. Actual account names, UID/GID values, unit hardening directives and paths must be derived from the target host and reviewed before deployment. No production unit or host bootstrap is provisioned by this repository change.

## Read-only host preflight

Before any target-host enablement or activation, run the read-only diagnostic from the trusted installation tree:

```sh
sudo /usr/bin/python3 -m scripts.release.host_preflight --config /etc/rava/supervisor.json
sudo /usr/bin/python3 -m scripts.release.host_preflight --config /etc/rava/supervisor.json --json
```

The preflight validates the strict Supervisor configuration, Linux/Python/systemd availability, service accounts and configured IDs/group membership, filesystem path types and symlink ancestry, root-owned parent chains, path separation, journal database and IPC socket objects, private backend data directory, runtime identity file, systemd unit hardening, EnvironmentFile binding, boot-enable policy, absence of unreviewed systemd drop-ins, strict systemd directive allow-lists (including execution hooks), and unit-file verification. It emits a structured `rava.host-preflight/v1` report. Unknown unit states or inability to verify boot enablement fail closed; a static backend unit is accepted as not enabled for boot.

The backend unit must load optional `/etc/rava/backend.env` before `/var/lib/rava/runtime-identity/runtime.env`; the signed/runtime identity file is required to be the final `EnvironmentFile`. The backend environment file must be root-owned, readable only by the runtime group, mode `0640`, and must not define `RAVA_DB_PATH`; the unit pins the database beneath `/var/lib/rava/data`.
 Any FAIL produces a non-zero exit code; WARN items require review and are never silently treated as PASS.

The command is observational only: it does not provision or repair anything and does not call systemd mutation operations. It uses only `systemctl --version`, `systemctl is-enabled` and `systemd-analyze verify`. Preserve the JSON report with the deployment evidence. A clean preflight does not replace target-host fault-injection, key-custody, external-checkpoint or independent security-review gates.

The deployment orchestration entrypoint also runs this preflight automatically before installation, journal recovery, or activation using the fixed `/etc/rava/supervisor.json` path. A malformed report or any FAIL raises `HostPreflightFailed` and prevents downstream deployment side effects. WARN-only reports do not block, but the complete report is retained on `DeploymentResult.host_preflight_report`; preserve it with the deployment evidence. The gate has no skip flag, alternate path, caller-supplied report, or systemd mutation behavior.

## Required trust material

Keep these trust domains separate:

- **Attestation Trust Root:** used by the provenance verifier to validate GitHub build attestations.
- **Promotion Trust Anchor:** public key pinned by the installer to verify the signed Trust Policy.
- **Operator signing key:** private Ed25519 key used to sign a Promotion Envelope. It must remain outside CI and the application backend, preferably in an HSM or OS-protected operator device.
- **Checkpoint signing key:** independently controlled key used to sign the external anti-rollback checkpoint. Do not reuse the Operator key.

The installer must receive only public verification material. Never place private signing keys in the repository, release archive, CI variables, backend environment, or VPS filesystem.

## Promotion sequence

1. Build the source archive and runtime lock using the approved provenance workflow on its permitted release ref.
2. Verify the attestation online with the pinned verifier and application-owned policy. Preserve the bundle, Trusted Root snapshot, verifier identity/version, policy digest, certificate identity and timestamp evidence.
3. Build the canonical Release Manifest and independently verify its exact file set and digests.
4. Verify the Trust Policy against the pinned Promotion Trust Anchor. Check the policy trust epoch and the Operator key's status, validity interval, repository scope and target scope.
5. Construct and sign the Promotion Envelope offline. Confirm the target, sequence, previous-envelope digest and all artifact/report/verifier/policy digests before signing.
6. Transfer only the signed envelope, detached signature, manifest, verified evidence, and release archive to the trusted installer boundary.
7. Before installation, verify all bindings and freshness. Reject offline-historical attestation reports for production promotion.
8. For an existing deployment, reconcile the local journal with a fresh externally signed checkpoint before accepting the next sequence. A checkpoint may cover at most one accepted but unresolved successor; do not accept another promotion until that successor reaches a completed activation or rollback and a new checkpoint is issued.
9. Install into a new immutable release directory, verify the extracted tree against the manifest, and run runtime validation.
10. Send a one-time authenticated activation request to the trusted Supervisor. The Supervisor drains the previous service, atomically switches the active pointer, starts the candidate and checks health.
11. Confirm the journal reaches `ACTIVE`. If activation is interrupted, inspect the Supervisor's actual active pointer and health; use the conservative recovery path. Never blindly repeat a switch.
12. After successful activation, have the independent checkpoint signer issue and durably store a new checkpoint reflecting the new journal head and active release.

## Rollback and recovery

- Do not delete the previous release until the candidate is confirmed healthy and the retention policy permits removal.
- If candidate startup or health validation fails, restore the previous active pointer, restart the previous service and verify its health before recording `ROLLBACK_COMPLETED`.
- If neither candidate nor previous release can be proven healthy, leave the operation in `RECOVERY_REQUIRED` and require operator intervention. Do not attempt automatic repeated restarts.
- Preserve the journal database, WAL files, event evidence, signed checkpoint, envelope and verification bundle for investigation.
- A local SQLite journal is not an anti-rollback trust anchor. Restoring an old disk snapshot can restore old local state; only an independent checkpoint service/medium or hardware monotonic state can detect that rollback.
- If the external checkpoint is unavailable, stale, has a lower trust epoch, or disagrees with the local journal, fail closed. Do not bypass the checkpoint gate to recover availability.

## Pre-production gates

- [ ] Trust Anchor and Operator key provisioned and independently backed up under separate custody.
- [ ] Checkpoint signer and independent durable checkpoint storage provisioned.
- [ ] Implemented Unix-domain IPC provisioned under a root-owned runtime directory, with exact Installer UID allow-list, peer-credential checks, nonce replay tests and restricted socket permissions.
- [ ] Immutable per-release virtual environment built from a hash-verified offline wheelhouse.
- [ ] Root-owned systemd unit and bootstrap launcher provisioned and reviewed.
- [ ] Runtime health endpoint proves the running release identity, not only generic process liveness.
- [ ] Installer and Supervisor filesystem ownership, permissions and symlink boundaries tested on the target host.
- [ ] Crash/power-loss fault injection completed on the actual target filesystem.
- [ ] SQLite WAL recovery and backup/restore tested.
- [ ] Windows deployment contract implemented and tested separately.
- [ ] Independent security review completed.
- [ ] All CI checks for the exact release commit completed successfully.
- [ ] Explicit operator approval recorded for the specific release and target.

## Current implementation limitations

The Python modules are reference contracts and testable building blocks. They do not establish secure key custody, remote checkpoint availability, production provisioning of IPC, real-host systemd hardening, universal filesystem crash consistency, or a production-ready deployment process. CI passing is necessary but does not close those operational security gates.
