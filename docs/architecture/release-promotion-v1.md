# Release, Promotion and Installation v1 — Engineering Contract

**Status:** Implementation baseline in progress. This document defines contracts; it is not a production-security certification.

## 1. Trust boundaries

Build, verification, release packaging, operator authorization, installation and activation are separate trust domains. CI may build and attest artifacts, but it cannot create an Operator promotion signature. The private Operator key must never be present in CI, the backend, a release package or an installer host.

The Release Manifest describes exact package contents. The Promotion Envelope authorizes one immutable release, source commit, repository identity and deployment target. Neither document substitutes for the other.

## 2. Canonical JSON

Security documents use RFC 8785 JSON Canonicalization Scheme (JCS), UTF-8, SHA-256 and strict parsing. Duplicate object keys, UTF-8 BOMs, invalid UTF-8, NaN and infinities are rejected before canonicalization. Parsers impose input-size and nesting limits. Canonical bytes are hashed without a trailing newline.

The Python implementation is pinned through the existing `rfc8785==0.1.4` runtime dependency. Cross-language implementations must pass the same test vectors before interoperability is claimed.

## 3. Release Manifest v1

The manifest is canonical JSON with schema `rava.release-manifest/v1`. It binds:
- immutable release ID;
- numeric GitHub repository ID and canonical repository name;
- full source commit object ID;
- target OS, architecture and Python version;
- source archive, runtime lock and attestation bundle SHA-256 digests;
- exact file inventory, including relative POSIX path, regular-file type, byte size, SHA-256, normalized mode and role.

Only regular files are allowed in v1. Symlinks, hardlinks, devices, FIFOs, sockets, absolute paths, traversal paths, duplicate paths and platform-colliding names are rejected. Empty directories are not represented. The manifest does not hash itself; its external digest is SHA-256 over canonical manifest bytes.

The installer must compare the complete extracted file set with the manifest. Extra and missing files are fatal.

## 4. Promotion Envelope v1

The unsigned payload uses schema `rava.promotion-envelope/v1`. Its detached Ed25519 signature is stored separately. The signing input is:

```text
RAVA-PROMOTION-ENVELOPE-V1\x00 || canonical_payload_bytes
```

The payload contains promotion UUID, per-target monotonic sequence, target, repository ID/name, full source commit, release ID, manifest/bundle/report/verifier/policy digests, trust epoch, validity interval, previous envelope digest, key ID and algorithm.

The payload digest is SHA-256 of canonical payload bytes. The complete envelope digest is SHA-256 of the domain separator, canonical payload bytes and the raw 64-byte signature. The previous-envelope field references the complete envelope digest.

Per-target sequence is scoped by repository ID, environment, OS and architecture. Exact replay is an idempotent no-op; same promotion ID or sequence with a different digest is a conflict; lower sequences and sequence gaps are rejected. Local journal state alone does not provide hardware-backed anti-rollback.

## 5. Trust Policy v1

Trust Policy is delivered independently of the release and anchored outside the package. It defines accepted Operator public keys, key status and validity, repository and target scope, trusted verifier and policy digests, required attestation status and promotion sequencing rules.

Retired keys may validate historical records but cannot issue new promotions. Revoked keys are rejected according to the revocation policy. Security-relevant trust changes increment the trust epoch. Offline Trusted Root snapshots are historical evidence and never equivalent to online verification or sufficient for production promotion.

## 6. Installer and activation

The installer verifies the Trust Policy and Promotion Envelope before processing release content. It validates manifest and artifact digests, extracts only into isolated staging, rejects all non-regular files and path escapes, and installs into an immutable release directory.

The installer does not mutate the active runtime. Only the Supervisor may activate a verified candidate. Activation drains the old runtime, switches to the candidate, starts it, performs health checks and commits the active pointer only after success. Failure restores the previous healthy runtime.

Promotion acceptance, installation and activation are separate journaled states. A crash must never cause blind repetition of migrations or activation.

## 7. Data and migration safety

Code, persistent user data and installation state are stored separately. Destructive migrations are not part of automatic promotion v1. Schema changes use an expand/deploy/contract approach. Code rollback does not imply database rollback.

## 8. Verification gates

The implementation is not complete until unit, integration, negative-security and fault-injection tests cover canonicalization, manifest integrity, signatures, key rotation, replay, rollback, safe extraction, migration compatibility, supervisor activation and crash recovery. A successful design review or CI run is not a substitute for production threat-model review.


## 9. Implemented reference modules

The current implementation branch contains reference implementations for:
- `scripts/release/canonical_json.py`: strict UTF-8 JSON parsing and JCS canonicalization;
- `scripts/release/manifest.py`: deterministic Manifest v1 construction and exact-tree verification;
- `scripts/release/promotion.py`: detached Ed25519 Promotion Envelope v1;
- `scripts/release/trust_policy.py`: externally anchored Trust Policy verification and scoped Operator-key authorization;
- `scripts/release/journal.py`: SQLite WAL/FULL transactional Promotion Journal with append-only event records;
- `scripts/release/checkpoint.py`: externally signed, freshness-checked anti-rollback checkpoints;
- `scripts/release/installer.py`: bounded archive parsing, regular-file-only extraction and atomic release-directory placement;
- `scripts/release/release_flow.py`: end-to-end authorization, evidence binding, journal acceptance, installation and runtime-validation orchestration;
- `scripts/release/runtime_validation.py`: isolated Python version, dependency consistency, exact lock-pin and local FastAPI health checks;\n- `scripts/release/runtime_environment.py`: per-release venv creation from an offline wheel-only directory using `--no-index --require-hashes`, exact installed-version verification and atomic publication;\n- `scripts/release/run_active_backend.py`: self-contained root-provisioned launcher that binds active symlink, manifest identity, per-release interpreter and process environment;\n- the Backend `/health` endpoint reports optional `RAVA_RELEASE_ID` and `RAVA_SOURCE_COMMIT`, allowing Supervisor to verify the running process identity;
- `scripts/release/supervisor.py` and `scripts/release/recovery.py`: activation state machine and conservative interrupted-activation reconciliation;
- `scripts/release/systemd_backend.py`: Linux systemd process-control, atomic active-symlink and runtime EnvironmentFile update, with health checks bound to release ID and source Commit;
- `scripts/release/activation_ipc.py`: Unix-domain Installer-to-Supervisor protocol with Linux peer-credential checks, bounded strict JSON, one-time UUIDv4 nonces and crash-recovery routing;\n- `scripts/release/supervisor_service.py`: root-owned Linux service entry point with strict root-owned configuration validation;\n- `deploy/systemd/`: hardened backend/Supervisor unit templates and provisioning guidance.

The systemd adapter is an implementation adapter, not a deployed service. It assumes a privileged, trusted Supervisor process and a separately provisioned systemd unit. The adapter must not be exposed directly to untrusted callers.

## 10. Remaining production integration gates

The current branch is not a production deployment package. These integration tasks remain:
1. Provision the Trust Anchor and Operator signing key in independent hardware-backed or OS-protected stores; keep the private keys outside the VPS.
2. Store signed checkpoints in an independent durable service or operator-controlled medium and require a fresh checkpoint during production startup and after every promotion.
3. Provision and harden the implemented authenticated local IPC between Installer and Supervisor, including root-owned socket directory, exact UID allow-list, Linux peer-credential checks and one-time activation request handling.
4. Provision the approved offline wheelhouse and run the per-release environment builder on the target host; validate its base Python, package hashes, exact installed versions and service-user read access.
5. Install the root-owned launcher, Supervisor package and systemd unit templates on the target host; configure the UID/GID values and `EnvironmentFile=/etc/rava/runtime.env`.
6. Add the Windows-side deployment/connector contract separately; Linux systemd behavior must not be assumed to apply to Windows.
7. Run fault-injection tests on the target filesystem and VPS, including power loss during pointer replacement, SQLite WAL recovery, service restart and data migration.
8. Perform an independent security review before any production promotion.

The CI test suite verifies the Python reference contracts. It does not prove HSM security, remote checkpoint availability, systemd policy correctness on a real host, filesystem crash consistency on every filesystem, or production operational readiness.
