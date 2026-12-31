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
