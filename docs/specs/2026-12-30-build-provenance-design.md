# Rava Trading Lab --- Build Provenance Design

**Date:** 2026-12-30\
**Status:** Approved design --- Phase 1 implementation in progress\
**Repository:** `chester673/Rava-Trading-Lab`\
**Scope:** Personal, security-first build provenance for backend source
and runtime dependencies

------------------------------------------------------------------------

## 1. Purpose

This design establishes a verifiable chain between a specific Git
commit, the build process, the resulting source and dependency
artifacts, and the evidence consumed by the Rava Trading Lab backend.

The goal is to prevent an artifact from being accepted merely because
its manifest claims a particular origin. The backend must independently
verify artifact digests, cryptographic attestation evidence, and an
application-owned trust policy.

This is a provenance and integrity mechanism. It does not certify that
source code is vulnerability-free, that dependencies are benign, or that
a trading strategy is profitable.

## 2. Scope and non-goals

### In scope

-   Produce a deterministic source archive from an exact Git commit.
-   Produce a Python 3.12 runtime dependency lock with hashes.
-   Record both artifacts as subjects in one GitHub Artifact Attestation
    provenance statement.
-   Verify artifact digests and provenance independently of manifest
    claims.
-   Enforce repository, workflow, ref, event, issuer, and builder
    identity policy.
-   Preserve evidence needed for later verification and audit.
-   Fail closed when required evidence is absent, invalid, ambiguous, or
    unavailable.

### Explicitly out of scope for Phase 1

-   Deploying or activating production services.
-   Executing MT5, demo, or live trades.
-   Changing production databases, secrets, or KMS configuration.
-   Merging any pull request or changing `main`.
-   A public or multi-tenant artifact service.
-   Automatic promotion of a manifest to `verified`.
-   A durable content-addressed storage service.
-   A mandatory Cosign/KMS implementation.
-   Android and MT5 packaging.
-   Claiming that the source archive is a standalone installable Python
    package or deployable runtime.

## 3. Artifact contract

The release workflow produces exactly two primary artifacts.

### 3.1 `rava-backend-source.tar.gz`

A source archive created from an exact Git commit.

Included paths:

-   `backend/`
-   `strategy-spec/`
-   `contracts/`
-   `requirements-runtime.in`

The archive must preserve repository-relative paths and must not include
unrelated development, test, Android, MT5, CI output, credentials, local
configuration, or generated state.

The archive is created using Git's archive mechanism against the exact
selected commit, then compressed deterministically (for example,
`gzip -n`). The workflow must build the archive twice from the same
commit and compare the resulting bytes. A mismatch fails the release.

The archive must also be checked against the exact Git tree at that commit:
its file set must match the approved tracked source paths, each regular-file
blob and symlink target must match the Git object bytes, and executable-bit
semantics must be preserved. Pin the tar permission mask. Git archive
attributes such as `export-ignore` and `export-subst` must not be allowed to
silently omit or rewrite source files; any mismatch fails the release.

This establishes deterministic archive production for a given commit and
toolchain. It does not claim that every possible build environment is
reproducible.

### 3.2 `requirements-py312-runtime.lock`

A hash-pinned Python 3.12 runtime dependency lock generated only from
`requirements-runtime.in`.

The development dependency input must not be used to produce this
runtime lock. Development/test dependencies remain separate.

The lock must be install-tested using hash enforcement (for example,
pip's `--require-hashes`) in a clean Python 3.12 environment.

The runtime input currently contains version ranges. Consequently, lock
generation is a time-specific dependency resolution snapshot. The design
must not claim that regenerating the lock against a later package index
will necessarily produce identical bytes. Reproducibility means
retaining and verifying the exact lock produced for the release, not
assuming future resolution is identical.

### 3.3 Digest and subject rules

-   Compute SHA-256 independently for each artifact.
-   Record both artifacts as subjects in one provenance statement.
-   Verify each downloaded artifact against its own subject digest.
-   Require the subject set to contain exactly the two expected artifact
    identities; reject missing, extra, duplicate, or ambiguous subjects.
-   Do not infer a digest from a filename or trust a digest supplied
    only by the artifact's own manifest.

## 4. Provenance architecture

Three responsibilities remain separate:

1.  **Builder:** creates the two artifacts from the selected commit.
2.  **Attestation provider:** records cryptographically verifiable
    provenance for both artifact subjects.
3.  **Backend verifier:** independently validates evidence and applies
    the application's trust policy.

No layer may treat an unverified claim from another layer as sufficient
proof.

### 4.1 Primary provider

GitHub Artifact Attestations are the primary Phase 1 provider. New
workflow implementation should use the current `actions/attest`
interface rather than relying on legacy examples without checking their
current status.

The release workflow should use narrowly scoped permissions, initially:

-   `contents: read`
-   `id-token: write`
-   `attestations: write`

Add `artifact-metadata: write` only if the selected
artifact-storage/attestation path demonstrably requires it. Third-party
actions must be pinned to reviewed immutable commit SHAs.

No long-lived signing secret should be introduced for the GitHub-hosted
path.

### 4.2 Provider-independent verifier

The backend-facing verification design must not couple policy decisions
to one provider's API response format.

Conceptual interfaces:

-   `AttestationEvidenceProvider`: obtains or loads evidence and
    bundles.
-   `AttestationCryptographicVerifier`: validates signatures,
    certificate identity, transparency evidence, and bundle integrity.
-   `BuildProvenancePolicy`: evaluates verified identity and predicate
    claims against application-owned policy.
-   Existing artifact resolvers: retrieve the exact content addressed by
    a verified digest.

Provider transport is not a trust root. A successful API response or a
well-formed JSON document is not proof of authenticity.

### 4.3 Offline verification

Support offline verification using a downloaded attestation bundle and
an explicitly supplied Trusted Root.

Record:

-   Trusted Root version or digest.
-   Verification time.
-   Verifier version.
-   Policy version.
-   Relevant certificate and transparency evidence identifiers.

Offline verification has a freshness limitation: a previously downloaded
Trusted Root cannot know about revocations or trust changes published
after it was obtained. The verifier must expose this limitation and
enforce a documented freshness policy. It must not silently describe
stale-root verification as current.

## 5. Trust policy

Trust policy is owned by the application, not by the artifact or
manifest being verified.

At minimum, policy must bind the accepted evidence to:

-   Exact repository identity, including immutable repository ID where
    the evidence makes it available.
-   Expected repository owner and name as additional identity
    attributes.
-   Dedicated release workflow identity and path.
-   Allowed source ref, initially the protected/default `main` branch.
-   Allowed event type, initially `workflow_dispatch` from the permitted
    ref.
-   Expected OIDC issuer and builder identity.
-   Expected source commit and artifact subject digests.
-   Expected provenance predicate type and required predicate fields.

A matching workflow name alone is insufficient. A workflow in another
repository, a fork, a pull-request event, a different ref, or an
unexpected issuer must be rejected.

The workflow itself must enforce permitted trigger/ref conditions. The
backend must independently verify the attested claims. Workflow-side
filtering is not a substitute for verifier-side policy.

The policy must not be overridden by fields inside an untrusted
manifest.

## 6. Threat model

### 6.1 Protected assets

-   Authenticity of the source commit.
-   Integrity of the source archive and runtime lock.
-   Identity of the builder and release workflow.
-   Integrity and interpretation of provenance evidence.
-   Backend trust policy.
-   Correct manifest lifecycle state.
-   Historical auditability of verification decisions.

### 6.2 Threats and required controls

  -----------------------------------------------------------------------
  Threat                              Required behavior
  ----------------------------------- -----------------------------------
  A byte in the source archive is     Reject digest mismatch
  changed                             

  Runtime lock is replaced or         Reject digest mismatch
  modified                            

  Artifact from another repository is Reject repository identity mismatch
  supplied                            

  Similar workflow name is used by    Reject workflow identity mismatch
  another workflow                    

  Attestation comes from a fork or PR Reject event/repository/ref policy
  context                             mismatch

  Commit differs from the release     Reject source commit mismatch
  commit                              

  Subject set is missing, extra,      Reject provenance
  duplicate, or ambiguous             

  Signature, certificate, or          Reject provenance
  transparency proof is invalid       

  Required evidence cannot be         Mark verification incomplete; never
  retrieved                           verified

  Manifest claims `verified` without  Ignore claim and recompute state
  proof                               

  Trusted Root is stale               Apply freshness policy and disclose
                                      limitation

  Artifact storage is unavailable     Mark incomplete; do not substitute
                                      another artifact
  -----------------------------------------------------------------------

### 6.3 Out-of-scope threats and limitations

-   A validly attested build may still contain vulnerable or malicious
    source code.
-   A hash proves byte equality, not software safety.
-   A dependency lock does not prove that dependencies are benign.
-   A successful CI run is not a substitute for code review or security
    testing.
-   Deterministic source archiving does not imply a fully reproducible
    Python environment.
-   Provenance does not establish trading correctness, expected return,
    or financial suitability.
-   Compromise of the trusted GitHub organization/account, release
    workflow, or trusted identity infrastructure remains a high-impact
    residual risk and requires separate account/workflow hardening.

## 7. Verification sequence

The verifier should execute checks in a fail-closed order:

1.  Parse evidence using strict size and structure limits.
2.  Verify the cryptographic bundle, signature, certificate, and
    transparency evidence.
3.  Validate issuer and builder identity.
4.  Validate immutable repository identity and expected owner/name.
5.  Validate workflow identity/path, event type, and source ref.
6.  Validate the expected predicate type and required fields.
7.  Validate source commit identity.
8.  Require exactly the two expected subjects.
9.  Retrieve each artifact using a trusted resolver.
10. Compute SHA-256 from retrieved bytes and compare with the
    corresponding attested subject.
11. Apply policy freshness and Trusted Root requirements.
12. Produce a verification result with evidence references and
    policy/verifier versions.

No manifest field may bypass or weaken these steps.

## 8. Manifest lifecycle

Manifest states retain the following meanings:

-   `verified`: all mandatory cryptographic, identity, policy, source,
    subject, and content checks succeeded.
-   `incomplete`: required evidence or artifact content is unavailable,
    or a required verification step could not be completed.
-   `rejected`: evidence is invalid, contradictory, tampered with, or
    violates trust policy.

A missing artifact store or unavailable evidence is not proof of
maliciousness and should normally yield `incomplete`, not `rejected`. A
confirmed digest mismatch or identity-policy violation yields
`rejected`.

Manifest state must be derived by the verifier. A client-supplied state
is never authoritative.

## 9. Storage and retention

The existing CI artifact retention period is not a durable historical
artifact store. Phase 1 can build and attest artifacts and verify them
while they remain available, but it cannot promise long-term retrieval
merely because an attestation exists.

A later phase must introduce an operator-controlled durable
content-addressed store (CAS), with:

-   content addressed by SHA-256;
-   bounded reads and strict size limits;
-   no-follow file access where applicable;
-   digest verification after retrieval;
-   explicit retention and backup policy;
-   access control and audit logging;
-   no implicit fallback to an untrusted URL or mutable filename.

Until this exists and is configured, the backend must not promote a
manifest requiring unavailable content to `verified`.

## 10. Release workflow controls

The dedicated release workflow should initially:

-   run only for the explicitly permitted manual release event and
    permitted ref;
-   reject pull-request and fork contexts;
-   check out the exact selected commit without accepting a mutable
    branch name as the final source identity;
-   generate the source archive twice and compare bytes;
-   generate the Python 3.12 runtime lock from `requirements-runtime.in`
    only;
-   validate and hash-install the lock in a clean environment;
-   calculate both SHA-256 digests;
-   attest both artifact subjects in one provenance statement;
-   retain or publish the artifacts and verification bundle according to
    the approved retention policy;
-   fail the entire release if any required validation or attestation
    step fails.

The release workflow must not deploy services, change production
configuration, access trading credentials, or place trades.

## 11. Acceptance criteria for Phase 1

  ------------------------------------------------------------------------
  Area                                Acceptance criterion
  ----------------------------------- ------------------------------------
  Source selection                    Archive is built from an exact
                                      commit OID

  Archive scope                       Exact tracked file set under approved
                                      paths; no omissions or extras

  Archive content                     File blobs and symlink targets match
                                      the exact Git tree; executable bits
                                      are preserved; archive attributes
                                      cannot omit or rewrite content

  Archive determinism                 Fixed tar permission mask; two builds
                                      from the same commit are byte-identical

  Runtime lock                        Generated only from
                                      `requirements-runtime.in`

  Lock integrity                      Hash-enforced installation succeeds
                                      in clean Python 3.12

  Provenance subjects                 Exactly two expected subjects are
                                      recorded

  Digest verification                 Each artifact independently matches
                                      its subject SHA-256

  Identity                            Repository, workflow, event, ref,
                                      issuer, and builder policy are
                                      enforced

  Cryptography                        Invalid
                                      signature/certificate/transparency
                                      evidence is rejected

  Tampering                           Changed artifact bytes are rejected

  Offline path                        Bundle verification works with an
                                      explicit Trusted Root and reports
                                      freshness

  Failure behavior                    Missing evidence/content never
                                      yields `verified`

  Manifest                            State is derived by verifier, not
                                      accepted from caller

  Scope safety                        No production deployment, trading,
                                      or main-branch mutation
  ------------------------------------------------------------------------

## 12. Security test plan

Tests must cover at least:

-   altered source archive;
-   altered runtime lock;
-   wrong subject digest;
-   missing, extra, duplicated, or unexpected subject;
-   wrong repository ID, owner, or name;
-   wrong workflow path or identity;
-   wrong issuer or builder;
-   wrong ref or event type;
-   pull-request and fork provenance;
-   wrong source commit;
-   malformed or oversized evidence;
-   invalid signature or certificate;
-   missing/invalid transparency evidence;
-   expired or otherwise unacceptable certificate evidence;
-   stale Trusted Root behavior;
-   offline bundle verification;
-   unavailable artifact storage;
-   resolver path traversal and symlink handling;
-   manifest attempts to override trust policy or verification state;
-   policy and verifier version recording.

All negative cases must fail closed.

## 13. Implementation phases

### Phase 1 --- Build and attest

-   Finalize artifact contract.
-   Add a dedicated release workflow.
-   Build and validate the two artifacts.
-   Attest both subjects in one provenance statement.
-   Add CI-side verification tests and a reproducible evidence bundle.

### Phase 2 --- Backend verification integration

-   Implement provider-independent evidence and cryptographic verifier
    interfaces.
-   Integrate with existing artifact resolver abstractions.
-   Apply immutable application-owned trust policy.
-   Connect verification outcomes to manifest lifecycle.
-   Keep promotion explicit and fail-closed.

### Phase 3 --- Durable storage and optional provider expansion

-   Add and configure durable CAS storage.
-   Define retention, backup, access, and audit policies.
-   Consider Cosign/KMS or another provider only if a concrete
    operational need justifies it.
-   Reassess Trusted Root refresh and historical verification policy.

No phase automatically authorizes production activation or PR merging.

## 14. Repository observations informing this design

The current repository work has established or exposed the following
constraints:

-   Runtime and development dependency inputs are separate.
-   `requirements-runtime.in` contains version ranges; lock regeneration
    is therefore a time-specific resolution.
-   The backend currently has no standalone package metadata or
    established Docker build target suitable for selecting a wheel or
    container image as the Phase 1 subject.
-   Existing manifest evidence fields may remain null until real
    evidence is available.
-   Existing dependency-lock resolver expects an operator-configured
    content-addressed store; that store is not yet configured for
    production.
-   Current CI artifact retention is temporary and does not provide
    durable historical artifact retrieval.
-   Existing local Git evidence and resolver work does not itself
    constitute a publisher attestation.

These observations are constraints, not authorization to change
production or merge pending pull requests.

## 15. Decisions and approval boundaries

The following design decisions are proposed:

1.  Use GitHub Artifact Attestations as the primary Phase 1 provider.
2.  Keep the verifier provider-independent.
3.  Produce exactly two artifacts: source archive and Python 3.12
    runtime lock.
4.  Record both artifacts as subjects in one provenance statement and
    verify their digests independently.
5.  Use exact repository/workflow/ref/event/issuer/builder policy owned
    by the backend.
6.  Treat the runtime lock as a release-specific resolution snapshot,
    not as deterministically regenerable from version ranges.
7.  Defer durable CAS and optional Cosign/KMS expansion.
8.  Keep all production, trading, merge, and `main`-branch actions
    outside this authorization.

**Approval status:** The user approved this complete design document
on 2026-12-30. Approval authorizes committing the design document only;
it does not authorize implementation, merging, deployment, or production
changes.

## 16. Additional implementation invariants from technical review

### 16.1 One explicit multi-subject attestation

The release workflow must pass both artifact paths explicitly to one
multi-subject invocation of `actions/attest`. Automatic subject
discovery must not be relied upon for this release contract.

After the action completes, the workflow must inspect the generated
attestation bundle and assert:

- exactly two subjects are present;
- the subject names are exactly the two approved artifact names;
- each subject has the independently calculated SHA-256 digest;
- no missing, duplicate, extra, or ambiguous subject exists.

A successful action exit code alone is not sufficient evidence that the
release contract was met.

### 16.2 Immutable repository identity

The verifier must extract the immutable numeric repository ID from the
signing certificate/evidence and compare it with the operator-configured
expected repository ID. Repository owner and name are additional
identity checks, not substitutes for the immutable ID check. This is
especially important for offline bundles and repository rename/reuse
scenarios.

If the required repository ID cannot be established from the evidence,
the verifier must not return `verified`.

### 16.3 Lock-generation toolchain record

The release workflow must pin and record the lock-generation toolchain,
including:

- CPython 3.12.16;
- pip 26.3.1;
- pip-tools 7.7.0;
- target platform `ubuntu-24.04`;
- relevant resolver and package-index configuration.

The installer stack itself must be installed from the checked-in
`.github/requirements-lock-toolchain-py312.lock` file using both
`--require-hashes` and `--only-binary=:all:`. The lock pins the exact
wheel hashes for pip, pip-tools, and their direct installer/build
dependencies. The minimum pip version must remain at least 26.2.2 to
include the updated certificate trust bundle required after the eMudhra
CA incident; pip-tools 7.7.0 requires pip 26.2.2 or newer and is tested
against pip 26.3.

These details improve auditability and protect tool installation
integrity. They do not make a range-based runtime dependency input
deterministically resolve to identical bytes against future package-index
state.

### 16.4 Action revision review

Before implementation, inspect the exact `actions/attest` revision and
its current input/output contract. Pin the reviewed immutable commit SHA.
Do not use a mutable version tag as the final security pin.


### 16.5 Exact source archive correspondence

A deterministic archive is not sufficient if Git archive attributes can
change what is exported. The implementation must compare the resulting
tar entries with `git ls-tree` for the selected commit, then compare
regular-file contents and symlink targets with their Git blobs. It must
reject unsupported object modes, missing or extra paths, unsafe archive
paths, and content or executable-mode mismatches. Pin `tar.umask` so the
archive mode bits do not depend on runner configuration.

Regression tests must prove that `export-ignore` and `export-subst`
cannot silently alter the release source artifact.
