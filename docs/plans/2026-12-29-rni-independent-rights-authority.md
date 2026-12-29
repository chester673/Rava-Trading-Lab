# RNI Independent Rights Authority Implementation Plan

> **For agentic workers:** Use the host's available task-by-task implementation workflow. Steps use checkbox ([ ]) syntax for tracking.

**Goal:** Implement an isolated, revocation-aware RNI rights authority and source resolver, with signing behind a KMS/HSM adapter and no production activation.

**Architecture:** A separate Rights Authority owns versioned decisions and one-time permits. A read-only resolver fetches exact immutable revisions and independently hashes title/body. A KMS/HSM adapter signs DSSE PAE; the Writer verifies signatures and uses database-serialized permit consumption/finalization so revocation cannot race past persistence.

**Tech Stack:** Python async protocols/adapters, PostgreSQL migrations/functions/roles, Ed25519 DSSE/in-toto, existing RNI contracts, unittest and GitHub Actions.

## Global Constraints

- Keep main unchanged; build on the approved PR #12 head in a separate feature branch.
- Never merge a pull request without separate explicit approval.
- Do not activate production news providers, translation engines, KMS/HSM keys or live rights decisions.
- Preserve rni-canonical-source-v1 exactly: title/body remain separate UTF-8 strings; no trimming, normalization, rewrite, cleanup or concatenation; compute independent SHA-256 hashes.
- Internal translation requires collection, storage, internal_research and translation all explicitly permitted. Display/redistribution remain separately enforced by the read API.
- Unknown, expired, revoked, superseded, mismatched or unsupported versions fail closed.
- Private keys never enter repository, database, CI, fixtures, logs or application configuration.
- Preserve historical legacy rows without inferred title/body values or fabricated attestations.
- Runtime roles are least-privilege; no service is table/schema owner, superuser or member of another service role.
- No translation persistence may bypass atomic permit finalization.
- Use TDD: each task begins with a focused behavioral test and verified failing result. Scaffold/import errors are not behavioral red tests.

---

### Task 1: Versioned rights decision ledger and audit events

**Files:**
- Create: backend/migrations/0009_rni_rights_decision_ledger.sql
- Create: backend/migrations/0013_rni_rights_authority_write_boundary.sql
- Modify: backend/ops/rni_rights_authority_roles.sql
- Create: news-intelligence/rights_decision_store.py
- Create: tests/strategy_spec/test_news_rights_decision_store.py
- Modify: docs/research/news-intelligence-operations.md

**Interfaces:**
- Consumes: SOURCE_CONTRACT_VERSION, REQUIRED_RIGHTS and canonical_source_fields.
- Produces: RightsDecisionRecord; RightsDecisionStore.get_current_approved_decision(decision_id), append_decision_version(record), revoke_decision(decision_id, version, actor_id, reason_code).

- [ ] **Step 1: Add focused failing tests.** Verify version 1 creation; immutable version 1 after version 2; current lookup returns only current approved version; revoked/expired/superseded decisions are not returned; duplicate versions fail; incomplete rights/scope fail; audit events are append-only and contain no source text.
- [ ] **Step 2: Verify the failure.** Run: python -m unittest tests.strategy_spec.test_news_rights_decision_store -v. Expected: behavior tests fail because store/schema do not exist; fix import/scaffold failures before classifying a red test.
- [ ] **Step 3: Implement.** Add versioned decision/current-version/event tables with unique keys and CHECK constraints. Store identifiers, hashes and references only. Append decision versions and revocations transactionally; preserve immutable historical versions/events. Runtime authority writes are now routed through `rni_append_rights_decision_v1` and `rni_revoke_rights_decision_v1`; the application role has SELECT plus EXECUTE only, while each function atomically updates the projection and appends its audit event.
- [ ] **Step 4: Verify pass.** Run the focused unittest command. Expected: all version, status, scope, rights and append-only tests pass.
- [ ] **Step 5: Integration.** Run PostgreSQL migration/role integration tests discovered from repository CI and the full strategy-spec suite. Expected: lexical migrations apply on disposable PostgreSQL; legacy rows remain unchanged.
- [ ] **Step 6: Commit.** git add the four task files; git commit -m "feat(rni): add versioned rights decision ledger".

### Task 2: Immutable source resolver and database-enforced source protection

**Files:**
- Create: backend/migrations/0010_rni_canonical_source_view.sql
- Create: news-intelligence/canonical_source_resolver.py
- Create: tests/strategy_spec/test_news_canonical_source_resolver.py
- Create: backend/ops/rni_rights_authority_roles.sql
- Modify: news-intelligence/news_contracts.py
- Modify: news-intelligence/postgres_repository.py
- Modify: tests/strategy_spec/test_news_postgres_integration.py
- Modify: docs/research/rni-independent-rights-authority-architecture.md
- Modify: docs/research/news-intelligence-operations.md

**Interfaces:**
- Consumes: CanonicalSourceResolver.get_exact_source_revision(provider_id, provider_item_id, revision_id); canonical_source_fields(title_text, body_text).
- Produces: PostgreSQL resolver over the narrow view and NOLOGIN group rni_rights_source_reader. Ingestion explicitly stamps rni-canonical-source-v1; legacy rows without that marker remain inaccessible to attestation.

- [ ] **Step 1: Add failing tests.** Test exact composite-key selection; mismatched row identity; missing/null/empty/non-string headline/body; title-only/body-only digest changes; byte preservation of whitespace/Unicode; legacy unversioned rows are excluded; no latest-revision fallback; resolver can read only the canonical view; runtime UPDATE/DELETE/TRUNCATE is rejected.
- [ ] **Step 2: Verify failure.** Run: python -m unittest tests.strategy_spec.test_news_postgres_source_resolver -v. Expected: resolver/migration/role behavior is absent; correct scaffolding errors before evaluating behavioral red.
- [ ] **Step 3: Implement.** Query the security-barrier view by all three primary-key fields, compare indexed and JSON record identities, require the explicit v1 marker, map headline/body exactly and return immutable values. Add UPDATE/DELETE/TRUNCATE triggers. Grant source-reader SELECT only on the narrow view; no base-table, ledger or signer access. Update ingestion to persist the v1 marker for newly normalized exact source text.
- [ ] **Step 4: Verify pass.** Run focused unittest. Expected: identity, exact-byte, fail-closed and privilege-denial tests pass.
- [ ] **Step 5: Integration.** Run PostgreSQL migration and role-switching tests. Expected: ingestion writes versioned immutable snapshots; resolver reads the view but cannot read the base table or write; legacy unversioned rows are excluded; runtime UPDATE/DELETE/TRUNCATE fails.
- [ ] **Step 6: Commit.** git add the five task files; git commit -m "feat(rni): enforce immutable canonical source resolution".

### Task 3: KMS/HSM signer contract and independently verified adapter

**Files:**
- Create: news-intelligence/rights_signer.py
- Create: news-intelligence/kms_signer_adapter.py
- Create: tests/strategy_spec/test_news_kms_signer_adapter.py
- Modify: news-intelligence/rights_authority.py

**Interfaces:**
- Consumes: RightsSigner.sign_dsse_pae(message) and RightsSignature.
- Produces: provider-neutral KMS client protocol, immutable key-version metadata, pinned public-key interface and KmsRightsSigner.

- [ ] **Step 1: Add failing tests.** Test valid PAE signature; unexpected key version; malformed signature; wrong signature; timeout/unavailable signer; disabled key; and no signer call when source/rights validation fails. Ensure production adapter does not accept raw private-key bytes.
- [ ] **Step 2: Verify failure.** Run: python -m unittest tests.strategy_spec.test_news_kms_signer_adapter -v. Expected: adapter contract absent; correct scaffolding failures before behavioral classification.
- [ ] **Step 3: Implement.** KMS client accepts signing bytes and returns signature plus key-version ID. Resolve pinned public key, verify Ed25519 independently, and re-check the active key registry after the remote signing call so a mid-call revocation discards the signature. The KMS provider must itself reject disabled key versions; a registry recheck cannot eliminate every race. No private-key export API or raw private-key config. Fake KMS exists only in tests.
- [ ] **Step 4: Verify pass.** Run focused unittest. Expected: signature, key identity, timeout and fail-closed tests pass with ephemeral test keys.
- [ ] **Step 5: Integration.** Run existing authority and DSSE tests. Expected: valid v1 envelopes remain valid; invalid signer output is rejected before issuance.
- [ ] **Step 6: Commit.** git add the four task files; git commit -m "feat(rni): add pinned KMS rights signer adapter".

### Task 4: One-time permits and atomic revocation-aware finalization

**Files:**
- Create: backend/migrations/0011_rni_translation_permits.sql
- Create: backend/migrations/0012_rni_translation_permit_finalization.sql
- Create: backend/migrations/0013_rni_rights_authority_write_boundary.sql
- Create: backend/migrations/0014_rni_translation_provider_operation_ledger.sql
- Create: news-intelligence/translation_permit_service.py
- Modify: news-intelligence/translation_v1.py
- Modify: news-intelligence/translation_repository_v1.py
- Modify: backend/ops/rni_translation_roles.sql
- Modify: backend/ops/rni_rights_authority_roles.sql
- Create: tests/strategy_spec/test_news_translation_permit_security.py
- Modify: tests/strategy_spec/test_news_translation_v1.py
- Modify: tests/strategy_spec/test_news_translation_repository_v1.py
- Modify: tests/strategy_spec/test_news_postgres_integration.py

**Interfaces:**
- Consumes: decision ledger, verify_translation_rights_attestation_v1 and exact operation idempotency key.
- Produces: PostgresTranslationPermitService.issue/consume, immutable TranslationPermit value, and SECURITY DEFINER functions rni_issue_translation_permit, rni_consume_translation_permit and rni_finalize_translation_permit.
- The authority deployment receives only the authority pool; the writer deployment receives only the writer pool. No policy row is seeded, so production issuance stays disabled until DBA configuration.

- [x] **Step 1: Add tests.** Regression coverage includes signed-envelope verification, operation/source/hash binding, consume-before-provider with operation-ID propagation, atomic claimed-to-dispatching transition with current-rights/expiry recheck, revocation-before-dispatch denial, ambiguous provider timeout propagation without false unavailable persistence, writer direct-INSERT denial, repeated-consume rejection, concurrent single-winner consumption, authority-role direct-write denial, schema-owner CREATE revocation, revocation-before-finalize and atomic audit rollback.
- [ ] **Step 2: Verify failure.** A separate Red result for every permit/finalization regression is not recorded in this plan. Do not infer Red from later Green results; keep this TDD evidence item open rather than fabricating a failure.
- [x] **Step 3: Implement.** Implemented database-policy-capped operation-bound permits, separate authority/writer pool capabilities, exact decision/source/hash/language/evidence binding, current-version checks, consumed-permit finalization, shared decision-row locking, immutable permit evidence, append-only audit and direct writer INSERT removal. Migration 0014 adds the metadata-only operation ledger: permit consumption creates a claimed row; a separate one-time SECURITY DEFINER transition rechecks current decision/version and both expiries under the established lock order before marking dispatching immediately before provider invocation; revocation-before-dispatch is denied; finalization atomically marks finalized. Writer status reads use a narrow function, with no direct table access. Role bootstrap assigns object ownership to the NOLOGIN schema owner and grants only EXECUTE.
- [x] **Step 4: Verify pass.** CI #1841 passed the full PostgreSQL-backed strategy-spec workflow on exact head 1411f89a09db28139c21e97fe21984eee805ee85; subsequent full runs #1853, #1856 and #1857 also passed. This covers the permit/finalization suite in the ephemeral PostgreSQL 16 service.
- [x] **Step 5: Integration.** PostgreSQL role, translation repository, permit lifecycle, revocation and full RNI integration tests passed in CI. Production-like role-catalogue validation and production migration execution remain release gates.
- [x] **Step 6: Commit.** The permit, migration, role and integration changes are committed on feat/rni-rights-authority-design.

### Task 5: Authority API, operations, security review and release gates

**Files:**
- Create: news-intelligence/rights_authority_api.py
- Create: tests/strategy_spec/test_news_rights_authority_api.py
- Modify: docs/research/news-intelligence-operations.md
- Modify: docs/research/rni-canonical-source-contract-v1.md
- Create: docs/runbooks/rni-rights-authority-operations.md

**Interfaces:**
- Consumes: decision store, v2 Rights Attestation Issuer (which encapsulates exact source resolver and signer), and permit service.
- Produces: authenticated internal decision/revocation/permit API, operations documentation, vendor-neutral runbook and deployment gates.

- [x] **Step 1: Add failing tests.** Added API tests for missing service authentication; unauthorized and resource-out-of-scope approvers; decision evidence validation; authority-generated permit evidence; revoked/expired/source-mismatch behavior through the injected issuer boundary; bounded bodies; metadata-only logs; no docs/public read routes; and no actor/signature/key material trust from request bodies.
- [x] **Step 2: Verify failure.** CI #1844–#1852 recorded behavioral Red results as the API boundary, keyword forwarding, correlation validation and resource-scoped authorization were introduced. In particular, #1852 on test-only commit 859220aca5ef2695184ae35307165a876e3e9d4f failed the new source-scoped authorization tests as expected.
- [x] **Step 3: Implement.** Added internal authenticated routes, injected host authentication and resource-scoped approver authorization, permit-issuer authorization, 64 KiB JSON body limits, explicit error codes, correlation IDs and metadata-only action logs. Added operations and source-contract documentation plus docs/runbooks/rni-rights-authority-operations.md for key rotation/compromise, backup/restore, migration/forward-fix and ambiguous provider outcomes.
- [x] **Step 4: Verify pass.** Focused API tests pass as part of the full strategy-spec suite.
- [x] **Step 5: Integration.** CI #1856 passed on exact head d28dec3317916489e0fc0d438132ceb9d09c5c47: 581 tests, OK; Strategy Specification validation returned VALID: Strategy Specification 1.0.0. PostgreSQL 16 integration ran in the ephemeral CI service. No production integration or secret was enabled.
- [x] **Step 6: Commit.** API, tests, operations documentation, source-contract documentation, plan checkpoint and runbook are committed on feat/rni-rights-authority-design. PR #14 remains Draft/open and unmerged.

## Unresolved external operational decisions

- Infrastructure owner selects KMS/HSM vendor and deployment region; adapter remains vendor-neutral.
- Security/product owner selects approver identity provider and authorization workflow; identity is injected, not invented.
- Security owner sets maximum permit lifetime from measured provider latency and revocation objectives before production. Tests use a short configurable fixture value; no production default is implied.
- Production provider, translator or signer activation requires separate explicit release authorization.


### Task 4A: Bind operation kind to signed authority scope and enforce it in PostgreSQL

**Files:**
- Add: `backend/migrations/0015_rni_translation_operation_kind.sql`
- Modify: `news-intelligence/rights_attestation.py`
- Modify: `news-intelligence/rights_authority.py`
- Modify: `news-intelligence/rights_decision_store.py`
- Modify: `news-intelligence/translation_permit_service.py`
- Modify: `news-intelligence/translation_v1.py`
- Modify: `backend/ops/rni_translation_roles.sql`
- Modify: rights-authority, permit, translation and PostgreSQL integration tests.

**Contract:** Introduce a new DSSE predicate type v2. Its exact scope includes `action`, `target_language` and `operation_kind`; the only accepted kinds are `provider_translation` and `human_correction`. No v1 envelope is accepted for new permit issuance. The operation kind is copied only from the approved immutable decision, never from an untrusted caller default.

**Database invariants:**
1. Migration 0015 upgrades decision scope validation and adds immutable operation-kind binding to permits and operation ledger.
2. Permit issuance checks the approved decision scope and signed v2 payload agree on operation kind.
3. Consume copies the immutable kind into the ledger in the same transaction.
4. Provider dispatch is available only for `provider_translation`.
5. Finalization requires `dispatching` for provider translations and `claimed` for human corrections; correction artifacts must have reviewer identity and exact predecessor lineage.
6. Runtime roles retain EXECUTE-only access. Direct INSERT/UPDATE/DELETE/TRUNCATE on the new or existing control tables remains denied.
7. Unknown, absent, mismatched and legacy kinds fail closed.

**TDD sequence:**
- [x] Add focused unit tests for v2 scope acceptance, missing/unknown kind rejection, v1 rejection for new permits, and issuer binding to the approved decision.
- [x] Add SQL integration tests proving provider finalization from claimed is denied, human correction dispatch is denied, provider finalization from dispatching succeeds, human correction from claimed succeeds only with correction lineage, and kind tampering/direct table writes are denied.
- [x] Observe and record a genuine failing behavioral test: CI #1839 failed the new SECURITY DEFINER search_path regression test against the previous writable-schema search_path.
- [x] Implement the Python and SQL changes. Migrations 0011–0015 pin trusted search_path and enforce operation-kind v2 binding and lifecycle constraints.
- [x] Run focused unit and PostgreSQL integration tests, then the full strategy-spec workflow. CI #1841 passed 566 tests and the validator on exact head 1411f89a09db28139c21e97fe21984eee805ee85; subsequent full runs #1853 and #1856 also passed.
- [x] Update PR metadata after verification; PR #14 remains Draft/open and is not merged.


### Task 4A implementation checkpoint — verified; production release gates remain open

Implemented on `feat/rni-rights-authority-design`:
- Added the v2 DSSE verifier and Rights Authority issuer with exact signed `operation_kind` scope.
- Rights decision validation now requires one of the two explicit kinds.
- Permit issue/consume APIs and immutable permit objects carry the kind; legacy v1 envelopes are rejected for new permits.
- Migration 0015 adds nullable legacy-compatible columns, immutable permit binding, decision/permit/envelope consistency checks, operation-ledger propagation, provider-only dispatch and kind-specific finalization rules.
- Provider finalization now requires `dispatching`; human correction finalization requires `claimed`, a fresh decision, reviewer identity, integrity/review status and exact predecessor lineage.
- Runtime role signatures and integration fixtures were updated. Regression tests cover legacy rejection, provider finalization without dispatch, human dispatch denial and successful human-correction finalization.

**Verification evidence:** CI #1839 recorded the expected Red result for the search_path regression. CI #1841 passed on exact head 1411f89a09db28139c21e97fe21984eee805ee85 with 566 tests, PostgreSQL 16 integration and Strategy Specification validation. Later full CI #1856 passed on the updated PR head with 581 tests. This verifies the ephemeral CI environment only; production-like role-catalogue validation, production migrations and service activation remain unauthorized.


**Additional security review incorporated after the first implementation pass:**
- SQL issuance now compares the decoded v2 predicate's decision ID, action, target language, operation kind, source-contract version, authorization document, approver, issued/expiry timestamps and rights classification against the locked approved decision. PostgreSQL checks payload metadata; DSSE cryptographic verification remains in the Authority and Writer services.
- SQL comparisons use null-safe `IS DISTINCT FROM` for legacy/missing values. Legacy permits with NULL operation kind cannot be consumed, dispatched or finalized.
- Both runtime roles and the read-only role explicitly lose direct access to permit and operation-ledger tables; the Rights Authority role also loses direct access to translation artifacts.
- Added PostgreSQL integration cases for signed-kind substitution, provider finalization without dispatch, human-correction dispatch denial and a successful human-correction lifecycle from `claimed` to `finalized`.


### Task 5 implementation checkpoint — CI verified; production release gates remain open

Implemented on feat/rni-rights-authority-design:
- Added news-intelligence/rights_authority_api.py with three internal POST routes for decision append, revocation and permit issuance.
- App construction requires injected authentication, resource-scoped approver authorization, permit-issuer authorization, decision store, v2 attestation issuer and permit service. No identity provider or KMS vendor is selected.
- Approver authorization receives action and resource metadata so the host can enforce source-scoped approval/revocation. approver_id and revocation actor are derived from authenticated subject_id; recorded_by and permit actor are derived from service_id. Request-body actor values are ignored.
- Permit evidence is generated by the injected RightsAttestationIssuer after exact source resolution and independent title/body hashing. Caller-supplied DSSE envelopes are ignored; the permit service independently verifies the authority-generated envelope.
- Added 64 KiB JSON body bounds, explicit HTTP error mapping, correlation IDs, metadata-only action logs and disabled docs/OpenAPI routes. The deployment path must still be private-network-only; the /internal path itself is not a network security control.
- Added tests for authentication/authorization denial, source-scoped approver checks, actor provenance, caller-envelope non-trust, bounded bodies, metadata-only logs, route exposure and malformed correlation IDs.
- Operations and source-contract docs now describe migrations 0009–0016, two-stage role bootstrap, one-to-one LOGIN/group mapping and the resource-scoped API callback contract. The vendor-neutral runbook covers key onboarding/rotation/compromise, revocation, ambiguous provider outcomes, backup/restore, migration/forward-fix and audit handling.

TDD evidence:
- CI run #1852 on test-only commit 859220aca5ef2695184ae35307165a876e3e9d4f produced the expected Red result for the new resource-scoped authorization contract.
- CI run #1853 passed on exact implementation head d30b4e3de294864da253238517dec89e52e4dd77: 581 tests, OK; Strategy Specification validator returned VALID: Strategy Specification 1.0.0.
- CI run #1856 passed on exact documentation/runbook head d28dec3317916489e0fc0d438132ceb9d09c5c47: 581 tests, OK; Strategy Specification validator returned VALID: Strategy Specification 1.0.0.

Production release gates still open:
- Inject and independently review the real host identity provider and approver/revoker policy.
- Provide private ingress/network policy, TLS, rate limits and cross-tenant/source authorization tests.
- Protect the PostgreSQL rejection ledger with retention, monitoring/alerting, access review and independently protected immutable export; PostgreSQL superusers and physical database operators remain outside trigger-level append-only guarantees.
- Provision no production database, KMS/HSM, signing keys, provider, translator or live rights decisions until separately approved.
- Rehearse migration/rollback, backup/restore, key rotation and incident response; obtain independent security review.


### Task 5A implementation checkpoint — durable metadata-only rejection audit

Implemented on `feat/rni-rights-authority-design`:
- Added migration 0016 with the append-only `rni_security_audit_events` ledger, allowlisted metadata constraints, mutation-rejecting UPDATE/DELETE/TRUNCATE triggers and a narrow SECURITY DEFINER append function.
- Added `PostgresRejectionAuditSink`; the HTTP boundary requires an injected sink and audits 4xx/5xx responses, including unauthenticated, malformed, oversized, unmatched-route and unhandled-server-error paths.
- Events contain only UUID, route template, method, status, standardized reason code, validated actor identifier when available, and a server-generated correlation UUID. Caller-controlled body/header values are never copied into this field. Request bodies, query strings, raw paths, arbitrary headers, source/translation text and credentials are excluded.
- The runtime Rights Authority role has EXECUTE on the append function but no direct table access. A failed audit append returns a generic 503. An unexpected 500 after a committed side effect is not rolled back by this middleware; existing state ledgers and reconciliation remain necessary.
- CI #1888 passed on exact head `5ec9b5cf7668dcd9b47552dadd02ad521d45499b`: **590 tests, OK**, including the untrusted-correlation regression and PostgreSQL 16 integration; Strategy Specification validator returned `VALID: Strategy Specification 1.0.0`.
- Production still requires independent immutable export, retention, monitoring/alerting, access review and role-catalogue validation.

TDD and verification:
- CI #1863 on test-only head `620f2229673ab75e5ab502806126c8266d81bbe0` recorded the expected Red failure because the API factory did not yet require the audit sink.
- CI #1885 on test-only head `7fdc2ee056c494fd4dab31f22413693d9881513f` recorded a second genuine Red failure: a caller-controlled token-like correlation value was persisted in the rejection event. The fix now generates a request-scoped UUID in trusted middleware and uses it for the durable event and application security logs; body/header values are not copied into either.
- CI #1864 passed after the required sink contract was added.
- CI #1870 passed with 588 tests on `bb80be55f5de67e199ac1cc00f5e29944ab5973e`, including PostgreSQL 16 integration for restricted append access and denied direct mutation.
- Final current-head CI #1874 passed on exact SHA `c410c2b313229f1de9e864459fbe4d8c3f21e21b`: **589 tests, OK**; Strategy Specification validator returned `VALID: Strategy Specification 1.0.0`.
