# RNI Independent Rights Authority — Architecture and Threat Model

**Status:** approved target architecture; implementation baseline  
**Contract:** rni-canonical-source-v1  
**Security posture:** fail closed. This design does not activate production providers, translators, or signing keys.

## 1. Purpose and trust boundaries

Introduce an independently deployable Rights Authority for RNI translation. It owns the rights-decision lifecycle, resolves the exact immutable source revision, and requests signatures from an external KMS/HSM. The translation writer is a separate trust domain: it verifies DSSE/in-toto evidence locally and cannot approve rights, read private signing keys, or alter source revisions.

Components:
1. **Rights Decision Ledger (PostgreSQL):** versioned approvals, current status, revocation events, one-time permits and append-only audit events. Stores identifiers, hashes, rights and evidence references—not article text.
2. **Rights Authority Service:** authenticated internal API. Validates decisions, reads exact source revisions, computes title/body digests, obtains a signature and issues a narrowly scoped permit.
3. **Canonical Source Resolver:** read-only adapter over rni_news_revisions. Selects by the full provider/item/revision primary key, compares row identity, maps headline to title_text and body to body_text, and returns exact strings without trimming, normalization, cleanup or concatenation.
4. **KMS/HSM signer:** retains Ed25519 private keys outside application, database, repository, logs and CI. Returns signature plus immutable key-version identity. The adapter checks the pinned active registry record both before and after the remote signing call; the KMS itself must also reject disabled/revoked key versions because a registry recheck alone cannot eliminate a revocation race.
5. **Translation Writer:** verifies the DSSE envelope against pinned public keys and uses atomic permit consumption/finalization. It cannot write decision or source rows directly.
6. **Read API/research:** existing projections remain allowlisted. Runtime readers cannot select attestations, private decision references or signer metadata.

## 2. Versioned decision model

### rni_rights_decisions

Each logical decision has immutable versions keyed by (decision_id, decision_version). Required fields:
- status: approved, revoked, expired or superseded
- provider_id, provider_item_id, source_revision
- source_contract_version, source_title_hash, source_body_hash
- rights_classification containing exactly the six PR #12 rights
- scope with action translate and exact target_language
- authorization_document_ref, approver_id, issued_at, expires_at
- recorded_at, recorded_by and audit correlation ID

A changed approval, scope, right or source digest creates a new version; it never edits historical approval data. The current-version pointer identifies the only version eligible for new permits. Revocation is an append-only event and blocks new permits and finalization for that version. Expiry is checked using the database clock, not caller time.

### rni_rights_decision_events

Append-only events currently emitted by the database boundary: approved, revised, revoked, permit_issued, permit_consumed and permit_finalized. Store actor/service identity, decision/version, permit ID, timestamps, correlation ID and reason code. A separate metadata-only audit path for rejected/expired attempts remains a production gate; failed transactions must not silently claim to have recorded a rejection event. Never store source text, translated text, private keys, raw provider payloads or authorization-document contents.

### rni_translation_provider_operations

A metadata-only operation ledger is created atomically by the database transition from permit state issued to consumed. Its operation_id is the primary key and its permit_id is unique. It records exact provider/item/revision, independent title/body hashes, target language and timestamps; it never stores source text, translated text, credentials or raw provider payloads.

States:
- claimed: the one-time permit was consumed, but no provider dispatch has yet been claimed. Human corrections can finalize directly from this state.
- dispatching: the writer made a separate one-time database transition immediately before invoking the provider. If the process crashes or the provider call times out, this state deliberately remains and the upstream outcome may be unknown.
- finalized: the translation artifact was committed and the same database transaction marked the operation finalized with its translation ID.

The translation writer reads operation status only through a narrow SECURITY DEFINER function; it has no direct table SELECT or write privilege. This ledger is a durable control-plane record, not an upstream result store: this PR does not yet implement a provider-specific reconciliation adapter. Each future adapter must query the provider by the same operation_id, validate the returned operation identity and result, and must never resend an ambiguous request merely because the provider lookup is inconclusive. The dispatch-claim function locks the current decision first, then the permit, verifies current approval/version and both expiry windows, and only then advances claimed to dispatching. This transaction is the dispatch authorization linearization point: revocation committed before it blocks dispatch; revocation committed after it cannot retroactively cancel an already-authorized external operation. Provider cancellation, where supported, is a separate incident-control capability. A dispatching operation is not a retry grant. The provider adapter must reconcile the upstream operation by the same operation_id (using upstream idempotency/status APIs where supported). If the provider cannot prove the outcome, the operation remains ambiguous for controlled manual reconciliation; it must never be dispatched again automatically.

### rni_translation_permits

Each single-use permit binds a unique permit ID and operation/idempotency ID to:
- decision ID and exact version
- provider/item/revision and source contract version
- independent title/body SHA-256 digests
- target language and action translate
- DSSE envelope digest and signer key ID
- issue/expiry timestamps and state (issued, consumed, finalized). Expired or revoked permits remain non-reusable in their last state; they are never reset.

A permit cannot be replayed for another source, hash, language, decision version or operation.

## 3. Authorization and atomic revocation

A simple status check followed later by INSERT has a revocation race. Use a short-lived one-time permit and database-serialized finalization:

1. Authority loads the current approved decision version and exact source revision.
2. Resolver recomputes both hashes. Identity or digest mismatch rejects issuance before signing.
3. Authority checks collection, storage, internal_research and translation are explicitly permitted, exact action/language scope, authorization reference, approver and validity window.
4. KMS/HSM signs DSSE PAE. Authority independently verifies the returned signature against the pinned public key before releasing the envelope.
5. Writer verifies the envelope and permit binding before invoking a translation engine.
6. Writer atomically consumes the permit only if the exact decision version remains current, approved and unexpired. The database returns success only for the first issued-to-consumed transition; a repeated consume is denied and must never be treated as fresh permission to call the provider.
7. The issued-to-consumed database transition atomically creates a metadata-only operation row in state claimed. Immediately before external execution, Writer atomically advances it once to dispatching, then invokes the provider with the same operation idempotency key. Provider adapters must map it to an upstream idempotency facility where supported and retain it for reconciliation. If the provider outcome is ambiguous (for example, a timeout after dispatch), the caller must reconcile provider state rather than repeat the call merely because the same permit can be re-issued idempotently; an exception must not be silently converted into an unavailable translation.
8. After translation and field-level integrity checks, Writer finalizes through a database function in the same transaction that inserts the artifact and changes the provider-operation ledger from dispatching to finalized. Finalization may return the already stored artifact for an exact idempotent persistence retry, but that path does not re-authorize provider execution. The function locks the decision/current-status row, checks permit state and expiry, rechecks current approval and source binding, and inserts the translation.
8. Revocation serializes against finalization on the same decision row. If revocation commits first, finalization fails. If finalization commits first, the artifact was authorized at its database commit linearization point; read/display rights remain independently enforced.

The writer must not have direct table INSERT permission if the finalization function performs the insert. Grant only EXECUTE on narrowly scoped SECURITY DEFINER functions. Pin the function owner to a NOLOGIN role, use `search_path = pg_catalog, public, pg_temp` (temporary schema explicitly last), fully qualify objects, revoke PUBLIC execution and test role escalation/search_path attacks. No dynamic SQL or caller-supplied identifiers.

A consumed permit that expires or is revoked before finalization cannot be finalized. It remains consumed and non-reusable; the Authority API must record the denial as metadata-only audit evidence. It is never silently reset.

## 4. Source revision integrity

The source key is (provider_id, provider_item_id, revision_id). Migration 0010 adds a nullable source_contract_version column. The ingestion repository writes rni-canonical-source-v1 only for revisions persisted after exact-field preservation is enforced. The read-only view rni_rights_canonical_source_v1 exposes only the composite identity, schema/record identity checks, exact title/body fields and source-contract marker. It filters out legacy rows with a NULL marker; no old row is silently reinterpreted or attested.

Migration 0010 also rejects UPDATE, DELETE and TRUNCATE on rni_news_revisions. Any DBA break-glass path must be separate, audited, time-limited and unavailable to service logins. Ingestion uses a dedicated role with only required INSERT/provider-state permissions and is not table owner.

The rni_rights_source_reader NOLOGIN group receives SELECT only on the security-barrier canonical source view and no direct privileges on rni_news_revisions, translations or the rights ledger. It receives no write, DDL or signer access. The resolver queries the view by the full composite identity, compares the stored record identity with the indexed columns, requires schema 1.0.0 and source contract v1, maps headline/body without trimming or normalization, then recomputes independent UTF-8 SHA-256 digests.

## 5. Cryptographic key lifecycle

- Private Ed25519 keys are generated and retained in KMS/HSM; no export into application memory or environment variables.
- Every signing response includes a stable key-version ID. Authority checks it against the active key registry, compares the registry public key to an independently configured SHA-256 fingerprint pin, and independently verifies the Ed25519 signature before release. Key status and fingerprint are rechecked for every signing operation.
- Writer pins public keys by key ID and lifecycle status. Unknown, disabled, revoked or unexpected key IDs fail closed.
- Rotation is overlap-based: distribute and verify the new public-key fingerprint, activate it for new attestations, then retire the old key only after maximum attestation/permit lifetime and audit retention. Historical signatures remain verifiable but cannot authorize new work.
- Compromise disables the signer version, revokes its writer trust entry, rejects outstanding permits and requires re-authorization under a new key. Historical envelopes are never rewritten.
- CI uses ephemeral test keys only.

## 6. Database roles

Introduce separate NOLOGIN groups:
- rni_news_ingestion_writer: SELECT/INSERT on immutable source revisions, SELECT/INSERT/UPDATE on provider checkpoint state, and INSERT on quarantine. No UPDATE/DELETE/TRUNCATE on source revisions.
- rni_rights_authority_writer: SELECT on the immutable decision ledger/current projection and EXECUTE on the narrow append/revoke/permit-issuance SECURITY DEFINER functions only; no direct ledger, projection, event, sequence or permit-table writes/reads, no translation writes and no signer secrets. The functions atomically append decision facts, update the current projection and append audit events.
- rni_rights_source_reader: SELECT on the narrow canonical source view only; no direct base-table access.
- rni_translation_writer: required translation metadata reads and EXECUTE on consume/finalize functions only; no direct ledger/source writes, permit-table reads or direct translation INSERT.
- rni_translation_reader: existing public column allowlist only; no attestation or ledger access.
- rni_schema_owner: NOLOGIN owner for controlled migrations/functions; no runtime login.

Runtime LOGIN principals are separate and receive one matching group only. Never reuse migration login for services. Audit function owners/default privileges; PUBLIC must not inherit execute rights.

## 7. Threat model

| Threat | Control | Failure outcome |
|---|---|---|
| Caller forges hashes | Resolver fetches immutable revision and recomputes both hashes | Reject before signing |
| Source identity substitution | Composite-key lookup and DSSE subject comparison | Reject |
| Approval changes after issuance | Versioned ledger and current-version check at consume/finalize | Reject |
| Revocation races with persistence | Decision-row lock and atomic finalization | Database commit order decides authorization |
| Permit replay/cross-request reuse | Single-use permit bound to operation, source, hashes, language and version | Reject |
| Writer self-approves | Separate roles; writer cannot mutate ledger | Permission denied |
| DB privilege escalation | NOLOGIN owners, fixed search_path, qualified SQL and role tests | Transaction fails |
| KMS returns wrong key/signature | Pinned key ID and independent Ed25519 verification | Reject before envelope release |
| Key compromise | Key lifecycle registry, revocation and rotation runbook | Reject compromised key |
| Source mutation/deletion | DB trigger and role isolation | Reject UPDATE/DELETE |
| Private evidence leaks via API | Column allowlists and reader grants | Query denied/field absent |
| Logs leak content/secrets | Metadata-only structured audit and redaction | No raw content logged |
| Clock skew extends authorization | Database clock and bounded permit lifetime | Expired permit rejected |
| Retry duplicates output | Unique permit/operation and idempotency constraints | Exact retry returns same artifact; conflict rejected |
| Provider timeout/crash leaves outcome unknown | Durable dispatching operation ledger and upstream reconciliation by operation_id | No automatic redispatch; unresolved outcome remains quarantined |

## 8. Observability and incident handling

Audit actor/service, decision/version, permit, source identity, field digests, key ID, action, result code, database timestamp and correlation ID. Never log article/translation text, DSSE payload bytes, signatures, private key handles, credentials or document contents.

Alert on invalid signatures, unknown key IDs, replay, source-hash mismatch, revocation/finalization conflicts, role-denied writes, unexpected signer versions and private-column access attempts.

Incident response must disable compromised key versions, reject outstanding permits, revoke affected decisions, preserve audit events, rotate service credentials and re-check affected source/translation integrity. Never automatically re-sign historical artifacts.

## 9. Production deployment gates

1. DBA-reviewed migrations and role bootstrap tested on disposable PostgreSQL.
2. Source immutability and resolver least-privilege tests pass under actual role switching.
3. Decision/permit concurrency tests prove revocation/finalization serialization.
4. KMS/HSM integration passes signature/key-version and mid-call revocation tests in isolated non-production; the KMS provider must enforce key disablement at signing time.
5. Writer verifies exact DSSE v1 contract and cannot bypass atomic finalization.
6. API tests prove private evidence is not exposed.
7. Backup/restore, migration rollback, key rotation and signer-compromise runbooks are rehearsed.
8. Independent security review has no unresolved critical/high findings.
9. Separate explicit release authorization enables any production provider, translator or signer.

## 10. Out of scope

No production provider integration, translation activation, production key provisioning, KMS/HSM credentials, live rights decisions, source collection, database deployment, production migration execution or production enablement is authorized by this architecture approval.


## Decision-version identity clarification

The signed PR #12 predicate binds an exact decision_id but does not carry a separate decision_version field. Therefore each immutable approval version MUST receive its own globally unique decision_id. A separate decision_series_id groups successive versions for lifecycle management. The current-state projection points from decision_series_id to the exact current decision_id; permits and DSSE attestations bind that version-specific decision_id. This prevents a signature for one approval version from being interpreted as evidence for another.


## Operation-kind separation and signed scope v2

The v1 rights predicate binds only `action=translate` and `target_language`. It cannot distinguish an external provider invocation from a human correction. A database-only operation-kind column or a caller-supplied Python flag is insufficient because neither proves that the approved authority decision covered that operation.

New permits MUST therefore require a versioned signed predicate v2 whose exact scope is:
- `action=translate`
- `target_language=<approved language>`
- `operation_kind=provider_translation|human_correction`

The operation kind is an immutable part of the authority decision, DSSE-signed scope, permit record and durable operation ledger. The v2 verifier rejects v1 predicates for permit issuance; no implicit upgrade or default operation kind is allowed. Existing v1 attestations remain historical evidence only and cannot authorize new v2 permits.

Database state rules:
- `provider_translation`: consume creates `claimed`; only the one-time rights/expiry-checked dispatch transition may move it to `dispatching`; finalization requires `dispatching`.
- `human_correction`: consume creates `claimed`; provider-dispatch transition always rejects; finalization may proceed from `claimed` only when correction lineage, reviewer identity and human-correction artifact constraints are satisfied.
- Both kinds are immutable and may transition to `finalized` once. Neither kind may be changed by runtime roles or through direct table access.
- Unknown kinds, missing signed scope, mismatched permit/ledger kinds and legacy v1 envelopes fail closed.

The database must compare the v2 signed payload's operation kind with the current approved decision and the immutable permit/ledger value. The Writer independently verifies the DSSE signature and trusted key lifecycle before calling permit functions. Runtime Writer access remains EXECUTE-only; no direct permit or operation-ledger table access is granted.

This is a non-production schema/contract change. It does not provision a signer, provider adapter, translation engine or production key.


### Cryptographic verification boundary

PostgreSQL does not independently perform Ed25519/DSSE signature verification. The independent Rights Authority verifies the signed v2 envelope against its trusted key registry before issuance, and the Translation Writer independently verifies it again before persistence. The database SECURITY DEFINER functions additionally decode the canonical payload metadata and enforce exact decision ID, target language and operation-kind agreement with the current decision, permit and ledger. A database credential compromise is therefore still a critical trust-boundary compromise; production deployment must isolate these credentials, monitor their use and keep private signing keys outside PostgreSQL and application hosts.
