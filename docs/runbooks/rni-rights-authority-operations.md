# RNI Rights Authority Operations Runbook

**Status:** deployment-planning draft; not production authorization  
**Applies to:** PR #14 Rights Authority control plane, migrations 0009–0016, and the internal Rights Authority API.

This runbook defines vendor-neutral operational controls. It intentionally contains
no production endpoints, passwords, private keys, KMS identifiers, provider
credentials or environment-specific secret values. A production owner must
complete and approve the environment-specific values and contacts before use.

## 1. Non-negotiable invariants

- No production rights decision, translation, provider dispatch or signing key
  is enabled by this repository or by a green CI run.
- Private signing keys remain inside the approved KMS/HSM boundary. They must
  never enter Git, PostgreSQL, application configuration files, CI variables,
  logs or backups.
- Runtime PostgreSQL LOGIN roles are distinct. Each LOGIN receives only its
  one intended NOLOGIN group, with INHERIT TRUE, SET FALSE and ADMIN FALSE.
- The migration/schema-owner identity is never used for runtime traffic.
- Rights decisions and their event history are append-only. A changed right,
  scope, approver or source digest creates a new decision version.
- Every permit is short-lived, operation-bound and consumed once.
- A dispatching operation is not a retry grant. Ambiguous provider outcomes
  require reconciliation using the same operation ID; never automatically
  redispatch because a timeout occurred.
- A path beginning with /internal is not a network security control. The host
  must enforce private ingress, TLS, service identity and network policy.

## 2. Deployment sequence

Before any deployment, obtain explicit approvals from the product/legal owner,
security owner, database owner and service owner. Complete a backup/restore
rehearsal and record the approved change window.

1. Confirm the exact source revision, migration set and release commit.
2. Take an encrypted database backup and verify that the restore procedure is
   available. Keep database credentials and encryption keys in the approved
   external secret-management system.
3. Apply migrations 0001–0016 in lexical order using the controlled migration
   identity. Record each applied migration in the deployment migration ledger.
4. Run backend/ops/rni_translation_roles.sql, then
   backend/ops/rni_rights_authority_roles.sql, using the controlled DBA session.
   Both scripts must pass their fail-closed preflight before any service LOGIN
   is granted membership in a protected role.
5. Create separate non-superuser LOGIN roles for Rights Authority, Translation
   Writer, Translation Reader, News Ingestion, Canonical Source Resolver and
   the controlled migration process. Grant each LOGIN exactly its matching
   NOLOGIN group using PostgreSQL 16 membership options:
   INHERIT TRUE, SET FALSE, ADMIN FALSE.
6. Verify session_user/current_user, the single intended membership, membership
   options, role attributes and denied SET ROLE attempts for each service.
   Verify that no runtime LOGIN has CREATEROLE, CREATEDB, REPLICATION,
   BYPASSRLS or SUPERUSER.
7. Configure the Rights Authority app with injected host authentication,
   resource-scoped approver authorization, and resource-scoped permit-issuer
   authorization. The permit callback receives the action and exact decision ID,
   operation ID, provider/item/revision, title/body hashes, source/target languages
   and operation kind. The host must compare these untrusted selectors with its
   trusted tenant/source policy before signing; a service-wide permission alone
   is insufficient. Also inject the decision store, canonical-source
   resolver/attestation issuer, signer, trusted public-key registry and permit service. No callback may accept
   request-body actor identifiers as trusted identity.
8. Keep the API behind private ingress and service-to-service network policy.
   Enforce TLS, request limits, host-level rate limits and cross-tenant/source
   authorization. The current FastAPI factory disables docs/OpenAPI routes,
   but this does not replace network controls.
9. Run staging verification with test keys and non-production dependencies.
   Do not enable a production provider or translator until a separate release
   approval and provider-specific reconciliation plan exist.

## 3. Signing-key onboarding and rotation

### New key onboarding

1. Generate a new Ed25519 key version inside the approved KMS/HSM. The private
   key must be non-exportable where the vendor supports that control.
2. Obtain the public key and calculate its fingerprint through an independently
   controlled process.
3. Add the public key, immutable key-version identifier, fingerprint and
   lifecycle state to the trusted registry. A key is not active merely because
   it exists in KMS.
4. Verify the fingerprint out of band with the security owner. Run a test
   signature and independently verify the DSSE PAE using the public key.
5. Activate the version only after registry, signer adapter and verifier agree
   on the same key identity and fingerprint.
6. Record approver, activation time, key version and change reference in the
   restricted operational audit system. Never record private key bytes or
   secret handles in application logs.

### Planned rotation

1. Create and validate the replacement key while the old key remains active.
2. Publish the new public key and fingerprint to every verifier before signing
   with it.
3. Activate the new version for new attestations. Keep the old public key
   available for historical verification, but mark the old key verify-only.
4. Retain historical verification capability for at least the maximum
   attestation/permit lifetime plus the approved audit-retention interval.
5. Retire the old signing capability only after outstanding permits and
   dispatching operations have been reconciled and the security owner approves.
6. Test both new-key signing and historical-signature verification after
   rotation. Keep the registry history append-only.

## 4. Suspected or confirmed key compromise

Treat suspected private-key exposure as a high-severity security incident.

1. Stop new permit issuance and disable the affected key version at the KMS/HSM.
2. Mark the key version revoked in the trusted registry. The KMS/HSM must also
   reject signing requests for the disabled version; a registry recheck alone
   cannot eliminate a revocation race.
3. Preserve security logs and the key-version registry history. Do not delete
   historical attestations or decision events.
4. Identify the affected key ID, exposure window, signed attestations,
   decision versions and permits issued during that window.
5. Revoke affected decision versions where appropriate. Prevent new permits
   and finalization for revoked versions.
6. Enumerate permits and operation-ledger states. A claimed operation must not
   proceed. For dispatching operations, query the upstream provider by the
   same operation ID and reconcile the outcome. Do not automatically resend.
7. If an upstream cancellation capability exists, invoke it only through the
   separately approved incident procedure; database revocation cannot
   retroactively cancel an already-authorized external dispatch.
8. Generate and verify a replacement key through the onboarding procedure.
   Resume issuance only after independent security approval and documented
   incident closure.

## 5. Rights change, expiry and revocation

- A rights withdrawal or material scope change must create a new decision
  version or revoke the exact affected decision version. Never edit a
  historical decision in place.
- Verify that the current-state projection identifies the intended decision
  version before taking action.
- Revocation serializes against permit issuance and finalization. If revocation
  commits first, new permits/finalization for that version must fail. If a
  provider operation has already crossed the dispatching linearization point,
  revocation does not claim to undo the external action.
- Expired, revoked, superseded or mismatched decisions fail closed. Do not
  extend an existing permit or reuse it for another operation.
- Preserve the decision ID, version, actor, reason code, timestamp and
  correlation ID in the append-only audit history.

## 6. Ambiguous provider outcomes

A timeout after dispatch does not prove that the provider did not process the
request.

1. Keep the operation in its existing dispatching/ambiguous state.
2. Query the provider using the same operation ID and its supported status or
   idempotency interface.
3. Validate that the returned provider operation identity matches the stored
   operation ID and request scope.
4. Finalize only after the outcome and artifact are independently validated.
5. If the provider cannot establish the outcome, leave the operation blocked
   for controlled manual reconciliation. Never create a new operation ID or
   automatically resend the request.
6. Record reconciliation evidence as metadata only. Provider-specific
   cancellation or compensation is a separate approved capability.

## 7. Backup and restore

### Backup

- Use encrypted, access-controlled database backups and continuous WAL/PITR
  retention according to the approved recovery objectives.
- Include the rights decision ledger, append-only events, permits, provider
  operation ledger, source-revision metadata, migrations and role/grant
  definitions in the recovery plan.
- Back up public-key registry metadata and fingerprints where required for
  historical verification. Private keys remain in the KMS/HSM and are not
  copied into database backups.
- Store database credentials, backup encryption keys and KMS credentials only
  in their external secret-management systems.
- Restrict backup access and record restore/export events.

### Restore rehearsal

1. Restore into an isolated environment with no provider egress and no
   production service credentials.
2. Verify the database migration version and object ownership.
3. Verify append-only triggers, SECURITY DEFINER search_path settings,
   EXECUTE grants, runtime role attributes and membership options.
4. Reconcile decision, event, permit and operation-ledger counts/checksums
   against the backup manifest.
5. Verify historical DSSE signatures using the public-key registry and confirm
   revoked/retired keys cannot issue new signatures.
6. Run the full strategy-spec test suite and the Strategy Specification
   validator against the restored environment.
7. Do not connect restored services to production ingress or provider egress
   until the database owner and security owner approve the recovery.

## 8. Migration and rollback policy

- Apply migrations 0001–0015 in lexical order using a controlled migration
  identity. Record the exact commit, migration IDs, start/end times and
  operator approval.
- Take and verify a backup before applying schema changes. Confirm role
  bootstrap order and ensure protected group roles have no pre-existing
  memberships before either bootstrap script runs.
- Do not improvise manual SQL edits during a failed migration. Capture the
  migration error and stop dependent service rollout.
- Treat this migration series as forward-only unless a separately reviewed
  down-migration is supplied. Do not assume dropping new columns/functions is
  a safe rollback after decisions, permits or audit events have been written.
- If a migration fails before any production writes and the approved recovery
  plan allows it, restore the verified pre-change backup. If state has already
  changed, prefer a reviewed forward-fix that preserves immutable history.
- Re-run schema, privilege, role-membership and application integration checks
  before reopening service traffic.

## 9. Audit and log handling

The PostgreSQL ledger records successful state transitions and their metadata.
The API emits metadata-only action logs. Neither path may contain source text,
translated text, provider payloads, authorization-document contents, DSSE
payload bytes, signatures, private-key material, passwords or bearer tokens.

The API now appends rejected-request metadata through the restricted PostgreSQL
function `rni_append_security_audit_rejection_v1` into the append-only
`rni_security_audit_events` table (migration 0016). The schema accepts only
allowlisted route templates, HTTP method/status, standardized reason code,
validated actor metadata and a server-generated correlation UUID. Caller-controlled
body and header values are never copied into this field. It has no request-body,
query-string, raw-path, header or content fields. The Rights Authority LOGIN
cannot read or directly mutate the table; it can invoke only the narrow append
function. The middleware replaces a rejected response with a generic 503 if
the durable write fails. This is a CI-verified adapter and schema contract,
not a production deployment. Production still requires retention policy,
monitoring/alerting, access review and an independently protected export or
immutable external sink. PostgreSQL superusers and physical database owners
remain outside the append-only trigger threat boundary.

## 10. Production go/no-go checklist

Production remains blocked until all applicable items are explicitly approved:

- [ ] Product/legal approval for each provider's collection, storage,
      internal research, translation, display and redistribution rights.
- [ ] Security approval of host identity integration and resource-scoped
      approver/revoker authorization.
- [ ] Private ingress, TLS, service identity, network egress controls,
      rate limits and cross-tenant/source authorization tests.
- [ ] Production KMS/HSM onboarding, key lifecycle, rotation and compromise
      rehearsal.
- [ ] Production-like PostgreSQL role-catalogue validation and least-privilege
      grant review.
- [ ] Migration, backup/restore and forward-fix rehearsal.
- [x] Durable metadata-only rejection ledger and restricted append path implemented and CI-verified on PR #14 (migration 0016; CI #1870/#1874).
- [ ] Production retention policy, independent immutable export, monitoring/alerting,
      access review and incident-response ownership for the rejection ledger.
- [ ] Provider-specific idempotency/status reconciliation and ambiguous-outcome
      procedure.
- [ ] Independent security review and separate explicit release authorization.

Until these gates are approved, use only ephemeral CI/staging dependencies.
