# External Checkpoint Provider Contract v1

## Status

Design contract only. This document does not select a cloud vendor, implement a network client, provision credentials, or authorize production deployment.

The current release flow can verify a signed checkpoint supplied by its caller, reconcile it with the local Promotion Journal, and reject a different promotion while a local successor remains uncheckpointed. It does not yet define or implement durable external checkpoint retrieval/publication. This contract closes that design gap without placing the Trust Anchor private key on the VPS.

## Security goals

The provider MUST:
1. Keep the checkpoint-signing private key outside the deployment VPS and release artifacts.
2. Maintain one authoritative, monotonically advancing checkpoint head per deployment target.
3. Prevent rollback, replacement, or equivocation of an already committed checkpoint.
4. Support idempotent retry after network loss or an ambiguous publish response.
5. Return authenticated evidence for independent checkpoint verification.
6. Fail closed when the authoritative checkpoint cannot be authenticated or freshness cannot be established.

The provider is not an Operator authorization service. Operator authorization remains governed by the independently verified Trust Policy and promotion envelope.

## Record model

A checkpoint record consists of:
- payload: canonical RFC 8785 JSON matching rava.promotion-checkpoint/v1.
- signature: 64-byte Ed25519 signature over the checkpoint domain separator and canonical payload.
- record_digest: SHA-256 over the domain separator, canonical payload and signature, using the existing checkpoint digest definition.
- provider_version: opaque monotonically increasing provider revision or immutable record version.
- previous_record_digest: digest of the immediately preceding committed record, or null only for initial bootstrap.
- committed_at_utc: provider-side UTC commit time.
- target_key: deployment target key from the signed payload.

Provider metadata MUST NOT override or reinterpret signed payload fields.

## Required provider operations

### Read latest

GET_LATEST(target_key) returns a record or NOT_FOUND.

The response MUST return the complete payload, signature and provider metadata. The caller verifies the Ed25519 signature against a Trust Anchor public key provisioned independently on the VPS, then applies target, trust-epoch, freshness and local-journal reconciliation checks.

A response that omits a signature, changes canonical payload bytes, returns an unexpected target, or returns an invalid version chain MUST be rejected.

### Publish next

PUBLISH_NEXT(target_key, expected_previous_record_digest, payload) returns a committed record, CONFLICT or REJECTED.

The provider MUST perform an atomic compare-and-swap transaction:
- The current head digest must equal expected_previous_record_digest.
- The new payload target must equal target_key.
- The new sequence must be exactly current sequence + 1.
- The new record must be consistent with the checkpoint protocol and local journal terminal state.
- The provider must reject a lower sequence, same-sequence different payload, stale trust epoch, or a concurrent writer racing from the same previous head.
- The provider signs the canonical payload only after validating the publication request.
- The new signed record and new head pointer become visible atomically.

For initial bootstrap only, expected_previous_record_digest is null and the provider must require explicit, separately authenticated bootstrap authorization. Null must never be accepted for an initialized target.

### Idempotent retry

The idempotency identity is the tuple (target_key, sequence, payload_sha256).

If a retry exactly matches a previously committed record, the provider returns that same record and signature. If the sequence matches but payload digest differs, the provider returns CONFLICT and MUST NOT replace the committed record.

If the client loses the response after commit, it reads latest. It may treat the publish as successful only if the returned target, sequence and payload digest exactly match the attempted publication.

## Publication lifecycle

1. The VPS reads and verifies the current external checkpoint.
2. The release flow reconciles it with the local Promotion Journal before accepting a new promotion.
3. The promotion is installed and activated using the existing journal and Supervisor state machine.
4. Only after a terminal state (ACTIVE or ROLLBACK_COMPLETED) is durably recorded and the event chain verifies, the client constructs the next checkpoint payload.
5. A checkpoint authority outside the VPS signs and atomically publishes the new record.
6. The VPS reads back the committed record, verifies its signature and digest, and reconciles it against the local journal.
7. Only then is the checkpoint considered refreshed and the next distinct promotion permitted.

The local runtime MUST NOT be automatically rolled back solely because checkpoint publication is unavailable after a successful activation. The journal's terminal state remains authoritative locally, but the system enters a checkpoint-pending operational condition and MUST block any new promotion until the exact checkpoint is published and read back successfully.

A rollback-completed promotion follows the same publication lifecycle: it consumes its sequence and must be externally checkpointed before a different promotion is accepted.

## Failure behavior

| Failure | Required behavior |
|---|---|
| Provider unavailable before promotion acceptance | Reject new promotion; preserve current runtime. |
| Provider unavailable after activation/rollback terminal state | Keep terminal runtime state; mark checkpoint pending; block new distinct promotions. |
| Publish response lost or timeout | Read latest and compare exact target, sequence and payload digest; retry only with the same idempotency identity. |
| CAS conflict | Do not overwrite; re-read and reconcile. Treat unexpected head advancement as a security/recovery event. |
| Same sequence, different payload | Hard reject and alert; never replace the record. |
| Invalid signature or stale checkpoint | Fail closed; do not accept promotion or infer a trusted head from local state. |
| Provider data loss or rollback | Detect through Trust Anchor, monotonic provider revision/independent witness where supported, and local anti-rollback evidence; require manual recovery if latest cannot be established. |

The provider must retain immutable historical records or an auditable append-only history. A mutable latest-object without conditional writes and version history is insufficient.

## Signing authorization and evidence boundary

The existing `create_checkpoint()` helper accepts PEM-encoded Ed25519 private-key bytes and signs a payload derived from the local Promotion Journal. That helper is suitable only for controlled tests or an isolated signing environment. It MUST NOT be called by the production VPS process, and its private-key input MUST NOT be populated from a VPS file, environment variable, secret mount, or release artifact. Production wiring must replace this local signing path with an external signing request.

The external signer must not blindly sign arbitrary JSON submitted by the VPS. At minimum, it must independently validate:
- the checkpoint schema, target identity, trust epoch and exact next sequence;
- the Operator-signed promotion envelope and its Trust Policy authorization;
- the envelope digest and the claimed previous checkpoint digest;
- the expected transition type and a structured activation/rollback receipt.

However, a receipt generated solely by a process on the VPS is not independent proof of runtime state: a compromised VPS administrator could fabricate it. If the security requirement includes assurance that the claimed release actually became active, the signer needs an independent evidence source (for example, hardware-backed measured boot/remote attestation or an independently controlled deployment witness), or an explicit out-of-band operator approval. Without such evidence, the checkpoint means “the authorized signer accepted this journal claim,” not “the signer independently proved the runtime state.” This limitation must be stated in the deployment threat model.

For a personal deployment, the initial safe implementation should use explicit operator approval at the external signer boundary rather than silently granting the VPS an unrestricted signing capability. Any later unattended signing mode requires a documented and tested independent evidence mechanism.

## Anti-rollback limits

A valid signature proves authenticity, not freshness. An attacker who can replay an older, still-valid signed checkpoint can make a stateless client accept an old head. Provider metadata such as an unsigned `provider_version` or `committed_at_utc` does not cryptographically prevent this.

Therefore the read protocol MUST provide an independently verifiable monotonicity mechanism, such as an append-only transparency log with signed tree heads and inclusion/consistency proofs, or a separately trusted monotonic witness. The client must pin and persist its last accepted log checkpoint/head digest and reject regressions. A local persisted pin alone protects only while that local state cannot also be rolled back; the threat model must explicitly address disk snapshot restoration and host compromise. If no independent monotonic witness is available, the system must document that provider rollback cannot be fully detected after simultaneous loss/rollback of local state and must not claim strong anti-rollback protection.

## Trust Anchor and provider separation

- The VPS stores only Trust Anchor public key(s), key identifiers, minimum accepted trust epoch, provider endpoint identity and narrowly scoped client authentication material.
- The checkpoint-signing private key remains in an external KMS/HSM or independently controlled signing service.
- Provider credentials on the VPS MUST NOT permit key export, Trust Policy changes, trust-epoch rollback, deletion of history, or arbitrary replacement of prior records.
- Provider write authorization should be scoped to one target and one next-sequence publication operation.
- Trust Anchor rotation must use an independently authenticated transition and monotonic trust epoch. A provider response alone cannot authorize a new Trust Anchor.

## Availability and freshness

The existing checkpoint verifier enforces maximum age and clock-skew policy. Provider availability does not waive these checks. If the provider cannot supply a fresh authenticated record, the safe behavior is to stop new promotion activity, not to fall back to an unsigned local copy.

A cached record may be used only if its signature, target, trust epoch and freshness remain valid and local state reconciles under the existing one-successor recovery rule. Cache data is not a source of authority and must never be allowed to advance the trust epoch.

## Implementation boundary

The future implementation should introduce a narrow provider interface with operations equivalent to read_latest and publish_next. Provider-specific clients must be adapters behind that interface. Core release logic should consume verified checkpoint objects and should not depend directly on a vendor SDK.

No concrete adapter should be selected until the operator chooses the external service and authentication model. The adapter must be tested for atomic conditional writes, ambiguous timeout recovery, concurrent publishers, replay, stale reads and provider-side rollback.

## Acceptance tests

A provider implementation is not acceptable until automated tests demonstrate:
1. Two concurrent publishers from the same previous digest cannot both commit.
2. Repeating an identical publication returns the original committed record.
3. Reusing a sequence with a different payload is rejected.
4. A lower sequence and lower trust epoch are rejected.
5. A lost publish response is recoverable by read-after-write and exact digest comparison.
6. A stale or invalidly signed read is rejected by the client.
7. Provider outage after terminal activation leaves the runtime intact but blocks the next distinct promotion.
8. Restart after an ambiguous publish outcome converges safely without creating a second checkpoint.
9. Provider history cannot silently move its head backwards.
10. No VPS-side configuration, process environment, logs or release artifact contains the Trust Anchor private key.

## Explicit non-goals

- Choosing a cloud provider or secret-management vendor.
- Storing the Trust Anchor private key on the VPS.
- Trusting unsigned provider sequence metadata.
- Automatically rolling back a healthy active release because an external service is temporarily unavailable.
- Treating local SQLite state as an independent anti-rollback authority.
- Declaring production readiness before real-provider and destination-host tests.

## Current enforcement status — production gate

The current `scripts/release/release_flow.py::promote_and_install()` integration accepts only the checkpoint payload, checkpoint signature, and checkpoint Trust Anchor public key. It invokes `verify_checkpoint()`, `reconcile_checkpoint()`, and `require_checkpoint_allows_promotion()`, but it does not accept or verify a `TransparencyProofEnvelope`, does not verify an inclusion or consistency proof, and does not persist a monotonic log-head pin.

Accordingly, the current runtime path verifies checkpoint authenticity, target, trust epoch, freshness, and local Journal reconciliation, but it does **not** enforce the transparency-based anti-rollback requirement specified below. A valid older signed checkpoint may still be replayed within its freshness window if it satisfies the existing local one-successor recovery rule. This is not a claim that the current runtime is compromised; it is a precise limit on the anti-rollback guarantee.

Until a proof verifier and durable pin store are integrated ahead of Journal reconciliation, the current path MUST NOT be described or approved as providing strong provider-history anti-rollback. Production promotion MUST remain gated on that integration and its acceptance tests. A future integration should pass a typed, proof-verified checkpoint result into the core flow rather than a caller-controlled boolean such as `proof_verified=True`.

## Transparency proof profile (design requirement)

The monotonicity requirement above is not satisfied by `provider_version`, an object-store generation, a hash chain returned by the same mutable provider, or a signed checkpoint alone. Before a production adapter is accepted, its read response must carry a verifiable transparency proof or a response from a separately trusted monotonic witness.

For a transparency-log profile, the minimum response envelope is:

- `log_id`: stable identifier for the independently pinned log.
- `tree_size`: positive integer identifying the exact log tree.
- `root_hash`: 32-byte SHA-256 Merkle root, encoded as lowercase hexadecimal.
- `sth_timestamp_utc`: canonical UTC timestamp covered by the signed tree head.
- `sth_signature`: Ed25519 signature by the separately provisioned log key over the domain-separated canonical tree-head statement containing exactly `log_id`, `tree_size`, `root_hash` and `sth_timestamp_utc`.
- `leaf_index` and `inclusion_proof`: the leaf position and Merkle inclusion path for the exact checkpoint record digest.
- `consistency_proof`: the Merkle consistency path from the client's previously pinned tree head to the returned tree head. It is required whenever the returned `tree_size` is greater than the pinned size.

The log leaf must commit to the complete checkpoint record, including the signed payload, checkpoint signature, target key, and record digest. The leaf encoding and hash construction must be canonical and versioned; use domain-separated leaf and node hashes (for example, RFC 6962-style `SHA256(0x00 || leaf)` and `SHA256(0x01 || left || right)`). A proof for only the payload, without binding the checkpoint signature and target, is insufficient.

### Client verification and pin update

The client MUST perform these steps in order:

1. Validate the response schema, configured `log_id`, target identity, checkpoint signature, and record digest.
2. Verify the signed tree head using the separately provisioned log public key and the exact domain-separated canonical tree-head statement.
3. Verify that the checkpoint record leaf is included at `leaf_index` in the stated `tree_size` and `root_hash`.
4. Compare the returned tree head with the locally persisted pin. Reject a smaller tree size. For an equal tree size, require an identical root hash. For a larger tree size, verify the consistency proof from the pinned head before accepting it.
5. Persist the new verified pin atomically and durably before treating the returned checkpoint as the current external head. A crash during pin update must leave either the old valid pin or the new fully verified pin, never a partially written state.
6. Only after these checks, run the existing checkpoint freshness and Promotion Journal reconciliation checks.

The first pin is a trust bootstrap, not an ordinary update. It requires an independently authenticated out-of-band log identity, public key and initial tree head. A provider response must never be allowed to introduce or rotate the log key by itself. Log-key rotation requires an independently authenticated transition that is monotonic and auditable.

### Operational limits

A local pin cannot detect rollback if an attacker can restore both the provider and the client's persisted pin to an earlier snapshot. The deployment must therefore choose one of: (a) a remote witness that remembers the latest accepted tree head independently, (b) hardware-backed monotonic state, or (c) an explicit acceptance that rollback after coordinated snapshot restoration is outside the protection claim. The first implementation must state which option is used; it must not advertise unconditional anti-rollback protection.

A log that signs tree heads but does not provide consistency proofs is not sufficient. A provider-controlled log key and provider-controlled history, without an independent witness or independently pinned checkpoint, do not provide protection against a malicious provider presenting split views.

### Additional acceptance tests

11. Reject a tree head signed by an unpinned or rotated log key.
12. Reject an invalid inclusion proof or a leaf that binds a different record digest.
13. Reject a smaller tree size and an equal-size/different-root response.
14. Reject a larger tree head with an invalid consistency proof.
15. Accept a larger tree head only after consistency verification and durable pin update.
16. Recover safely from interruption during pin persistence.
17. Reject two different signed tree heads for the same log and tree size (equivocation), and surface this as a security event.
18. Demonstrate the documented behavior when both remote history and local pin are restored from an older snapshot.

## Vendor-neutral client interface

The core release package should depend on a small synchronous interface (an asynchronous adapter may wrap it at the orchestration boundary). The interface transports untrusted records and proof material; it does not itself confer trust.

Language-neutral shape:

```python
class CheckpointProvider(Protocol):
    def read_latest(self, target_key: str) -> CheckpointReadResult:
        ...

    def publish_next(
        self,
        *,
        target_key: str,
        expected_previous_record_digest: str | None,
        payload: Mapping[str, object],
        idempotency_key: str,
        operator_approval: OperatorApprovalEvidence,
    ) -> CheckpointPublishResult:
        ...
```

The concrete result types must be closed, versioned data contracts:

- `CheckpointReadResult`: `status` is exactly `FOUND` or `NOT_FOUND`; when `FOUND`, it contains one complete `CheckpointRecord` and one `TransparencyProofEnvelope`. A `NOT_FOUND` response is valid only during explicitly authorized bootstrap.
- `CheckpointRecord`: canonical payload bytes (or a parsed payload whose canonical re-encoding is byte-identical), 64-byte Ed25519 signature, computed record digest, and target key. Provider revision and timestamps are diagnostic metadata only.
- `TransparencyProofEnvelope`: the signed tree head, inclusion proof, and (when required) consistency proof described above. Missing proof fields are not equivalent to an empty valid proof.
- `CheckpointPublishResult`: exactly one of `COMMITTED`, `ALREADY_COMMITTED`, `CONFLICT`, or `REJECTED`. Both success statuses must include the complete committed record and proof envelope. Conflict/rejection responses must not be interpreted as a committed checkpoint.
- `OperatorApprovalEvidence`: a separately authenticated, one-use approval bound to the target key, exact sequence, payload digest, and transition type. It is not a bearer token accepted for arbitrary payloads, and it must not be generated solely by the VPS process.

The idempotency key is the lowercase hexadecimal SHA-256 digest of the following byte sequence: the UTF-8 domain separator `RAVA-CHECKPOINT-IDEMPOTENCY-V1` followed by a NUL byte, UTF-8 target key, a NUL byte, the ASCII decimal sequence, a NUL byte, and the ASCII lowercase hexadecimal payload SHA-256. The payload SHA-256 is computed over RFC 8785 canonical payload bytes. The provider must recompute the key; it must not trust a caller-supplied key that does not match the request. The provider must bind approval evidence to the same tuple and reject reuse for another tuple.

The client state machine must distinguish:
- `NOT_FOUND` during authorized first-time bootstrap;
- `FOUND` with a fully verified record and transparency proof;
- `CONFLICT` requiring re-read and reconciliation;
- `REJECTED` requiring operator/security review;
- transport timeout or connection loss, which is an ambiguous outcome and requires read-after-write before any retry.

The provider interface must not expose `sign(payload)`, arbitrary key operations, trust-policy mutation, history deletion, or an unconditional `set_latest` method. Those methods would widen the VPS authority beyond one approved next-sequence publication.

This interface is a contract for future adapters, not a production implementation. A deterministic in-memory test double may exercise CAS and idempotency semantics, but it cannot satisfy the transparency, independent-approval, key-custody, or real-provider acceptance gates. The current test-only reference model is `tests/build_provenance/test_checkpoint_provider_contract.py`; it exercises compare-and-swap, same-request retry, sequence conflicts, concurrent publishers, and per-target isolation. Its in-memory state and process-local lock are not evidence of durable or distributed atomicity.

