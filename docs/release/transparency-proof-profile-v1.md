# Transparency Proof Profile v1

## Status

The release-flow API now consumes an opaque `VerifiedTransparencyEnvelope` for every promotion against an existing active deployment. The legacy checkpoint arguments remain temporarily for source compatibility but are not authorization evidence: active deployments reject legacy-only input and reject ambiguous legacy-plus-transparency input. First-install bootstrap remains unchanged and does not accept a transparency envelope as a substitute for its existing bootstrap contract.

For an active deployment, the release flow holds the durable transparency-pin lock while it checks checkpoint freshness, reconciles the checkpoint against the Journal, evaluates the promotion gate, and calls the Journal's idempotent `accept()`. The lock order is transparency pin first, then Promotion Journal. The lock is released before artifact installation and runtime validation. The acceptance point is therefore linearized against concurrent pin advancement, but the pin and Journal remain independent SQLite transactions; this is not a distributed atomic commit.

The verifier/provider caller must still provision the log ID and public-key fingerprint out of band and supply a verified envelope. Production provider discovery, trust-anchor bootstrap automation, authenticated log-key rotation, and target-host operational validation are not implemented. This document does not authorize production deployment.

## Cryptographic profile

- Hash: SHA-256.
- Merkle tree shape and proof algorithms: RFC 6962.
- Leaf hash: SHA256(0x00 || canonical_leaf_bytes).
- Node hash: SHA256(0x01 || left_hash || right_hash).
- Hashes on the wire: exactly 32 bytes represented as 64 lowercase hexadecimal characters.
- Tree-head signature: Ed25519.
- JSON encoding: RFC 8785 canonical JSON (UTF-8).

The zero and one prefixes are single binary octets, not the four-character strings \x00 and \x01.

## Signed tree head

The tree-head document has exactly these fields:

    {
      "schema": "rava.transparency-tree-head/v1",
      "log_id": "stable-out-of-band-pinned-log-id",
      "tree_size": 123,
      "root_hash": "64-lowercase-hex-characters",
      "sth_timestamp_utc": "2026-12-31T12:00:00Z"
    }

The signature input is the exact byte sequence:

    UTF8("RAVA-TRANSPARENCY-TREE-HEAD-V1") || 0x00 || RFC8785(tree_head_document)

The log ID and Ed25519 public key must be provisioned independently. The verifier derives the key fingerprint as SHA-256 of the DER SubjectPublicKeyInfo encoding and the durable pin stores that fingerprint. Every later tree head must verify under the same fingerprint. A provider response cannot introduce or rotate either value; authenticated log-key rotation is not implemented in v1 and must use a separately reviewed trust transition. The verifier also enforces positive tree size, canonical UTC-second timestamp, configured freshness and clock-skew limits, exact schema fields, and a 64-byte Ed25519 signature.

## Checkpoint record leaf

The leaf document has exactly these fields:

    {
      "schema": "rava.transparency-checkpoint-leaf/v1",
      "target_key": "64-lowercase-hex-characters",
      "payload": {},
      "signature_base64": "standard-base64-of-the-64-byte-checkpoint-signature",
      "record_digest": "64-lowercase-hex-characters"
    }

The payload is the complete canonical rava.promotion-checkpoint/v1 payload. target_key must equal payload.target_key. The record digest is recomputed as:

    SHA256(
      UTF8("RAVA-PROMOTION-CHECKPOINT-V1") || 0x00 ||
      RFC8785(payload) ||
      checkpoint_signature_bytes
    )

The leaf bytes are RFC 8785 canonical JSON for the complete leaf document. The Merkle leaf hash is then calculated using the binary 0x00 prefix above. This binds the checkpoint target, complete payload, signature, and record digest into the inclusion proof.

The caller must first validate the checkpoint schema and Ed25519 signature using the Checkpoint verifier. The leaf helper independently recomputes the record digest and rejects target mismatch; it is not a substitute for checkpoint signature verification.

## Proof envelope

The bounded JSON envelope has exactly these top-level fields:

```json
{
  "schema": "rava.transparency-proof-envelope/v1",
  "checkpoint": {
    "payload": {},
    "signature_base64": "canonical-base64-of-64-byte-checkpoint-signature"
  },
  "tree_head": {
    "document": {},
    "signature_base64": "canonical-base64-of-64-byte-tree-head-signature"
  },
  "leaf_index": 0,
  "inclusion_proof": [],
  "consistency_proof": []
}
```

The checkpoint object and tree-head object also have exact field sets; unknown fields are rejected. The envelope is limited to 256 KiB by default. Both proof arrays are limited to 64 entries; every proof hash must be exactly 64 lowercase hexadecimal characters. Signatures must be canonical base64 encoding of exactly 64 bytes. JSON parsing rejects duplicate object keys, BOMs, invalid UTF-8 and non-finite numbers.

The verifier first authenticates the checkpoint signature, target and trust epoch without applying checkpoint freshness. It then authenticates the signed tree head, verifies the checkpoint leaf inclusion proof, advances the already-bootstrapped durable pin using the consistency proof, and only then applies checkpoint freshness. Thus a valid fresh tree head can advance the pin even when its included checkpoint is stale; the stale checkpoint is not returned as verified and cannot be reconciled with the Promotion Journal.

The aggregate result is an opaque `VerifiedTransparencyEnvelope`, not a caller-supplied boolean. Dedicated reconciliation and promotion-gate functions acquire a SQLite `BEGIN IMMEDIATE` write lock, compare the durable pin, and hold that cross-process lock through the short Journal gate callback. This prevents a concurrent process from advancing the pin between the pin check and the gate. It is not a distributed transaction with the Journal; callbacks must remain short and idempotent, and operational recovery must account for a process crash between Journal effects and SQLite commit.

## Verification order

1. Verify checkpoint schema, target, signature, and record digest.
2. Verify the signed tree head using the independently pinned log key and log ID.
3. Construct the versioned checkpoint leaf from the complete verified record.
4. Verify inclusion using the leaf index, tree size, and signed root hash.
5. Compare the tree head against the durable local pin:
   - smaller tree size: reject;
   - equal size: require identical root hash;
   - larger size: verify consistency from the previous pinned head.
6. Atomically persist the new pin with crash-safe durability.
7. Only then run checkpoint freshness and Promotion Journal reconciliation.

No VerifiedTreeHead object by itself proves inclusion or consistency. The complete proof envelope must be checked, and a future aggregate verified result must not be constructible from caller-supplied booleans.

## Durable transparency pin store

The reference pin store is SQLite-backed and stores one pin per configured log. It persists the log ID, tree size, root hash, signed-head timestamp, and signed-statement digest. Its monotonic update rules are:

- Bootstrap is allowed only when no pin exists. The log public key and expected log ID must already be provisioned out of band; its DER-SPKI SHA-256 fingerprint is persisted with the pin. A provider response cannot choose them.
- A different log-key fingerprint is rejected; key rotation requires a separately authenticated transition, which v1 does not implement.\n- A smaller tree size is rejected, and a larger tree head cannot move its signed timestamp backwards.
- An equal tree size is accepted only when the root hash is identical. A different root at the same size is treated as log equivocation.
- A larger tree size is accepted only with a valid RFC 6962 consistency proof from the currently pinned root.
- The compare-and-update occurs under a SQLite write transaction. SQLite's database locking serializes concurrent processes; commits use synchronous FULL and rollback-journal mode.

The current durable pin-store implementation is POSIX-only and fails closed on Windows; Windows requires a separately reviewed ACL-aware storage adapter before this profile can be used there. On POSIX, the database path must be absolute, its existing path components must not be symlinks, and the immediate containing directory must be owner-only (no group or other permissions) and owned by the service account. The database is restricted to owner read/write permissions, must be owned by the service account, and must not have hard-link aliases. These checks reduce accidental and opportunistic path substitution but do not defend against a hostile process with the same service-account privileges or an attacker able to replace parent directories concurrently. Production deployment must provision and protect the parent directory accordingly. SQLite durability is only as strong as the underlying filesystem and storage device honoring flush requests.

The pin store does not itself authenticate a tree head: callers must supply a `VerifiedTreeHead` produced by the Ed25519 verifier with an independently provisioned log key. The store is constructed with both `expected_log_id` and the out-of-band `expected_log_key_sha256` (computed with `transparency_log_key_fingerprint()` from the provisioned public key). Bootstrap must use an initial tree head authenticated by that exact key, not an untrusted provider response.

## Implementation status and remaining gates

The branch contains the RFC 6962 Merkle primitives, checkpoint-record leaf binding, Ed25519 signed tree-head verification, durable monotonic pin storage, strict proof-envelope parsing, and ordered orchestration. The active-deployment release path now requires the opaque verified envelope and performs freshness validation, Journal reconciliation, the promotion gate, and Journal acceptance inside one current-pin lock scope. Legacy checkpoint inputs cannot authorize active deployment. The first-install bootstrap path remains separate.

The test suite includes `test_active_release_flow_accepts_real_verified_transparency_envelope`, which exercises the active release-flow path with a cryptographically verified proof envelope and a real Promotion Journal. It covers both sides of the Journal/Pin boundary: a Journal transaction failure before commit leaves no accepted operation, and a subprocess test sends an actual `SIGKILL` after the Journal commit but before the Pin transaction commits. A second subprocess test kills the process after the operation row is inserted but before the Journal transaction commits, then verifies SQLite rolls the partial operation back and a retry succeeds. After the post-commit kill, reopening the Journal and retrying returns idempotently without duplicating the acceptance event; reusing the promotion ID with a different envelope digest remains a conflict. The latest GitHub Actions push workflows passed 540 tests and validated the Strategy Specification 1.0.0 example.

Still required before any production use:

- execution of the new test suite on the supported Linux deployment filesystem;
- target-host permission, backup/restore, and power-loss testing for the durable pin database;
- review of trust-anchor bootstrap provisioning and key-rotation lifecycle;
- provider integration and operational handling for obtaining proof envelopes;
- deployment-target filesystem and power-loss testing across the Journal/Pin commit boundary. The subprocess `SIGKILL` test validates process-death recovery on the CI Linux filesystem, but it does not establish durability under host power loss, storage-controller cache loss, or every production filesystem's crash semantics.

The API integration does not itself provide a production transparency log or provider. The out-of-band log trust anchor and initial pin must be securely provisioned, and the caller must obtain and verify the proof envelope before calling `promote_and_install()`. This branch is not approved for production deployment.
