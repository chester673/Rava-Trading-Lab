# Transparency Proof Profile v1

## Status

Implementation foundation only. The current release flow does not yet consume this profile, persist a tree-head pin, or enforce transparency proofs before Promotion Journal reconciliation. This document does not authorize production promotion.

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

The log ID and Ed25519 public key must be provisioned independently. A provider response cannot introduce or rotate either value. The verifier also enforces positive tree size, canonical UTC-second timestamp, configured freshness and clock-skew limits, exact schema fields, and a 64-byte Ed25519 signature.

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

## Implementation status and remaining gates

The current code provides RFC 6962 Merkle leaf/node hashing, inclusion and consistency proof verification, versioned checkpoint-record leaf hashing, and Ed25519 signed tree-head verification. These are primitives, not a complete provider read verifier.

Still required before runtime integration:
- a closed, versioned proof-envelope parser with strict size bounds;
- one orchestration function that verifies checkpoint, signed tree head, inclusion and pin-relative consistency in the required order;
- a durable atomic pin store with explicit bootstrap and crash-recovery behavior;
- tests for equivocation, stale/replayed heads, malformed proof envelopes, concurrent pin writers, and interrupted persistence;
- wiring into promote_and_install() before reconcile_checkpoint().

Until those gates are complete, the existing release path remains limited to signed-checkpoint authenticity and local journal reconciliation. It does not provide strong transparency-backed provider-history anti-rollback.
