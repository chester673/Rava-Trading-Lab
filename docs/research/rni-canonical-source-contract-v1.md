# RNI Canonical Source Contract v1

**Status:** approved implementation contract for PR #12  
**Contract identifier:** `rni-canonical-source-v1`  
**Scope:** source identity, rights attestation, translation, persistence, and read projections for title/body translation.

## 1. Canonical source revision

A translatable source revision consists of exactly two independent required fields:

- `title_text`
- `body_text`

Both values must be non-empty Python strings. Missing, null, empty, or non-string fields make the revision ineligible for this contract; callers must fail closed rather than substitute an empty string or infer content from another field.

The canonical bytes for each field are the UTF-8 encoding of that exact string. No trimming, whitespace rewriting, Unicode normalization, HTML cleanup, or concatenation is permitted between canonical source resolution, digest calculation, rights approval, and translation invocation.

For the current stored source record shape, the trusted resolver maps the
persisted `headline` value byte-for-byte to `title_text` and the persisted
`body` value byte-for-byte to `body_text`. It must not derive either field
from a concatenated or reformatted value. If a future provider schema changes
the field mapping, that mapping requires a new contract version or a separately
versioned source adapter.

Compute independent lowercase SHA-256 digests:

- `title_sha256 = SHA256(title_text.encode("utf-8"))`
- `body_sha256 = SHA256(body_text.encode("utf-8"))`

The existing source revision `content_hash` remains a separate revision-level integrity value. It is not a substitute for either field digest.

## 2. Source identity and signed rights

The exact provider/item/revision tuple remains encoded injectively as canonical JSON array + unpadded base64url. The in-toto Statement v1 contains exactly two subjects, in deterministic order:

1. `rni://source/<identity-token>/title` with `sha256: title_sha256`
2. `rni://source/<identity-token>/body` with `sha256: body_sha256`

The rights predicate includes `source_contract_version: rni-canonical-source-v1`. Verification rejects missing, extra, reordered, duplicate, or mismatched subjects, unsupported contract versions, wrong hashes, wrong identity, wrong target language, untrusted keys, invalid signatures, and expired or not-yet-valid decisions.

The trusted decision must independently bind the exact contract version (`rni-canonical-source-v1`) and both field hashes. The issuer must resolve the exact canonical revision and recompute both digests before signing. A caller-supplied digest alone is never sufficient evidence.

## 3. Translation request and provider boundary

A translation request carries both `source_title_hash` and `source_body_hash`; the old singular `source_text_hash` is not used for v1 requests.

The provider receives the exact title and body as separate inputs and returns a pair with `translated_title` and `translated_body`. It must not receive a concatenated title/body string. Each output is independently checked against its corresponding source field for numeric, date, currency, entity, and glossary integrity.

Both translated fields are required for a complete successful artifact. A missing/empty field or provider exception produces an explicit unavailable result; a partial translation is never reported as complete. Integrity and review statuses are recorded independently for title and body, with aggregate status derived conservatively (both must pass for aggregate integrity success).

## 4. Idempotency and append-only lineage

The v1 idempotency material includes the contract identifier, source identity/revision, both source hashes, source/target languages, engine identity/version, and glossary version. Swapping title and body hashes must change the idempotency key.

Human corrections append a new artifact and require a fresh signed rights attestation binding the same exact source revision and both source hashes. A correction cannot inherit prior rights evidence. Each corrected field is validated independently; reviewer identity and lineage are retained.

## 5. Persistence and legacy compatibility

Migration `0008` adds field-specific source hashes, translated title/body, and field-specific quality/review statuses without rewriting historical rows.

Historical single-text artifacts remain explicitly legacy. They are not assigned fabricated title/body hashes, translated fields, or new attestations. Existing columns remain available for legacy reads. New v1 inserts must carry the v1 contract marker and all required title/body hashes, outputs, statuses, and a valid two-subject DSSE envelope. Constraints enforce all-or-nothing field pairs. The append-only trigger remains in force.

No migration is to infer title/body from an old concatenated `source_text`, nor to duplicate a legacy translated value into both new fields.

## 6. Read API and research boundaries

Public translation projections use an explicit allowlist and may expose translated title/body and their public quality/review statuses only when existing source rights permit translation display. They must never expose the DSSE envelope, private decision references, signer metadata, or internal source text.

Research snapshots may consume title/body derivatives only when both field identities and source hashes match the exact source revision and the derivative was available by the point-in-time cutoff. A v1 derivative is not interchangeable with a legacy single-text derivative. Legacy rows remain distinguishable and cannot silently satisfy v1 title/body requirements. Unknown future contract versions fail closed until an explicit adapter and verification contract are implemented.

## 7. Required behavioral tests

- Title-only and body-only changes produce independent digest changes.
- Swapping title/body values or hashes is rejected.
- Missing, null, empty, or non-string title/body is rejected before signing or provider invocation.
- A source change after approval is rejected before signing.
- DSSE has exactly the two expected subjects and verifies both digests and the contract version.
- Wrong title hash, wrong body hash, duplicate/reordered/extra subject, wrong identity, and post-signature mutation fail closed.
- Provider receives separate exact fields; no concatenation occurs.
- Missing title or body output is unavailable, not partial success.
- Title and body integrity/review statuses are independent; aggregate status is conservative.
- Idempotency changes when either source field changes or the contract version changes.
- Human correction requires fresh two-field rights evidence and preserves append-only lineage.
- Database rejects incomplete v1 pairs while preserving legacy rows.
- Read API and research projections do not leak private rights evidence and do not conflate legacy and v1 derivatives.

## 8. Explicit non-goals

This contract does not enable a production news provider, production rights decision store, production signing key, KMS/HSM adapter, translation vendor, ingestion schedule, redistribution, or trading action. Those remain separate gated integrations.
