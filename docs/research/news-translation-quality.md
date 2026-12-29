# Persian News Translation Quality

## Scope and safety

RNI translation is a versioned derivative of one exact source revision. The
original provider article remains the source of truth and is never rewritten
by translation or human correction. A translation request is rejected unless
translation rights are explicitly permitted for that content.

No paid or external translation vendor is selected or enabled by this module.
A caller must provide a provider implementation and keep its credentials in
backend secret management. The current fixture provider exists only in tests.

## Provenance and idempotency

Every translation artifact records:
- canonical source ID and exact source revision;
- SHA-256 hash of the exact source text;
- source and target language;
- translation engine ID and version;
- financial glossary version;
- translation timestamp;
- integrity status and review status;
- append-only revision number and predecessor for human corrections.

Retries with the same source revision, text hash, language pair, engine version
and glossary version use the same idempotency key. A changed source revision,
engine version or glossary version creates a distinct artifact.

Provider failures return an explicit unavailable artifact when the failure is
known. They are not cached as successful translations, so a safe retry remains
possible. A timeout or connection loss after provider dispatch is ambiguous:
reconcile the provider operation before retrying and never reuse a consumed
one-time permit. The original source content stays available through its
immutable source record.

## Untranslated-source fallback

When translation is unavailable because of a provider error, timeout, empty
response, or temporary service outage, the news experience must keep the
article eligible for display in its original language rather than dropping
it solely because translation failed. The client/read layer should:

- render the canonical source headline and body unchanged;
- show the detected/declared source language and a clear `translation
  unavailable` state;
- keep translation retry independent from source ingestion and source display;
- distinguish a definite pre-dispatch failure from an ambiguous post-dispatch
  timeout: the latter must be reconciled before another provider dispatch, and
  must not reuse a consumed one-time permit;
- switch to a translation only after a valid artifact for the exact source
  revision is available and passes the applicable integrity/review policy;
- never label source text as Persian translation or synthesize missing text.

This fallback is permitted only when collection, storage, and the intended
source display/redistribution rights independently allow it. A translation
failure does not waive rights restrictions. If source display is not permitted,
the article must remain hidden from that display surface even when its source
record is retained for another explicitly permitted purpose. A denial of
translation rights is not a provider failure and must not trigger a translation
attempt; source-language display may still be offered only when its own rights
allow it.

## Integrity checks

The initial deterministic integrity gate checks:
- supported ISO currency codes and precious-metal codes;
- numeric values, decimal/grouping notation and percentages;
- common numeric date formats;
- caller-supplied protected company/entity names;
- glossary-controlled translations for known economic event labels.

A missing protected token marks the artifact integrity_failed and needs_review.
It does not silently repair, guess or discard the translation.

integrity_passed means only that the configured protected-token checks
passed. It is not a claim that the translation is semantically correct,
financially complete or ready for publication. Automated translations remain
in pending review status until a separate review policy is defined.

## Human corrections

A correction is appended as a new translation revision linked to the prior
translation ID. The prior artifact and source text are not modified. A human
correction must still preserve protected numeric, date, currency and supplied
entity tokens. Its reviewer identifier and revision lineage are stored.

## Limitations and release gates

- The initial glossary is versioned but requires domain review before
  user-facing production use.
- The protected-token list is intentionally conservative and is not a full
  named-entity recognizer.
- Integrity checks do not measure fluency, factual equivalence, tone or
  hallucination rate.
- Human review requirements for high-impact events remain a product decision.
- Storage, translation, display and retention rights must be approved
  independently for each provider and content type.
- No translation is made available to strategies or the Trading Gateway.
