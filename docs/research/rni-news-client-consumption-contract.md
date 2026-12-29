# RNI News Client Consumption Contract

**Status:** Proposed client contract, version 1.0  
**Scope:** Read-only news presentation for future Android and other clients.  
**Implementation status:** This document specifies consumer behavior; it does not claim that a dedicated Android application, combined article/translation endpoint, translation-job endpoint, or client-side state machine currently exists.

## 1. Non-negotiable invariants

1. The canonical provider article is the source of truth. A translation is a separate derivative of one exact source revision.
2. Source display authorization and translation authorization are independent decisions.
3. A client must never infer permission from a missing field, an unknown value, an HTTP success, or the existence of a stored source record.
4. Never label source-language text as Persian, translated text, or human-reviewed content.
5. Never replace or mutate canonical source text with a translation.
6. News, impact estimates, and reactions are research information only. They are not trading instructions, execution requests, or Trading Gateway authority.

## 2. Current read API boundary

The authenticated HTTP API exposes these GET-only operations:

- Article: GET /v1/news/{provider_id}/{provider_item_id}, with optional revision_id. It returns the canonical article projection and rights_classification. API distribution is permitted only when collection, storage, display, and redistribution are all explicitly permitted.
- Legacy translations: GET /v1/news/{provider_id}/{provider_item_id}/translations?source_revision=..., separately gated by explicit translation == permitted and an exact source_revision. Returned v1 artifacts preserve title/body integrity and review statuses independently; this legacy list is not a canonical candidate-selection response.
- Lineage-aware translations: GET /v2/news/{provider_id}/{provider_item_id}/translation-lineages?source_revision=.... This additive endpoint resolves actual predecessor-linked chains through translation_id and supersedes_translation_id. Independent initial outputs form separate roots; a human correction remains in the predecessor's chain even though engine_id changes to human-review. It returns the head of each chain, marks invalid/unsupported heads as suppressed, and never falls back to an older revision within that chain. It does not choose a preferred engine/glossary across distinct roots. A candidate is display-eligible only when source identity, source language and both hashes match, the predecessor chain is continuous, both field integrity statuses pass, and both field review statuses are human_reviewed. Pending-review, integrity-failed, malformed, legacy, or unsupported heads do not include translated text in candidate.
- All three routes require an injected authentication integration with rni:read permission and a separate per-source authorization callback. The API deliberately provides no built-in token/password scheme.
- On the legacy v1 translation-list route, unknown or unsupported source-contract versions are omitted rather than interpreted as a known format. On the v2 lineage route, those rows remain visible as suppressed lineage-head metadata, without translated text. Legacy rows without a source-contract version are not eligible for client display.
- Private rights attestations, reviewer identity, and internal storage fields are not client response fields. The database enforces reviewer identity for human-reviewed fields without granting the read-only API role access to that identity column.

The service does not expose provider-job status or implement a client UI. The legacy translation list still has no authoritative newest-head marker; clients must use the v2 predecessor-chain endpoint for candidate discovery. The v2 endpoint returns separate eligible candidates by root and does not select a global winner. Product owners must approve an engine/glossary preference policy before a client can automatically choose among multiple eligible roots.

## 3. Identity and provenance binding

A client must bind every displayed translation to all of the following:

- provider_id and provider_item_id;
- exact revision_id from the article response, matched to translation source_revision;
- supported source_contract_version;
- source language and target language;
- canonical source title and body hashes, independently matching the translation's source_title_hash and source_body_hash;
- translation revision and predecessor lineage when present.

Never attach a translation to the latest article merely because provider/item IDs match. If the article revision changes, discard the previous screen's translation eligibility and request translations for the new exact revision.

Preserve timestamp provenance. published_at describes publisher timing; first_seen_at and available_at describe system observation/availability; ingested_at describes ingestion. Do not substitute one for another or use client receipt time as historical availability evidence.

## 4. Rights-first display decision

Evaluate source access before rendering any article text:

- Require an article response from the authorized article-read path.
- Require explicit permitted for collection, storage, display, and redistribution as enforced by the service.
- Treat absent, malformed, unknown, unverified, limited, or prohibited rights as not displayable.
- If the article read is denied or fails, do not reconstruct the article from cached translation data, notifications, search snippets, or another endpoint.
- If source display is permitted but translation is not, show the canonical source article in its declared source language. Do not request translation and do not treat the denial as a provider outage.

A locally cached article may be shown only under a separately defined and still-valid cache/retention authorization policy. This contract does not grant offline retention rights.

## 5. Translation state model

The client may derive one of these presentation states after the rights and identity checks:

| State | Derivation | Presentation |
|---|---|---|
| not_permitted | Article rights explicitly say translation is not permitted, or translation read is denied for that reason | Source text only, if source display rights independently allow it. No translation attempt. |
| integrity_failed | The API explicitly returns integrity_failed for either title or body on the selected artifact | Do not render translated text. Show source text if allowed and a neutral unavailable/review-required explanation. |
| pending_review | Integrity checks pass but either title or body review status is not explicitly accepted by the active publication policy (including pending) | Do not present as approved translation. Source fallback remains available if allowed. |
| ready | Exact identity and both hashes match; contract version is supported; title and body are non-empty; both quality statuses pass; both review statuses satisfy the explicitly configured publication policy | Translation may be shown with source/target language and provenance. |
| unavailable | Translation is permitted but no eligible artifact is available, the translation read is temporarily unavailable, or a supported translation has not yet been produced | Show source text if allowed and label the translation as unavailable. Do not imply a provider failure unless a separate operation-status source confirms one. |

### Selection and downgrade rules

- Evaluate the newest translation revision for the exact source revision first. Do not silently fall back to an older translation if the newest revision is pending, failed, malformed, or otherwise ineligible.
- The legacy v1 list filters out rows with mismatched source identity/hashes and unsupported source-contract versions. It does not identify the newest stored revision or explain suppressed rows; clients must not use that route to choose a candidate.
- The v2 endpoint resolves each artifact through its exact supersedes predecessor and groups it under the root artifact. A malformed child linked to a known root invalidates that root, preventing the parent from reappearing as a fallback candidate. An unlinked, cyclic, or otherwise unattributable chain blocks all candidates for that source revision.
- Revision uniqueness is scoped by source identity/hash, target language, engine ID/version and glossary version. The v2 endpoint does not infer a preferred engine/glossary across independent roots. Human corrections remain attached to their predecessor chain rather than becoming a new root merely because engine_id changes to human-review.
- The v2 endpoint supplies root identifiers, per-root heads, and suppression reasons, but intentionally does not choose between engines/glossaries. Clients must not treat the first root as preferred. If multiple eligible roots exist and no approved preference policy is configured, use source-language fallback or present an explicit user choice; do not silently select by response order.
- Do not infer that integrity_passed means semantically correct or human-reviewed.
- The publication policy must explicitly enumerate accepted review states. Until such a policy is approved, pending is not accepted and automated output is not ready.
- If any required field or state is unknown, fail closed to source-language fallback (if authorized), never to translated display.
- A translation response containing no rows means “no eligible artifact returned”; it is not proof that a provider request failed.

## 6. Source-language fallback behavior

When translation is not ready but source display is authorized:

- Render the exact canonical source headline and body unchanged.
- Display the declared/detected source language.
- Display a clear status such as “Translation unavailable” or “Translation awaiting review”, matching the derived state.
- Keep source article availability independent of translation availability.
- Never synthesize missing translated text, machine-translate in the client, or relabel source text as Persian.
- Keep any translation retry separate from ingestion and source display. Do not repeatedly retry merely because a user opens or refreshes an article.

If source display is not authorized, hide the article on that surface even if the source is retained for another permitted purpose. Translation failure never relaxes this rule.

## 7. Retry and ambiguous provider outcomes

A future translation workflow must distinguish:

- **Known pre-dispatch failure:** no provider operation was dispatched; a separately authorized retry may be considered.
- **Post-dispatch ambiguous outcome:** timeout or connection loss after dispatch; reconcile the durable provider-operation record before any retry.
- **Known provider failure:** record an unavailable outcome without representing it as a successful artifact.
- **Rights denial:** do not call the provider and do not classify the denial as provider failure.

A consumed one-time permit must never be reused to repeat provider execution. Exact finalization replay may return the already-persisted artifact, but it does not authorize another provider call. Client retries must not bypass backend permit, rights, idempotency, or reconciliation controls.

## 8. Client presentation and accessibility

A news card/detail view should keep these concepts visually and semantically distinct:

- source language and source content;
- target language and translated content, only when ready;
- translation availability/review state;
- publication time and system availability time;
- source attribution/provenance where permitted.

Do not use a green “verified” indicator for integrity-only success. Use wording that distinguishes “integrity checks passed” from “human reviewed”. Preserve the two title/body statuses independently; one field passing does not make the other field ready.

## 9. Research-only impact and reaction data

Impact estimates and reactions may be shown only with their evidence, uncertainty, horizon, rule/version provenance, and explicit estimate labeling. They must not be presented as observed market outcomes or trade signals. This client contract grants no order-entry controls, strategy mutation, Trading Gateway access, or execution authority.

## 10. API evolution required before client implementation

The lineage-aware v2 read endpoint now supplies per-lineage heads and fail-closed eligibility metadata. Before a production client relies on it, the remaining requirements are:

1. an approved engine/glossary preference policy before automatic selection among multiple eligible roots; response order is not preference;
2. a documented publication review policy and accepted review-state allowlist. The current v2 endpoint conservatively exposes a candidate only when both title and body are human-reviewed;
3. a provider-operation status/reconciliation read model if the product intends to show provider-specific failure or retry status;
4. cache/offline retention semantics and rights-expiry behavior;
5. contract/schema tests on the exact release commit, including rights denial, exact revision mismatch, unsupported versions, partial field status, review pending, broken lineage, suppressed newest heads, unattributed artifacts, and source fallback.

If an artifact cannot be assigned to a trustworthy lineage, the v2 response blocks every candidate for that source revision. Clients must honor selection_blocked and must not invent missing status information.


## 11. Release gates

- No Android UI implementation is claimed by this document.
- No production translation provider is selected or activated.
- No production KMS/HSM key or service is provisioned by this work.
- No translation data is authorized for Trading Gateway or automated execution.
- Client implementation requires a separate reviewed change with contract tests and accessibility/security review.
