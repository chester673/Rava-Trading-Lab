# Rava News Intelligence Operations

## Current release boundary

RNI currently provides provider-neutral contracts, ingestion primitives,
PostgreSQL persistence, translation provenance, instrument relevance, impact
assessments, observed reaction records, a rights-gated read API, and a
point-in-time research snapshot service.

No production news, calendar, translation or market-data provider is approved
or enabled. The simulator/fixture path is for tests only. Do not scrape,
collect, store, translate or redistribute Forex Factory or another provider's
content until the rights matrix has been reviewed with explicit evidence for
collection, storage, internal research, translation, display and redistribution.

## Database setup

Apply SQL migrations in lexical order using the host migration runner:

1. `0001_news_intelligence.sql` — source revisions, provider state and quarantine.
2. `0002_news_translations.sql` — append-only translations.
3. `0003_news_instruments.sql` — canonical instruments and relevance.
4. `0004_news_impact_reactions.sql` — impact and reaction snapshots.
5. `0005_translation_source_identity.sql` — exact provider/item/revision foreign-key provenance.
6. `0006_translation_rights_attestation.sql` — initial DSSE rights-attestation persistence.
7. `0007_translation_attestation_shape.sql` — strict DSSE envelope structure constraint.
8. `0008_translation_title_body_contract.sql` — independent title/body hashes,
   translated fields and per-field integrity/review status, with legacy compatibility.

Migration 0005 is rerunnable. Integration tests apply the migration set against
a PostgreSQL service. Production deployments still need a migration ledger,
backup/restore rehearsal, rollback policy and controlled migration identity.

After migration 0008, a DBA must run `backend/ops/rni_translation_roles.sql`
using a privileged deployment session. It creates three NOLOGIN groups, assigns
table ownership to the offline schema-owner group, grants INSERT/SELECT only to
the isolated translation-writer group, and grants the read API SELECT only on
non-attestation columns. Create separate LOGIN roles for the writer and read API
and grant each only its matching group; never reuse the migration or schema-owner
identity for runtime traffic. The integration suite exercises these restrictions
with PostgreSQL role switching.

## Read-only API

The embeddable FastAPI factory is `backend/rni_http_api.py`. The current routes
are GET-only:

- `GET /v1/news/{provider_id}/{provider_item_id}`
- `GET /v1/news/{provider_id}/{provider_item_id}/translations?source_revision=...`

The host must inject authentication and source/tenant ACL callbacks. The
principal needs `rni:read`; source ACL denial is returned as 404. The factory
refuses to start without both callbacks. No token format, identity provider,
tenant store or secret mechanism is invented by RNI.

Source delivery requires explicit `collection`, `storage`, `display` and
`redistribution` permission. Translation delivery additionally requires
explicit `translation` permission. Unknown, unverified, limited, prohibited
or incomplete rights are denied. Never infer permission from a public URL or
from successful ingestion. Internal translation generation requires explicit
`collection`, `storage`, `internal_research` and `translation` permission for
the exact source revision; `display` and `redistribution` are deliberately not
implied or required for internal-only research. Translation delivery through
the read API separately requires display and redistribution permission. Internal
translation generation additionally requires an Ed25519-signed DSSE envelope
containing an in-toto Statement. The statement
binds the provider/item/revision identity and exact source-text SHA-256 digest
to the six rights states, decision identifier, authorization-document reference,
scope, approver, issue time and expiry. Verification uses an injected trusted
public-key registry; the boolean `translation_permitted` flag is not sufficient. Legacy v1.0.0 records without `internal_research`
are treated as `unknown`, never as permitted.

## Point-in-time research

Use `NewsResearchQuery(instrument_id, decision_time)` for strict mode.
Decision times must be timezone-aware. Strict mode includes only source
revisions whose publication and system-availability times are at or before
the decision time. It selects the latest available source revision for each
provider/item and will not fall back to an older revision when the latest
revision has no eligible relevance assessment.

The research snapshot requires explicit `collection`, `storage` and
`internal_research` permission for the exact source revision. These rights are
independent: storage permission does not imply internal research permission,
and internal research permission does not imply user-facing display or
redistribution. `display` and `redistribution` remain mandatory for the
separate read API. Legacy records missing `internal_research` are excluded from
research until the right is reviewed and recorded. A translation is included
only when its separate `translation` right is explicitly permitted.

Translation artifacts, impact assessments and observed reactions must each
match that exact source revision and have their own availability/creation and
assessment/measurement times at or before the cutoff. Later corrections,
translations, impact assessments, and reactions are excluded. The immutable
snapshot includes coverage metadata, limitations and a deterministic SHA-256
dataset version.

The explicit `historical_estimate` mode is weaker: only when source
availability time is missing may publication time act as a proxy. The snapshot
records this limitation. A known availability time after the cutoff is never
overridden by publication time.

The research layer is read-only and performs no network calls. It does not
alter the existing OHLCV strategy validator or backtest behavior. A backtest
must consume a prebuilt snapshot; it must not fetch news over HTTP during
simulation.

## Security and operations still required before production

- `news-intelligence/rights_authority.py` now provides the issuer boundary: it
  retrieves an approved decision from an injected trusted decision store, fetches
  the exact revision through an injected canonical source resolver, recomputes the
  source-text SHA-256, validates scope/rights/expiry, and signs DSSE PAE through an
  injected signer. Tests use an ephemeral Ed25519 signer only; no private key is
  shipped in this repository.
- Establish an independent rights-decision/signing authority and production
  public-key registry (prefer KMS/HSM-backed Ed25519 signing); keep private keys
  outside Git and PostgreSQL. The signer must resolve the canonical provider/item/
  revision from the trusted source store and compute the exact source-text digest
  itself; it must never sign a caller-supplied hash without independently checking
  the underlying revision. No production signer or key is configured by this PR,
  so translation remains unavailable until a trusted registry is supplied. Production
  decision-store, canonical-source resolver and KMS signer adapters remain to be
  provisioned and integrated.
- Deploy the writer as an isolated service with its own database LOGIN role and
  only the trusted public-key registry; keep its credentials out of the read API.
  The database role split reduces accidental/direct writes from other services,
  but it is not a substitute for signature verification inside the writer.
- Integrate the API with the real backend identity provider and tenant/source
  authorization policy; test cross-tenant isolation end to end.
- Add request rate limits, bounded pagination, audit events, metrics, alerting,
  structured redacted logs and operational freshness SLOs.
- Configure TLS termination, secret management, CORS allowlists (if a browser
  client is introduced), retention/takedown workflows and backups.
- Review provider licenses, translation/privacy terms, market-data licensing
  and legal retention separately for each content type.
- Validate Persian translation quality with domain-reviewed terminology and
  human review policy for high-impact events.
- Calibrate relevance/impact models and market-reaction methods using
  point-in-time data; do not treat scores as probabilities or causal claims.
- Add Android repository/view-model/screens only after the actual Android app
  module and its existing authentication/navigation conventions are available.

RNI has no order endpoints, broker credentials, Trading Gateway dependency or
strategy authorization. No production provider activation or trading behavior
is implied by a green test suite.


## Canonical title/body source contract v1

The approved implementation direction is recorded in
`docs/research/rni-canonical-source-contract-v1.md`. A source revision has two
independent required exact strings: `title_text` and `body_text`. Their UTF-8
bytes are hashed independently; whitespace and Unicode are preserved exactly,
with no trimming, normalization or title/body concatenation. The pure
`news-intelligence/source_contract.py` helper currently validates these
fields and computes the two SHA-256 digests.

Migration `0008_translation_title_body_contract.sql` adds nullable field-specific
hashes, outputs and quality/review statuses. Existing single-text records remain
legacy with NULL v1 fields; they are not split or backfilled. During the
staged compatibility rollout, the legacy writer remains unversioned; the v1
writer must explicitly set its contract marker and provide both fields, and
incomplete v1 pairs are rejected by the database constraint. The migration does
not itself activate a provider or create a production rights authority.

The branch now contains the two-subject DSSE verifier and issuer method,
field-separated translation request/provider/artifact orchestration, an
append-only PostgreSQL v1 writer, explicit read API projection, and point-in-time
research matching against both exact source hashes. Human corrections require
fresh two-field rights evidence and append a new lineage revision. Focused unit
and PostgreSQL integration tests cover these boundaries. Current-head CI and
database integration results remain the verification gate; these changes do not
provision production rights adapters, signer keys, or translation providers.
