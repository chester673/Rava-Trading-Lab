# Backend

Planned stack: Python, FastAPI, PostgreSQL and Redis.

Services:
- API
- Strategy Engine
- Backtesting Engine
- Risk Engine
- Market Data
- Trading Gateway

No live order execution until approval and security tests pass.

## Rava News Intelligence persistence

The RNI persistence adapter lives in `news-intelligence/postgres_repository.py`
and uses an `asyncpg.Pool`-compatible pool. Its atomic batch operation writes
revision records, safe quarantine metadata, provider checkpoint and fetch health
inside one PostgreSQL transaction.

Apply SQL migrations in lexical order from `backend/migrations/` using the
deployment's migration runner. The initial schema is
`0001_news_intelligence.sql`. Runtime dependency is declared in
`backend/requirements.txt`.

Important invariants:
- Each provider batch locks its `rni_provider_state` row and compares the
  checkpoint observed before fetching; stale workers abort instead of advancing
  a checkpoint over newer work.
- Revision identity and sequence are unique per provider item. The adapter only
  accepts a later revision when it extends the latest stored revision.
- Revisions, quarantine metadata, checkpoint and success health commit or roll
  back together.
- Quarantine stores only provider item identity, kind and exception class;
  it never stores raw article text, provider payloads or exception messages.
- The adapter does not fetch external providers or grant provider rights.
  Provider capability approval remains a separate mandatory gate.
- No production provider is currently approved. Do not configure ingestion
  against Forex Factory or another source until collection, storage, translation,
  display and redistribution rights have been explicitly reviewed and approved.
- This persistence layer is read-only with respect to trading: it has no order
  submission or Trading Gateway interface.

## RNI Persian translation persistence

The versioned translation domain is implemented in
`news-intelligence/translation.py` and `news-intelligence/glossary.py`.
PostgreSQL persistence is provided by
`news-intelligence/translation_repository.py`.

Apply migrations in lexical order:
- `0001_news_intelligence.sql` — source revisions, provider state and quarantine.
- `0002_news_translations.sql` — append-only translation artifacts.
- `0003_news_instruments.sql` — canonical instruments and relevance.
- `0004_news_impact_reactions.sql` — impact and reaction snapshots.
- `0005_translation_source_identity.sql` — exact source identity and revision FK.
- `0006_translation_rights_attestation.sql` — signed rights evidence.
- `0007_translation_attestation_shape.sql` — DSSE envelope shape constraint.
- `0008_translation_title_body_contract.sql` — independent title/body fields.

The legacy translation columns preserve the original single-text source
hash and translated text for historical records. Migration
`0008_translation_title_body_contract.sql` adds the versioned
`rni-canonical-source-v1` contract: title and body are independent exact UTF-8
fields, each with its own SHA-256 digest, translated output, and integrity/review
statuses. The v1 writer must explicitly set its contract marker and provide a complete
title/body pair; incomplete v1 pairs fail closed. Legacy compatibility writes
remain explicitly unversioned during this staged rollout. Historical rows retain NULL v1
columns and are not rewritten, split, or assigned fabricated field hashes.
The full contract is documented in
`docs/research/rni-canonical-source-contract-v1.md`. The v1 orchestration and
append-only persistence adapter are in `news-intelligence/translation_v1.py`
and `news-intelligence/translation_repository_v1.py`. The rights issuer and
verifier bind both field hashes in two ordered in-toto subjects. Read API
projections expose the independent fields without private DSSE evidence, and
point-in-time research selects v1 derivatives only when both hashes match the
exact source revision. Legacy translations remain explicitly distinguishable.

Translation artifacts cannot be updated in place; human corrections append a
new revision. Deletion remains available for a separately authorized
retention/takedown process.

The integrity gate protects numeric/date/currency tokens, explicit entity names
and glossary-controlled economic event labels. Passing that gate is not proof
of semantic translation quality. Automated translations remain pending review.
No translation provider is selected or enabled. Internal translation requires
explicit collection, storage, internal-research and translation rights for the
exact source revision; display and redistribution are separate delivery rights.
No content may be translated or stored unless the rights gate explicitly permits it.

## RNI instrument master and relevance persistence

Migration `0003_news_instruments.sql` adds canonical broker-independent
instrument identities, provider/broker aliases with effective dates, and
revision-linked relevance assessments. Ambiguous aliases are intentionally
permitted in the data model so the resolver can return an explicit ambiguous
result rather than guessing. Relevance records retain their evidence and
method version.

## RNI impact and observed market reaction persistence

Migration `0004_news_impact_reactions.sql` stores versioned rule-based impact
assessments separately from observed market reaction snapshots. Both retain
the exact source revision and instrument identity, evidence, uncertainty,
method/rule version and point-in-time timestamps. These records are immutable
on update; a changed rule, source revision or measurement is appended as a new
snapshot. Deletion remains available for an authorized retention/takedown
process.

Impact direction requires an explicit reviewed rule; no universal macro
polarity is assumed. Observed reaction records require completed, available
market bars and do not infer slippage from OHLCV. No market-data provider or
historical data license is selected by this migration.

## RNI read-only API boundary

The first HTTP surface is in `backend/rni_http_api.py`, backed by the
rights-gated service and parameterized PostgreSQL reader in
`news-intelligence/read_api.py`. It exposes only:
- `GET /v1/news/{provider_id}/{provider_item_id}` (latest or exact revision);
- `GET /v1/news/{provider_id}/{provider_item_id}/translations?source_revision=...`.

The app factory refuses to start unless the host injects both:
1. `authenticate(request)`, returning an authenticated principal with the
   explicit `rni:read` permission;
2. `authorize_source(principal, provider_id, provider_item_id)`, enforcing
   the host's tenant/source ACL and returning literal `True` only when allowed.

No local token/password mechanism, user store, tenant database, or identity
provider is invented here. The host must connect these callbacks to its
approved authentication and authorization system before deployment. An
unauthenticated caller receives 401, a principal without the read permission
receives 403, and a source outside its ACL is hidden as 404.

At the data layer, source records are returned only when collection, storage, display and
redistribution rights are all explicitly `permitted`; translation artifacts additionally
require explicit translation permission for the exact source revision.
Unknown, limited, prohibited or incomplete rights fail closed. Translation
responses are projected to an allowlist and must match provider, item and
source revision. SQL is parameterized. The HTTP module has no write routes,
provider connector, strategy authorization or Trading Gateway access.

Migration `0005_translation_source_identity.sql` adds exact provider/item
foreign-key provenance to translation rows; `0006_translation_rights_attestation.sql` persists the signed rights envelope;
`0007_translation_attestation_shape.sql` tightens its DSSE envelope shape check. PostgreSQL JSONB reads are decoded
explicitly for asyncpg's default text representation.

Before deployment, run `backend/ops/rni_translation_roles.sql` as a DBA after
all migrations. It separates an offline schema owner, a translation-writer
runtime role (INSERT/SELECT), and a read-only API role whose column grants exclude
`rights_attestation`. Use separate LOGIN credentials for the two runtime roles;
never run either service as table owner or superuser. The `RightsAttestationIssuer` retrieves approved decisions and canonical source
revisions through injected adapters, recomputes the source digest, and delegates
DSSE signing to an injected signer. The resolver must return the exact UTF-8 text
string passed to translation; do not trim, normalize Unicode or rewrite whitespace
between hashing and translation. If headline and body are combined, version that
composition as part of the source-text contract. The writer repository re-verifies the signed
DSSE envelope against its injected trusted public-key registry before opening a
database connection. The database role split does not
cryptographically validate signatures itself; protecting the writer credential
and keeping it exclusive to that verified service are mandatory.

This is an embeddable API boundary, not a deployed service: production
authentication, tenant ACL callbacks, rate limits, audit logging, secret
management, TLS termination, retention controls and Android integration still
require host-level implementation and verification.

## RNI point-in-time research snapshots

`news-intelligence/research.py` provides a pure snapshot builder, a
`NewsResearchService.get_available_news()` application service, and an
asyncpg-backed read-only candidate loader. Strict mode requires publication,
source availability, relevance assessment and persistence times to be at or
before the decision cutoff. It selects the latest available source revision
and never falls back to stale relevance when a newer revision has no eligible
mapping. Translation, impact and reaction records are independently filtered
by their own availability times and exact source revision.

Snapshots are deeply immutable and carry source coverage, explicit limitations
and a deterministic SHA-256 dataset version. The weaker
`historical_estimate` mode only substitutes publication time when the source
availability timestamp is missing, and records that limitation. A known
future availability timestamp is always excluded.

The existing OHLCV strategy validator is unchanged; research snapshots are
optional read-only inputs and no network calls occur during backtests. See
`docs/research/news-intelligence-operations.md` for operating boundaries and
production release gates.
