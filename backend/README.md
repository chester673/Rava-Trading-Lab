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

The translation table preserves the exact source ID, source revision and source
text hash alongside target language, engine/version, glossary version,
integrity/review status and correction lineage. Translation artifacts cannot
be updated in place; human corrections append a new revision. Deletion remains
available for a separately authorized retention/takedown process.

The integrity gate protects numeric/date/currency tokens, explicit entity names
and glossary-controlled economic event labels. Passing that gate is not proof
of semantic translation quality. Automated translations remain pending review.
No translation provider is selected or enabled, and no content may be
translated or stored unless the provider rights gate explicitly permits it.

## RNI instrument master and relevance persistence

Migration `0003_news_instruments.sql` adds canonical broker-independent
instrument identities, provider/broker aliases with effective dates, and
revision-linked relevance assessments. Ambiguous aliases are intentionally
permitted in the data model so the resolver can return an explicit ambiguous
result rather than guessing. Relevance records retain their evidence and
method version.
