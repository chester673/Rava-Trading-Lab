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
