# Rava News Intelligence Implementation Plan

> **For agentic workers:** Use the host's available task-by-task implementation workflow. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a broker-independent Persian-first news intelligence subsystem that ingests permitted news and economic-calendar data, maps it to supported instruments across asset classes, estimates potential impact, and measures point-in-time market reactions without granting trade-execution authority.

**Architecture:** Keep news/calendar records separate from OHLCV bars and strategy execution contracts. Use provider adapters feeding a canonical, revision-aware store; separate translation, instrument relevance, impact assessments and observed market reactions; expose read-only, point-in-time research interfaces to backtesting. Start with Forex Factory only after access and licensing review, and add complementary providers according to a documented capability matrix.

**Tech Stack:** Python 3 (existing strategy-spec modules and unittest conventions), JSON Schema Draft 2020-12, PostgreSQL/FastAPI/Redis/WebSocket as documented platform architecture (backend paths and migrations are proposed until the repository backend layout is verified), Android Kotlin/Jetpack Compose for the eventual UI, and provider-specific connectors behind Python interfaces.

## Global Constraints

- Broker-independent instrument identity; provider and broker symbol aliases remain separate.
- Cover all supported FX pairs, precious/industrial metals, energy, equity indices, individual equities, crypto assets and other broker-listed instruments where source coverage permits. Do not claim universal coverage where data is unavailable.
- Forex Factory is an initial source candidate, especially for economic calendar data; it is not assumed to be the only source or to provide a public API, full history, or unrestricted redistribution rights.
- Before enabling a provider, verify permitted access method, programmatic access, collection, storage/retention, internal research/analysis, translation/derivative and display/redistribution rights independently, plus attribution, rate limits, latency and cost. No unapproved scraping.
- Preserve source-language data and provenance. Persian translation is a separate, versioned artifact. Original text must remain inspectable.
- Keep source facts, translated text, model-generated interpretations and measured market outcomes distinct.
- Preserve publication/release time, provider update time, first-seen time, available-to-system time and assessment time. Keep original timezone/offset provenance and normalize to UTC without inferring historical offsets from current offsets.
- Historical simulations may consume only the information version proven available at the simulated decision time. Later corrections, revised actuals, late arrivals and later-generated assessments must not leak backward.
- News/calendar records must not be added to `contracts/market-data.schema.json` or the OHLCV bar validator. They are separate linked domain records.
- Impact assessments are conditional estimates, never certainty or trade instructions. Provider importance and estimated market direction are distinct.
- Observed market reaction is not automatically causal attribution. Reaction windows vary by asset class, event type and market session.
- RNI is initially read-only research/information. It must not place orders, call the Trading Gateway, authorize execution or autonomously enable/disable strategies.
- Provider credentials stay in backend secret management, never Android or strategy definitions. Treat all provider text as untrusted data and defend model processing against prompt injection.
- Preserve current strategy-spec and backtest behavior. Existing tests are regression gates.
- Do not merge any branch or PR without explicit user permission.

---

## Repository observations and proposed paths

Observed on `feat/mt5-xauusd-execution-collector`:
- `strategy-spec/market_data.py` validates chronological, completed OHLCV bars and is deliberately pure.
- `contracts/market-data.schema.json` is an OHLCV-only contract with `additionalProperties: false`.
- `strategy-spec/backtest_engine.py` consumes completed bars and has no external data access.
- `strategy-spec/validation.py` runs chronological IS/OOS with pre-split indicator warm-up and a trade-start gate.
- `requirements-dev.txt` currently contains `jsonschema>=4.21,<5`.
- Python tests use `unittest` under `tests/strategy_spec/`; the documented full command is `python -m unittest discover -s tests/strategy_spec -v`.
- README documents Android Kotlin/Compose, Python/FastAPI backend, PostgreSQL, Redis and WebSocket, but backend source/migration paths were not present among the inspected files.

All `news-intelligence/`, `backend/` and Android paths below are **proposed** until a follow-up repository inspection identifies or establishes the actual backend/app layout. Do not create a parallel backend if a canonical backend already exists.

## Task 1: Provider rights and capability gate

**Files:**
- Create: `docs/research/news-provider-capability-matrix.md`
- Create: `tests/strategy_spec/test_news_provider_capability_matrix.py`
- Modify: `README.md` only if a concise approved RNI status entry is useful; otherwise leave it unchanged.

**Interfaces:**
- Provider evaluation record: provider ID, content types, asset classes, geographies/languages, historical depth, update latency, publication/update timestamp support, first-seen availability evidence, access method, license/terms reference, storage/retention rights, internal research/analysis rights, translation/derivative rights, display/redistribution rights, attribution, rate limits, uptime evidence and cost.
- Output: a versioned capability matrix with decisions `approved`, `approved_with_limits`, `rejected` or `pending_verification`; each decision must include evidence and a review date.

- [ ] **Step 1: Add focused failing tests**

Test that:
1. A provider with unverified programmatic access cannot be marked approved.
2. Missing storage or display rights prevents production approval for the intended Rava display/storage use.
3. Limited historical rights are represented as limits, not silently treated as full-history permission.
4. An evaluation without source evidence and review date is rejected.
5. Different content types (calendar, headlines, article body, derived translation) can have distinct rights.

- [ ] **Step 2: Verify the relevant failure**

Run: `python -m unittest discover -s tests/strategy_spec -p "test_news_provider_capability_matrix.py" -v`

Expected: tests fail because the provider capability contract and evaluator do not yet exist.

- [ ] **Step 3: Implement the minimum behavior**

Create a provider capability data contract and pure evaluator. Do not hardcode a provider as approved. Evaluate collection, storage, internal research/analysis, translation/derived text, historical retention, display and redistribution as separate rights; storage never implies research use, and research use never implies user-facing display. Record the exact terms/evidence reference and date. Forex Factory remains pending until its current permitted access and use rights are verified. Evaluate at least one potential calendar/news fallback before selecting a production combination.

- [ ] **Step 4: Verify the focused pass**

Run: `python -m unittest discover -s tests/strategy_spec -p "test_news_provider_capability_matrix.py" -v`

Expected: all provider-gate tests pass; no provider lacking evidence is approved.

- [ ] **Step 5: Run affected integration check**

Run: `python -m unittest discover -s tests/strategy_spec -v`

Expected: existing strategy-spec tests remain green.

- [ ] **Step 6: Commit the passing deliverable**

```bash
git add docs/research/news-provider-capability-matrix.md tests/strategy_spec/test_news_provider_capability_matrix.py
git commit -m "docs: define news provider rights and capability gate"
```

## Task 2: Canonical news and economic-calendar contracts

**Files:**
- Create: `contracts/news-source.schema.json` (proposed)
- Create: `contracts/news-article.schema.json` (proposed)
- Create: `contracts/economic-calendar-event.schema.json` (proposed)
- Create: `news-intelligence/__init__.py` (proposed)
- Create: `news-intelligence/contracts.py` (proposed pure validation/domain types)
- Create: `tests/strategy_spec/test_news_intelligence_contracts.py`
- Modify: `strategy-spec/README.md` to document the independent news domain without changing OHLCV contract semantics.

**Interfaces:**
- `validate_news_source(record: Mapping[str, Any]) -> dict[str, Any]`
- `validate_news_article(record: Mapping[str, Any]) -> dict[str, Any]`
- `validate_calendar_event(record: Mapping[str, Any]) -> dict[str, Any]`
- Contract errors: `NewsContractError(ValueError)`.
- Canonical records carry provider/source IDs, source language, content references/text only when rights allow, source timestamps, first-seen/available timestamps, revision identity, content hash and rights classification.
- Calendar records additionally carry scheduled/release timestamps, region/currency/category, source-native importance, previous/forecast/actual values with units and revision lineage.

- [ ] **Step 1: Add focused failing tests**

Cover valid article and calendar records; missing source identity; invalid or timezone-naive timestamps; preservation of source timezone/offset metadata; missing values remaining missing; numeric values retaining units and precision; revision lineage; duplicate provider IDs; explicit rights/retention classification; unknown schema fields; and no accidental coupling to OHLCV bars.

- [ ] **Step 2: Verify the relevant failure**

Run: `python -m unittest discover -s tests/strategy_spec -p "test_news_intelligence_contracts.py" -v`

Expected: tests fail because the news/calendar schemas and validators do not exist.

- [ ] **Step 3: Implement the minimum behavior**

Implement versioned JSON Schemas and pure validators. Preserve supplied source values and units; do not invent forecast, actual, publication or availability values. Distinguish publication/release, provider update, first-seen, available-to-system and ingestion timestamps. Preserve original timestamp and timezone/offset provenance while providing normalized UTC. Keep revisions as separate versions. Do not add news fields to `market-data.schema.json` or `validate_completed_bars`.

- [ ] **Step 4: Verify the focused pass**

Run: `python -m unittest discover -s tests/strategy_spec -p "test_news_intelligence_contracts.py" -v`

Expected: valid records pass and every malformed/ambiguous record fails with `NewsContractError` or schema validation errors.

- [ ] **Step 5: Run affected integration check**

Run: `python -m unittest discover -s tests/strategy_spec -v`

Expected: all existing strategy, market-data and backtest tests remain green.

- [ ] **Step 6: Commit the passing deliverable**

```bash
git add contracts/news-source.schema.json contracts/news-article.schema.json contracts/economic-calendar-event.schema.json news-intelligence tests/strategy_spec/test_news_intelligence_contracts.py strategy-spec/README.md
git commit -m "feat: define canonical news and calendar contracts"
```

## Task 3: Revision-aware ingestion and provider adapters

**Files:**
- Create: `news-intelligence/providers/base.py` (proposed)
- Create: `news-intelligence/providers/forex_factory.py` (proposed; only after Task 1 approves an access method)
- Create: `news-intelligence/ingestion.py` (proposed)
- Create: `news-intelligence/repository.py` (proposed interface; concrete persistence location depends on verified backend layout)
- Create: `tests/strategy_spec/test_news_intelligence_ingestion.py`
- Create: `tests/strategy_spec/test_news_provider_adapters.py`
- Create database migrations in the verified backend migration directory; do not assume a directory before repository inspection.

**Interfaces:**
- `class NewsProvider(Protocol): provider_id: str; async def fetch_updates(self, cursor: str | None) -> ProviderBatch: ...`
- `ProviderBatch(items, next_cursor, fetched_at, coverage_status)`
- `normalize_provider_item(item: ProviderItem, *, provider_id: str, connector_version: str, first_seen_at: datetime) -> CanonicalRecord`
- `async def ingest_batch(provider: NewsProvider, repository: NewsRepository, cursor: str | None) -> IngestionReport`
- Repository operations: idempotent upsert by provider/source/revision identity, append revision, fetch cursor, and query freshness/health. Exact async/sync persistence method names must be fixed in the backend adapter before consumers are built.

- [ ] **Step 1: Add focused failing tests**

Test duplicate delivery idempotency; same source ID with changed revision creates a new revision; unchanged content does not create duplicate versions; late-arriving article preserves publication time but records later first-seen/availability time; provider outage does not delete stored records; cursor advances only after successful persistence; malformed item is quarantined with a reason and does not corrupt other valid items; retry after partial persistence does not duplicate records; provider quota/backoff does not cause a stale record to appear fresh.

- [ ] **Step 2: Verify the relevant failure**

Run: `python -m unittest discover -s tests/strategy_spec -p "test_news_intelligence_ingestion.py" -v && python -m unittest discover -s tests/strategy_spec -p "test_news_provider_adapters.py" -v`

Expected: tests fail because adapter, ingestion and repository interfaces do not yet exist.

- [ ] **Step 3: Implement the minimum behavior**

Implement a provider-neutral adapter protocol and ingestion orchestrator. Provider adapters translate provider payloads to canonical records and never leak provider-specific shapes into the domain. Store provider cursor, fetch time, coverage/freshness and health. Make ingestion idempotent and revision-aware. Use bounded retries/backoff and a quarantine/dead-letter path. Implement the Forex Factory adapter only if Task 1 establishes a permitted stable access method; otherwise leave its connector disabled and implement only a provider simulator/fixture adapter for contract tests while provider evaluation continues. Never substitute unapproved scraping.

- [ ] **Step 4: Verify the focused pass**

Run: `python -m unittest discover -s tests/strategy_spec -p "test_news_intelligence_ingestion.py" -v && python -m unittest discover -s tests/strategy_spec -p "test_news_provider_adapters.py" -v`

Expected: duplicate/retry/revision/outage tests pass and unapproved connector activation is refused.

- [ ] **Step 5: Run affected integration check**

Run: `python -m unittest discover -s tests/strategy_spec -v`

Expected: all existing tests remain green. Backend integration tests must also prove transaction rollback and idempotent persistence against the selected database.

- [ ] **Step 6: Commit the passing deliverable**

```bash
git add news-intelligence tests/strategy_spec/test_news_intelligence_ingestion.py tests/strategy_spec/test_news_provider_adapters.py
git commit -m "feat: add revision-aware news ingestion"
```

## Task 4: Persian translation and terminology quality

**Files:**
- Create: `news-intelligence/translation.py` (proposed)
- Create: `news-intelligence/glossary.py` (proposed)
- Create: `tests/strategy_spec/test_news_translation.py`
- Create: `docs/research/news-translation-quality.md`
- Add translation persistence migration in the verified backend migration directory.
- Android presentation path is proposed and must be reconciled with the actual app module before UI changes.

**Interfaces:**
- `TranslationRequest(source_id, source_revision, source_text_hash, source_language, target_language="fa")`
- `TranslationArtifact(source_text_hash, translated_text, engine_id, engine_version, glossary_version, translated_at, quality_status, review_status)`
- `class TranslationProvider(Protocol): async def translate(request: TranslationRequest, glossary: Glossary) -> TranslationResult: ...`
- `validate_translation_integrity(source_text, translated_text, protected_entities) -> TranslationIntegrityReport`

- [ ] **Step 1: Add focused failing tests**

Cover source hash linkage; translation version changes when source revision changes; original text remains immutable; currency codes, numbers, dates, percentages, company names and economic event labels are protected; translation failure yields an explicit unavailable status and retains original content; retry is idempotent for same source/model/glossary version; model/provider and glossary versions are recorded; a human correction creates a new translation revision rather than mutating source text.

- [ ] **Step 2: Verify the relevant failure**

Run: `python -m unittest discover -s tests/strategy_spec -p "test_news_translation.py" -v`

Expected: tests fail because translation artifacts, integrity checks and glossary contract do not exist.

- [ ] **Step 3: Implement the minimum behavior**

Build provider-neutral translation orchestration and a versioned financial glossary. Keep source facts and translated text separate. Validate protected entities and numeric tokens. Store model/provider, version, glossary and timestamp metadata. If integrity checks fail or translation is unavailable, preserve and display the original text with a clear status; do not fabricate a translation. Do not choose a paid translation vendor until its privacy, retention, cost and language quality are evaluated.

- [ ] **Step 4: Verify the focused pass**

Run: `python -m unittest discover -s tests/strategy_spec -p "test_news_translation.py" -v`

Expected: translation provenance, protected-entity checks, failure fallback and revision tests pass.

- [ ] **Step 5: Run affected integration check**

Run: `python -m unittest discover -s tests/strategy_spec -v`

Expected: all existing tests remain green; translation records link only to valid source revisions.

- [ ] **Step 6: Commit the passing deliverable**

```bash
git add news-intelligence/translation.py news-intelligence/glossary.py tests/strategy_spec/test_news_translation.py docs/research/news-translation-quality.md
git commit -m "feat: add versioned Persian news translation"
```

## Task 5: Cross-asset instrument identity and relevance mapping

**Files:**
- Create: `news-intelligence/instruments.py` (proposed)
- Create: `news-intelligence/relevance.py` (proposed)
- Create: `contracts/instrument.schema.json` (proposed)
- Create: `contracts/news-instrument-link.schema.json` (proposed)
- Create: `tests/strategy_spec/test_news_instrument_relevance.py`
- Create: `docs/research/instrument-relevance.md`
- Add instrument/link tables and effective-date migration in verified backend migration directory.

**Interfaces:**
- `InstrumentIdentity(instrument_id, asset_class, canonical_code, metadata, valid_from, valid_to)`
- `InstrumentAlias(provider_or_broker, external_symbol, instrument_id, valid_from, valid_to)`
- `InstrumentLink(news_id, revision_id, instrument_id, relevance_score, confidence, rationale, evidence, method_version, assessed_at)`
- `map_news_to_instruments(record, instrument_master, rules, entity_extractor) -> list[InstrumentLink]`

- [ ] **Step 1: Add focused failing tests**

Cover FX base/quote relationships; USD macro event linking to multiple USD pairs with distinct relevance; gold/oil and relevant commodity/region events; issuer/sector/country relationships for equities and indices; crypto-specific coverage where source evidence exists; broker aliases mapping to one canonical instrument; symbol changes and effective dates; ambiguous symbols returning unknown/low-confidence rather than a false match; one news item linking to multiple instruments; every link carrying rationale, evidence, confidence and method version; no unsupported instrument being reported as covered.

- [ ] **Step 2: Verify the relevant failure**

Run: `python -m unittest discover -s tests/strategy_spec -p "test_news_instrument_relevance.py" -v`

Expected: tests fail because the instrument master and relevance mapper do not exist.

- [ ] **Step 3: Implement the minimum behavior**

Implement canonical instrument identity separately from provider/broker symbol aliases. Start with deterministic currency, issuer, sector, country, commodity and index-exposure rules. Model-assisted extraction may enrich but cannot silently override deterministic evidence; record its method/version and confidence. Preserve effective dates for aliases and exposure metadata. Return multiple instrument links when justified. Explicitly represent unsupported or ambiguous mappings.

- [ ] **Step 4: Verify the focused pass**

Run: `python -m unittest discover -s tests/strategy_spec -p "test_news_instrument_relevance.py" -v`

Expected: all cross-asset mapping, alias, ambiguity and explainability tests pass.

- [ ] **Step 5: Run affected integration check**

Run: `python -m unittest discover -s tests/strategy_spec -v`

Expected: all existing tests remain green; mapping is deterministic for fixed master/rule versions.

- [ ] **Step 6: Commit the passing deliverable**

```bash
git add news-intelligence/instruments.py news-intelligence/relevance.py contracts/instrument.schema.json contracts/news-instrument-link.schema.json tests/strategy_spec/test_news_instrument_relevance.py docs/research/instrument-relevance.md
git commit -m "feat: map news across supported instruments"
```

## Task 6: Versioned impact assessment and observed market reaction

**Files:**
- Create: `news-intelligence/impact.py` (proposed)
- Create: `news-intelligence/reaction.py` (proposed)
- Create: `contracts/news-impact-assessment.schema.json` (proposed)
- Create: `contracts/market-reaction.schema.json` (proposed)
- Create: `tests/strategy_spec/test_news_impact.py`
- Create: `tests/strategy_spec/test_news_market_reaction.py`
- Create: `docs/research/news-impact-evaluation.md`
- Add immutable assessment/reaction persistence migrations in verified backend migration directory.

**Interfaces:**
- `ImpactAssessment(news_revision_id, instrument_id, direction, impact_class, confidence, horizon, rationale, evidence, contradictory_factors, model_version, information_cutoff, assessed_at)`
- `assess_news_impact(news_revision, instrument_link, point_in_time_context, model) -> ImpactAssessment`
- `ReactionWindow(event_anchor, pre_window, post_window, baseline_window, window_policy_version)`
- `measure_market_reaction(instrument_id, market_data, window, cost_observations=None) -> MarketReaction`

- [ ] **Step 1: Add focused failing tests**

Impact tests: importance is not direction; bullish/bearish/neutral/mixed/unknown are distinct; uncertainty and horizon are explicit; contradictory factors are retained; assessment stores exact source revision and information cutoff; model version is recorded; later articles/revisions are unavailable to an earlier assessment; article text is treated as untrusted data and no execution tools are available.

Reaction tests: event anchor provenance is mandatory; configurable pre/post/baseline windows; no future bars used for pre-event baseline; market closure and missing data are explicit; asset-specific session/rollover flags; spread and slippage remain separate from price return; unavailable volume/spread/slippage remain missing; window-policy version is recorded; measured association is not labeled causal by default.

- [ ] **Step 2: Verify the relevant failure**

Run: `python -m unittest discover -s tests/strategy_spec -p "test_news_impact.py" -v && python -m unittest discover -s tests/strategy_spec -p "test_news_market_reaction.py" -v`

Expected: tests fail because impact and reaction contracts/engines do not exist.

- [ ] **Step 3: Implement the minimum behavior**

Create immutable, versioned impact assessments that distinguish source importance from estimated direction and confidence. Keep model-generated claims linked to evidence and the exact information set. Do not permit model tools, order APIs or strategy mutation. Build a separate reaction analyzer over supplied point-in-time market data. Configure windows by asset class/event type; do not invent a universal duration. Measure price return/range/realized volatility and include spread/slippage only when valid observations exist. Include data-quality, session and missing-data flags. Do not assert causal attribution without a defensible causal design.

- [ ] **Step 4: Verify the focused pass**

Run: `python -m unittest discover -s tests/strategy_spec -p "test_news_impact.py" -v && python -m unittest discover -s tests/strategy_spec -p "test_news_market_reaction.py" -v`

Expected: impact and reaction tests pass, including time cutoff and missing-data cases.

- [ ] **Step 5: Run affected integration check**

Run: `python -m unittest discover -s tests/strategy_spec -v`

Expected: all existing tests remain green; reaction outputs are reproducible for fixed data/window-policy versions.

- [ ] **Step 6: Commit the passing deliverable**

```bash
git add news-intelligence/impact.py news-intelligence/reaction.py contracts/news-impact-assessment.schema.json contracts/market-reaction.schema.json tests/strategy_spec/test_news_impact.py tests/strategy_spec/test_news_market_reaction.py docs/research/news-impact-evaluation.md
git commit -m "feat: assess news impact and measure market reaction"
```

## Task 7: Point-in-time research interface, API/UI integration and security gate

**Files:**
- Create: `news-intelligence/research.py` (proposed)
- Create: `tests/strategy_spec/test_news_point_in_time.py`
- Create: `tests/strategy_spec/test_news_research_integration.py`
- Create: `docs/research/news-intelligence-operations.md`
- Backend API routes, auth policies, queue workers, WebSocket events and migrations: proposed under the verified backend layout.
- Android screens/view models/repositories: proposed under the verified Android app module.
- Modify: `strategy-spec/validation.py` only through a new optional read-only news-data adapter; preserve existing no-news call behavior and signatures.

**Interfaces:**
- `NewsResearchQuery(instrument_id, decision_time, mode="strict_point_in_time")`
- `get_available_news(query) -> NewsResearchSnapshot`
- `NewsResearchSnapshot(items, availability_cutoff, source_coverage, limitations, dataset_version)`
- Optional backtest adapter consumes a prebuilt immutable snapshot; the core OHLCV validator and backtest engine do not fetch network data.
- API/UI display contract includes Persian text, original source, source link, freshness, timestamps, affected symbols and rationale, provider importance, independent impact estimate, confidence/horizon, calendar values/revisions and measured reaction when available.

- [ ] **Step 1: Add focused failing tests**

Test strict point-in-time exclusion of articles published before but received after the decision time; exclusion of later revisions/actuals/translations/impact assessments; inclusion only when available-to-system time is at or before decision time; explicit weaker historical mode when provider availability evidence is missing; reproducible dataset/version snapshot; no cross-user leakage; provider outage/stale-state visibility; API authorization and secret redaction; prompt-injection content remains inert; no route or dependency exposes order placement; news absent means current backtest output is unchanged.

- [ ] **Step 2: Verify the relevant failure**

Run: `python -m unittest discover -s tests/strategy_spec -p "test_news_point_in_time.py" -v && python -m unittest discover -s tests/strategy_spec -p "test_news_research_integration.py" -v`

Expected: tests fail because point-in-time query and research snapshot APIs do not exist.

- [ ] **Step 3: Implement the minimum behavior**

Implement strict and explicitly weaker historical query modes. Strict mode filters by proven `available_to_system_at <= decision_time` and uses the exact record revision, translation and assessment version available then. If availability cannot be proven, exclude the item from strict mode and disclose it in limitations. Provide immutable dataset snapshots to research. Add authenticated read-only APIs and Persian-first UI only after identifying canonical app/backend modules. Provider credentials remain server-side. Add bounded caching/queueing and health reporting. The research adapter must be optional and read-only; it must not make HTTP calls from `backtest_engine.py`, alter order logic, or add trade execution capabilities.

- [ ] **Step 4: Verify the focused pass**

Run: `python -m unittest discover -s tests/strategy_spec -p "test_news_point_in_time.py" -v && python -m unittest discover -s tests/strategy_spec -p "test_news_research_integration.py" -v`

Expected: all temporal leakage, snapshot, authorization and read-only boundary tests pass.

- [ ] **Step 5: Run full regression and security checks**

Run:
```bash
python -m unittest discover -s tests/strategy_spec -v
python strategy-spec/validate.py strategy-spec/examples/xauusd_m5_research.json
```

Expected: all existing and new tests pass; strategy fixture validates; no changes to current strategy/backtest semantics when no news snapshot is supplied. Run backend migration/API tests and Android build/tests using the actual project commands discovered during implementation. Verify no provider secrets in client bundles/logs, no untrusted article text interpreted as instructions, no order-execution dependency, and strict point-in-time queries exclude late data.

- [ ] **Step 6: Commit the passing deliverable**

```bash
git add news-intelligence tests/strategy_spec/test_news_point_in_time.py tests/strategy_spec/test_news_research_integration.py docs/research/news-intelligence-operations.md [verified backend files] [verified Android files]
git commit -m "feat: integrate point-in-time news research"
```

---

## Delivery gates

1. Task 1 provider rights gate must pass before any live provider connector is enabled.
2. Task 2 canonical contracts must be reviewed before persistence or API implementation.
3. Task 3 must prove idempotency, revision preservation and outage behavior before production ingestion.
4. Task 4 must prove translation provenance and numeric/entity integrity before Persian content is presented as verified.
5. Task 5 must provide explainable relevance and explicit coverage gaps before claiming cross-asset support.
6. Task 6 must separate forecasts from observed reactions and prove temporal cutoffs.
7. Task 7 must pass strict point-in-time, security, read-only and regression gates before backtest/UI integration is considered complete.

Each task is an independently reviewable PR/commit-sized deliverable. A passing test suite does not establish provider licensing, live-feed reliability, translation quality, or market-impact predictive value. Those require separate evidence.

## Unresolved product decisions

These decisions remain open because they materially affect provider selection, costs or user-visible behavior; the implementation must not silently choose them:

1. Which provider(s), besides the Forex Factory candidate, are approved for live news and economic-calendar data after rights/coverage/cost review?
2. What historical retention period is desired and legally available for each provider and content type?
3. Which Persian translation provider/model is acceptable after quality, privacy, retention and cost evaluation? Is human review required for high-impact events?
4. What is the canonical initial instrument universe source, and how should broker-specific symbol aliases be synchronized?
5. Which impact-assessment methodology and confidence calibration dataset should be used for the first release?
6. Which reaction windows and benchmark/control methodology should be configured for each asset class and event category?
7. Which market-data provider supplies point-in-time quotes/bars and reliable spread/volume data across all supported asset classes?
8. What should the user-facing notification policy be (all high-importance events, only mapped instruments, configurable thresholds, or digest-only)?
9. What are the required backend retention, operational freshness SLO and cost ceilings?

No implementation, provider activation, PR merge or change to trading behavior is authorized by this plan alone.
