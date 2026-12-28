# Rava News Intelligence — Architecture Design

- **Date:** 2026-12-28
- **Status:** Draft for user review
- **Repository:** `ya015966-stack/Rava-Trading-Lab`
- **Design branch:** `docs/news-intelligence-design`
- **Scope:** News, economic-calendar, Persian translation, cross-asset relevance, market-impact research, and point-in-time backtesting support.

## 1. Purpose

Rava News Intelligence (RNI) is a broker-independent data and research subsystem. It collects permitted news and economic-calendar data, preserves source evidence, provides Persian translations, associates information with supported tradable instruments, estimates possible market impact, and measures subsequent observed market behavior.

The initial source priority includes **Forex Factory**, especially its economic calendar. Forex Factory is a source, not the system's only source and not an assumed universal provider for every asset class. Additional providers must be selected according to coverage, historical depth, latency, reliability, licensing, redistribution and storage rights, and total cost.

RNI is initially an information and research system. It does not place orders, control the Trading Gateway, or autonomously enable/disable strategies.

## 2. Goals

1. Cover all supported FX pairs and other supported instruments, including precious and industrial metals, energy, equity indices, individual equities, crypto assets, and additional broker-listed instruments where source coverage permits.
2. Ingest economic-calendar events and time-sensitive news, plus historical data where the provider's license and product permit it.
3. Preserve source-language content and source metadata while presenting a clear Persian translation.
4. Distinguish source facts, translated content, model-generated interpretation, and measured market outcomes.
5. Map each item to directly and indirectly affected instruments, with explainable evidence and confidence.
6. Estimate direction, magnitude class, importance, uncertainty, and expected time horizon without presenting estimates as certainty.
7. Measure actual post-publication market behavior using point-in-time market data, including volatility and, when available, spread and execution slippage.
8. Make historical research reproducible and prevent look-ahead and survivorship biases.
9. Support provider substitution and graceful degradation without coupling the system to one broker or vendor.

## 3. Non-goals and safety boundaries

- No automatic order placement, trade execution, or Trading Gateway authority.
- No claim that a news item necessarily causes a price move.
- No treating sentiment as a trading signal by itself.
- No silently filling missing actual/forecast values, timestamps, translations, or historical data.
- No assuming that a public webpage can be scraped, copied, stored, or redistributed. Each connector must use an access method permitted by provider terms and applicable licenses.
- No mixing news records into OHLCV candle contracts. News and calendar data remain separate, linked by instrument and time.
- No assuming that all providers cover all asset classes, geographies, languages, or historical periods.

## 4. Architecture overview

```text
Licensed Providers
  ├─ Forex Factory (calendar/news access only where permitted)
  ├─ Economic-calendar providers
  ├─ Financial and specialist news providers
  └─ Optional issuer / exchange / crypto-native sources
          |
          v
Provider Connectors and Ingestion
  ├─ Authentication, quotas, retries, backoff
  ├─ Source payload capture and provenance
  ├─ Deduplication and revision detection
  └─ Provider health and coverage monitoring
          |
          v
Canonical News & Event Store
  ├─ Raw source record (immutable)
  ├─ Normalized article / calendar event
  ├─ Publication, observation and availability times
  └─ Version and correction history
          |
          +-----------------------------+
          |                             |
          v                             v
Persian Localization              Instrument Relevance
  ├─ Translation                   ├─ Symbol master
  ├─ Terminology glossary           ├─ Currency / issuer / sector links
  ├─ Original retained              ├─ Commodity / region / index exposure
  └─ Review & quality metadata      └─ Explainable relevance score
          |                             |
          +--------------+--------------+
                         v
                Impact Research Layer
                  ├─ Direction / uncertainty
                  ├─ Importance / horizon
                  ├─ Scenario explanation
                  └─ Model and prompt version
                         |
                         v
                 Market Reaction Analyzer
                  ├─ Point-in-time price windows
                  ├─ Volatility / spread / slippage
                  ├─ Baseline and control windows
                  └─ Event study and evaluation
                         |
              +----------+-----------+
              |                      |
              v                      v
       Persian News UI        Backtest / Strategy Research
       and alerting            (read-only research input)
```

The implementation should follow existing Rava backend conventions (Python/FastAPI, PostgreSQL, Redis and WebSocket where appropriate) and the existing broker-independent strategy-spec layer. This document defines boundaries and contracts, not a commitment to a specific vendor or model.

## 5. Canonical data domains

The following are logical entities. Exact physical schemas and migrations are implementation-plan decisions after this design is accepted.

### 5.1 Source and provider

Store provider identity, connector version, access method, license/terms reference, supported content types, supported asset classes, geographic/language coverage, historical depth, latency expectations, quota, health state, and last successful synchronization.

Provider-specific fields must not leak into core domain logic. Preserve a source payload or source reference only to the extent allowed by the provider's terms.

### 5.2 News article

Minimum logical fields:

- Stable internal article ID and provider/source ID.
- Original headline and body/summary when licensed and available.
- Original language, canonical URL or provider reference, author/source, categories and tags.
- Provider publication timestamp and provider update/correction timestamp when supplied.
- First-seen/received timestamp at Rava.
- First-available-to-system timestamp and ingestion timestamp.
- Provider and connector version.
- Content hash, duplicate/cluster relation, revision relation.
- Rights/retention classification and content completeness status.

Do not overwrite a corrected article silently. Keep revision lineage and the time each revision became available.

### 5.3 Economic-calendar event

Minimum logical fields:

- Stable internal ID, provider event ID, event name and country/region.
- Currency/economy and event category.
- Scheduled timestamp, provider timezone if supplied, and normalized UTC timestamp.
- Importance as provided by the source, preserving the provider's original scale.
- Previous, forecast/consensus, actual and revised previous values, each with unit and source.
- Release timestamp, first-seen/available timestamp, and revision history.
- Event status: scheduled, released, delayed, cancelled, revised, or unknown.
- Source and provenance.

Actual, forecast and previous values must preserve units and precision. Missing values remain missing. Revisions must be timestamped rather than replacing the historical value used in an earlier simulation.

### 5.4 Persian translation

Translation is a separate, versioned artifact linked to an article or event:

- Source text hash and language.
- Persian translated text.
- Translation engine/model and version.
- Glossary version and translation timestamp.
- Confidence/quality status and review status.
- Human correction history, if supported.

The source text remains unchanged. UI must clearly label original source content versus Persian translation. Critical numeric values, dates, currency codes, company names, and event labels should be protected and validated against accidental translation changes. If translation fails, show the original and a visible unavailable status rather than inventing a translation.

### 5.5 Instrument master and relevance mapping

Use a broker-independent instrument identity, with provider/broker symbol aliases separated from the canonical instrument. Instrument metadata should include asset class, base/quote currency where applicable, issuer, exchange, sector, country/region, underlying commodity, index constituents or exposure metadata when licensed and available, and effective dates.

Relevance mapping should combine:
- Direct source tags and explicitly named currencies, issuers, countries, commodities and sectors.
- Deterministic exposure rules (for example, USD macro events may be relevant to many USD pairs and dollar-sensitive commodities).
- Explainable model-assisted entity extraction and relationship inference.
- A relevance score, confidence, rationale/evidence, method and model/rule version.

A single item may map to many instruments with different relevance strengths. Missing mapping evidence must be explicit. The system must not claim universal coverage where instrument metadata or provider tags are incomplete.

### 5.6 Impact assessment

Keep each assessment immutable and versioned. Record:
- Instrument and linked article/event.
- Estimated direction: bullish, bearish, neutral, mixed, or unknown.
- Expected impact class and confidence/uncertainty.
- Expected horizon (for example, immediate, intraday, multi-session, longer-term).
- Fundamental mechanism and supporting evidence.
- Contradictory factors and alternative scenarios.
- Model/rule version, assessment time, and exact information set used.

Impact is conditional and probabilistic, not a guarantee or trade instruction. It must distinguish an event's importance from its direction: a high-importance release can have an ambiguous market effect.

### 5.7 Observed market reaction

Store observations separately from forecasts:
- Instrument, market-data source and data-quality status.
- Event-time anchor and exact anchor provenance.
- Pre-event baseline and post-event windows.
- Return/price change, realized volatility/range, volume where reliable, spread and slippage when available.
- Benchmark/control window and calculation version.
- Missing-data and market-session flags.

Windows must be configurable by asset class and event type; there is no single universal reaction window. Market closures, thin liquidity, rollovers, contract changes and session differences must be accounted for. A measured association is not automatically causal attribution.

## 6. Time integrity and point-in-time research

This is a critical invariant.

At minimum, distinguish:
- **event/publication time:** when the provider says the article or event was published/released;
- **provider update time:** when the provider says it changed the item;
- **first-seen time:** when Rava first observed it;
- **available-to-system time:** when the normalized record was actually usable by the research system;
- **assessment time:** when translation/relevance/impact analysis was produced.

Normalize timestamps to UTC while retaining the original timestamp, timezone and offset provenance. Never infer a historical UTC offset from the current offset. Preserve timestamp precision and uncertainty.

Backtests and historical simulations may use only the exact information version available at the simulated decision time. A later correction, revised actual, late-arriving article, or translation/assessment generated later must not be retroactively exposed to an earlier simulated decision. If provider history does not prove when a record became available, label that limitation and exclude it from strict point-in-time tests or use a clearly marked weaker research mode.

## 7. Provider strategy and Forex Factory

Forex Factory is an important initial source candidate for the economic calendar and related news, subject to technical access and provider terms. Before implementation, verify:
- Officially permitted access mechanism and current terms.
- Whether programmatic access is allowed and whether historical retrieval is available.
- Rights to store raw text, translated text, derived metadata, and historical snapshots.
- Whether redistribution/display inside Rava is permitted.
- Rate limits, update latency, stability, and source attribution requirements.

Do not assume an official public API exists or use browser scraping as a substitute for permission.

Use a provider capability matrix to select complementary sources. A candidate is evaluated for calendar coverage, real-time news, historical depth, asset classes, regions, languages, timestamps/revisions, data quality, license/redistribution rights, uptime, rate limits and cost. No provider is selected as a universal source until verified.

Provider outage should not erase already stored permitted records. The UI should display stale/missing provider status and data freshness rather than silently presenting old data as current.

## 8. Persian-first user experience

The Rava interface should show, where available:
1. Persian headline/summary.
2. Original headline and source link/reference.
3. Event/article time in the user's selected timezone, with UTC provenance available.
4. Asset class, affected instruments and why they are linked.
5. Provider importance and Rava's independently estimated impact, clearly separated.
6. Bullish/bearish/neutral/mixed/unknown assessment, confidence and horizon.
7. Forecast, previous, actual and revisions for calendar events.
8. Evidence, caveats, data freshness and translation status.
9. Actual market reaction after enough data is available.

Users should be able to inspect the original source and distinguish verified source facts from machine-generated translation and interpretation. Avoid alarmist wording and unsupported certainty.

## 9. Research and backtesting integration

RNI exposes read-only, versioned data interfaces to research and backtesting. It must not import or call order-execution functions.

Research modes should distinguish:
- Strict point-in-time mode (only information proven available by the simulated timestamp).
- Delayed/limited historical mode (explicitly marked when provider availability history is incomplete).
- Post-event analysis mode (for descriptive study, not strategy performance claims).

Evaluate impact assessments using chronological out-of-sample data and suitable baselines. Track directional accuracy, calibration, coverage, false-positive rates, performance by asset class/event category/horizon, and stability across regimes. Do not optimize and report on the same time period. Include transaction costs and broker-specific execution evidence when evaluating tradability; news relevance alone does not establish an executable edge.

## 10. Reliability, security and governance

- Provider credentials belong only in backend secret management, never Android or strategy definitions.
- Apply least privilege, encrypted transport, secret rotation, quota enforcement and redacted logs.
- Validate schemas, lengths, encodings, timestamps, numeric units and source IDs at ingestion.
- Treat provider text as untrusted content; never execute embedded instructions or code.
- Defend against prompt injection in articles and webpages: model analysis must treat content as data, not instructions, and must have no tools or privileges to execute actions.
- Store model/prompt/rule versions and evidence for auditability.
- Use idempotent ingestion, bounded retries, dead-letter handling and observable provider health.
- Apply retention/deletion policies according to source licenses and applicable requirements.
- Separate tenant/user permissions if shared workspaces are introduced.

## 11. Phased delivery

1. **Contracts and architecture:** canonical source, article, calendar, translation, instrument-link, impact-assessment and reaction contracts; time-integrity rules; provider capability matrix.
2. **Forex Factory and provider connectors:** validate permitted access and implement the first approved connector plus at least one suitable fallback where feasible.
3. **Persian localization:** versioned translation pipeline, financial glossary, numeric/entity checks and UI.
4. **Cross-asset relevance:** canonical instrument master, symbol aliases, deterministic exposure graph and explainable relevance.
5. **Impact research:** versioned assessments, confidence/horizon, evidence and uncertainty.
6. **Observed reaction:** point-in-time price windows, volatility, spread and slippage where data exists.
7. **Research integration and validation:** read-only backtest interface, strict historical mode, OOS evaluation, security and data-quality gates.

Phases may be split into independently reviewable PRs. No phase authorizes merging without the user's explicit approval under the repository workflow.

## 12. Acceptance criteria for the design

The implementation is not ready to begin until the design is accepted and the subsequent implementation plan defines testable criteria. At minimum:
- Every displayed record identifies its source and freshness.
- Original and Persian text remain distinguishable and traceable.
- Every translation and impact assessment has version/provenance metadata.
- Every affected-instrument association has an explainable rationale and confidence.
- All timestamps preserve source provenance and point-in-time availability.
- Corrections and revisions do not rewrite what was historically known.
- Strict backtests cannot see information unavailable at the simulated time.
- Provider gaps and unsupported instruments are explicit.
- No news pipeline component can place or authorize trades.
- Provider licensing and storage/display rights are reviewed before enabling each connector.

## 13. Open decisions for implementation planning

These are intentionally deferred until this architecture is accepted:
- Exact providers and permitted connection methods beyond the initial Forex Factory candidate.
- Historical depth and retention per provider/license.
- Translation model/provider and human-review workflow.
- Initial instrument-master source and alias synchronization.
- Impact scoring methodology and calibration datasets.
- Event-specific reaction windows and market-data source selection.
- Storage partitioning, queue technology, operational SLOs and cost controls.
- UI layout, notification preferences and user-configurable alert thresholds.

---

**Review request:** Please review this architecture document. After you approve the document itself, the next step is a separate implementation plan with interfaces, migrations, tests, provider evaluation, security gates and phased PR boundaries. No implementation is authorized by this draft alone.
