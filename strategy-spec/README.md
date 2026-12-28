# Strategy Specification v1

The canonical, broker-independent contract shared by the Visual Builder, Code Editor, Backtesting Engine, Risk Engine and Trading Gateway.

## Files

- `schema/strategy.schema.json`: JSON Schema Draft 2020-12 structural contract.
- `examples/xauusd_m5_research.json`: illustrative XAUUSD M5 fixture; not a profitability claim.
- `validate.py`: schema plus cross-field semantic validator.
- `evaluator.py`: pure AST expression evaluator with available/unavailable results.
- `indicator_engine.py`: deterministic SMA, EMA, RSI, ATR, volume-SMA, MACD and Bollinger Bands calculations.
- `market_data.py`: completed-bar, market identity, timestamp, OHLC and quote validation.
- `signal_engine.py`: pure integration pipeline that emits deterministic signals from completed bars and AST rules.
- `backtest_costs.py`: explicit broker cost assumptions and conservative risk-based/fixed-lot sizing primitives.
- `execution_research.py`: broker/account/symbol/session-specific execution slippage normalization, cohort statistics and explicit assumption selection.
- `backtest_engine.py`: deterministic single-position OHLC simulator with next-bar fills, stop-first ambiguity handling, four partial exits and equity reporting.
- `validation.py`: strict chronological In-Sample / Out-of-Sample runner with pre-split indicator warm-up and trade gating.
- `docs/expression-language.md`: AST node and runtime evaluation semantics.
- `docs/indicator-engine.md`: indicator algorithms, named outputs, warm-up rules and supported scope.
- `docs/multi-output-indicators.md`: approved MACD and Bollinger Bands output contract.
- `docs/versioning.md`: compatibility and migration policy.
- `docs/signal-pipeline.md`: completed-bar data flow, signal semantics and safety boundary.
- `docs/backtest-cost-model.md`: required broker cost inputs, round-trip estimate and lot-sizing rules.
- `docs/execution-research.md`: observed fill contract, signed slippage convention, cohort separation and broker execution research protocol.
- `docs/backtest-engine.md`: execution timing, pricing, stop/target semantics, supported limits and reporting.
- `docs/oos-validation.md`: exact split-boundary, leakage prevention, independent capital and holdout research protocol.

## Architecture: JSON + AST

The outer JSON document stores identity, market configuration, indicators, risk policy, partial exits and execution preferences. Entry and exit conditions are recursive AST expressions. Visual Builder creates AST nodes directly; Code Editor must compile into the same AST. Both therefore share one evaluation engine and cannot silently diverge in meaning.

Supported AST nodes: literal, price, indicator, unary, logical, comparison and cross.

## Core invariants

1. Unknown fields are rejected in v1.
2. Indicator IDs are unique and every reference must resolve.
3. Exactly four partial-exit stages are required in v1.
4. Partial-exit percentages must total exactly 100%.
5. Partial-exit target levels must be strictly increasing and use one common unit.
6. Cross conditions use previous and current completed bars; no look-ahead.
7. Unavailable inputs never become zero or a trading signal.
8. Strategy documents and the evaluator cannot submit orders or access credentials.
9. Live execution remains behind the Trading Gateway and explicit user approval.

## Validate locally

Install development dependencies:

```bash
python -m pip install -r requirements-dev.txt
```

Run tests and validate the example:

```bash
python -m unittest discover -s tests/strategy_spec -v
python strategy-spec/validate.py strategy-spec/examples/xauusd_m5_research.json
```

## Scope note

The v1 contract validator, reference expression evaluator, indicator engine,
completed market-data validator and deterministic signal pipeline are implemented. The indicator engine supports SMA, EMA, RSI, ATR, volume SMA, MACD and Bollinger
Bands. The initial backtesting cost model and single-position OHLC simulator are implemented on the feature branch. Session-filter evaluation, historical-data ingestion and automated MT5 execution-observation capture remain separate work. Broker Execution Research currently analyzes supplied observations; it does not collect broker data automatically or impose a universal slippage assumption. Chronological In-Sample / Out-of-Sample orchestration is implemented, but no real one-year market dataset has yet been evaluated. Backtest results are only as credible as the supplied historical data and broker cost assumptions. The evaluator consumes indicator snapshots and does
not calculate indicators itself. The signal pipeline connects the three engines
without introducing order execution or broker access.

## Rava News Intelligence (RNI) — separate data domain

RNI defines canonical, revision-aware news and economic-calendar records. It
is deliberately separate from the OHLCV market-data and strategy/signal
contracts; news records do not extend or mutate completed-bar inputs.

- `contracts/news-source.schema.json`: provider/source identity, documented
  access method, supported coverage metadata and explicit rights classification.
- `contracts/news-article.schema.json`: article identity and revision lineage,
  source content hash, distinct publication/provider-update/first-seen/
  available/ingested timestamps, timestamp provenance and rights.
- `contracts/economic-calendar-event.schema.json`: event identity and revision
  lineage, scheduled/released/first-seen/available/ingested timestamps,
  timestamp provenance, and precision-preserving decimal values with units.
- `news-intelligence/news_contracts.py`: strict Python structural and semantic
  validation, including timestamp-offset consistency, URL validation,
  revision-lineage rules and fail-closed collection/storage checks.
- `news-intelligence/provider_capabilities.py`: evidence-based provider
  capability evaluator. Unknown, unverified or missing permissions never
  grant access.

All three JSON Schemas use Draft 2020-12 and reject unknown fields. Python
validators additionally enforce cross-field invariants that JSON Schema alone
cannot reliably express. Provider rights are evaluated independently for
collection, storage, translation, display and redistribution.

**Provider gate:** no provider is currently approved for production ingestion
or user-facing distribution. Do not scrape, ingest, retain, translate, or
redistribute third-party content until the applicable provider terms and
written permissions have been reviewed and the capability gate explicitly
allows the intended operation. The initial RNI scope is read-only and has no
Trading Gateway or order-execution access.

RNI validation is covered by
`tests/strategy_spec/test_news_intelligence_contracts.py` and
`tests/strategy_spec/test_news_provider_capability_matrix.py`.
