# News Impact and Observed Market Reaction

## Two separate records

RNI keeps a rule-based impact assessment separate from measured market reaction.
Both persisted derivative contracts carry the canonical source identity
(`provider_id`, `provider_item_id`, `source_revision`) in addition to the
human-facing `news_id`. The relational records use the same provider/item/
revision tuple as their foreign key to the immutable source revision.

An impact assessment records both `assessed_at` and `available_at`; its
availability cannot precede its assessment. The current deterministic
assessment implementation marks the result available at its assessment time.
A market reaction retains `event_time`, `measured_at`, `available_at`,
market-data source and market-data version so a later consumer can distinguish
when the event occurred, when it was measured, and when the result became
available. Missing or ambiguous source identity must fail closed rather than
fall back to `news_id` alone.
An impact assessment is a hypothesis derived from an explicitly versioned rule
and source evidence. A market reaction is an observation calculated from
market bars actually available after the event. Neither record is an order
instruction or a causal claim.

## Impact rules

No universal macro-event polarity is assumed. The caller must provide a
reviewed ImpactRule for the exact event category. The initial rule contract
defines how a positive surprise affects the currency itself, the measurement
horizon and a versioned surprise scale.

For FX pairs, the currency's exposure matters:
- a positive USD surprise can point in one direction when USD is the base;
- the same surprise points in the opposite direction when USD is the quote.

The first implementation deliberately supports this explicit currency
exposure case only. If actual/forecast values, units, mapping evidence, or a
matching rule are missing, the assessment is unknown. A rule-based score is
a normalized heuristic, not a probability or calibrated expected return.
Confidence is capped below high because no empirical calibration is included.

## Point-in-time observed reaction

The reaction calculator:
- requires timezone-aware event and measurement timestamps;
- uses the latest complete, available pre-event close as baseline;
- excludes any bar that straddles the event;
- selects the first complete post-event bar closing at or after each horizon;
- excludes bars not yet available at measurement time;
- reports return and high-low range in basis points;
- reports pre/post spread when supplied.

No future or incomplete bar can contribute. If a valid baseline or horizon bar
is unavailable, the result is explicitly insufficient_data. Slippage is not
inferred from OHLCV; it must come from separately measured execution records.

## Interpretation and limitations

- An observed price move after a news event is temporal association, not proof
  that the event caused the move.
- The initial impact rules are explicit fixtures/contracts, not a complete
  economic model for every event category or asset class.
- Surprise scales and horizons require empirical calibration per event class,
  instrument and market session.
- Spread is reported only when present in source bars; no spread is fabricated.
- No market-data provider or historical data license is selected by this task.
- Impact assessments and reactions are immutable snapshots. A changed rule,
  source revision, market-data version or measurement time creates a new record.
- RNI remains read-only and has no strategy authorization or order access.

Impact rules use the strict contract in
`contracts/news-impact-rule.schema.json`. The current rule type expresses
only the sign of a currency surprise, its event category, horizon and
normalization scale. Production rule values still require independent review
and empirical calibration before they can be enabled.
