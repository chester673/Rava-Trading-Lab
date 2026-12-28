# Cross-Asset Instrument Identity and Relevance

## Canonical identity

RNI uses a broker-independent instrument ID as the stable identity. Canonical
codes and asset classes are stored separately from provider/broker symbols.
External aliases are scoped to the provider or broker and carry effective
start/end dates. A symbol change therefore does not create a new canonical
instrument, and historical mapping does not use a present-day alias outside
its valid interval.

Supported asset-class values are FX, precious metals, industrial metals,
energy, equity indices, individual equities, crypto and other. The master only
covers identities actually loaded into the supplied snapshot; this module does
not claim universal market coverage.

## Deterministic relevance evidence

The first mapper uses explicit, reviewable rules:
- Currency exposure links a macro/currency event to FX pairs containing that
  currency, with separate base- and quote-currency scores.
- Commodity labels link only to instruments whose reviewed metadata carries
  the same commodity identity.
- Issuer names/codes and aliases link to individual equities.
- Sector and country exposure provide lower-scored contextual links.
- Crypto asset codes link only to matching crypto instruments.
- Provider/broker symbols resolve only through an exact, active alias.

Each result records the exact news ID and revision, score, confidence,
rationale, evidence, method version and assessment timestamp. Multiple
instruments may be linked to one news revision.

## Ambiguity and coverage

Overlapping aliases are treated as ambiguous. The mapper emits an unresolved
low-confidence record rather than guessing an instrument. Missing or
unsupported coverage is also explicit; a missing match is not interpreted as
proof that an event has no market relevance.

Scores are deterministic relevance heuristics, not probabilities, causal
claims, directional forecasts or trade instructions. They do not authorize
strategy changes or order execution.

## Initial data-source limitation

No canonical instrument-universe vendor or broker synchronization source has
been selected. Current tests use a small synthetic fixture master. Production
master population, corporate actions, contract specifications, expiries,
rollovers, symbol changes and coverage SLAs remain separate release gates.
Do not claim all broker-listed instruments are supported until those feeds and
their effective-dated records are validated.

Alias resolution also requires a source publication or event timestamp. If
that effective time is missing, the mapper emits an unresolved
missing_alias_effective_timestamp result; it never substitutes the current
assessment time for a historical alias lookup.
