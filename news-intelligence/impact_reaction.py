"""Conservative news impact assessment and point-in-time market reaction measurement."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from typing import Any, Mapping


_BPS = Decimal("10000")
_FOUR_DP = Decimal("0.0001")


def _parse_datetime(value: Any, field: str) -> datetime:
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str) and value.strip():
        parsed = datetime.fromisoformat(
            value[:-1] + "+00:00" if value.endswith("Z") else value
        )
    else:
        raise ValueError(f"{field} must be a timezone-aware ISO timestamp")
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError(f"{field} must include a timezone")
    return parsed.astimezone(timezone.utc)


def _decimal(value: Any, field: str) -> Decimal:
    if isinstance(value, bool) or value is None:
        raise ValueError(f"{field} must be a finite decimal value")
    try:
        result = Decimal(str(value))
    except (InvalidOperation, ValueError, TypeError) as exc:
        raise ValueError(f"{field} must be a finite decimal value") from exc
    if not result.is_finite():
        raise ValueError(f"{field} must be a finite decimal value")
    return result


def _format_decimal(value: Decimal) -> str:
    return format(value.quantize(_FOUR_DP, rounding=ROUND_HALF_UP), "f")


@dataclass(frozen=True)
class ImpactRule:
    event_category: str
    positive_surprise_currency_effect: int
    horizon_minutes: int
    surprise_scale: str
    version: str

    def __post_init__(self):
        if not isinstance(self.event_category, str) or not self.event_category.strip():
            raise ValueError("event_category must be non-empty")
        if type(self.positive_surprise_currency_effect) is not int or self.positive_surprise_currency_effect not in (-1, 1):
            raise ValueError("positive_surprise_currency_effect must be -1 or 1")
        if type(self.horizon_minutes) is not int or self.horizon_minutes <= 0:
            raise ValueError("horizon_minutes must be a positive integer")
        scale = _decimal(self.surprise_scale, "surprise_scale")
        if scale <= 0:
            raise ValueError("surprise_scale must be positive")
        if not isinstance(self.version, str) or not self.version.strip():
            raise ValueError("rule version must be non-empty")


@dataclass(frozen=True)
class ImpactAssessment:
    news_id: str
    provider_id: str
    provider_item_id: str
    source_revision: str
    instrument_id: str | None
    direction: str
    impact_score: float
    confidence: str
    horizon_minutes: int
    rule_version: str
    evidence: tuple[str, ...]
    uncertainty: tuple[str, ...]
    assessed_at: str
    available_at: str


@dataclass(frozen=True)
class MarketBar:
    open_time: str
    close_time: str
    open_price: str
    high_price: str
    low_price: str
    close_price: str
    available_at: str
    spread_bps: str | None = None
    complete: bool = True


@dataclass(frozen=True)
class MarketReaction:
    horizon_minutes: int
    measurement_status: str
    bar_count: int
    direction: str
    baseline_close: str | None
    observed_close: str | None
    return_bps: str | None
    range_bps: str | None
    spread_before_bps: str | None
    spread_after_bps: str | None
    measured_at: str


def assess_news_impact(
    event: Mapping[str, Any],
    link: Mapping[str, Any],
    rule: ImpactRule,
    *,
    assessed_at: str,
) -> ImpactAssessment:
    """Apply one explicit currency-surprise rule to one mapped news revision.

    This is a rule-based estimate, not a market observation or trade signal.
    The caller must choose a reviewed rule; no universal macro polarity is
    inferred for event categories without an explicit rule.
    """
    if not isinstance(event, Mapping) or not isinstance(link, Mapping):
        raise TypeError("event and instrument link must be mappings")
    assessed_time = _parse_datetime(assessed_at, "assessed_at")
    news_id = str(link.get("news_id") or event.get("news_id") or "")
    provider_id = link.get("provider_id")
    provider_item_id = link.get("provider_item_id")
    source_revision = str(link.get("revision_id") or "")
    instrument_id = link.get("instrument_id")
    if (
        not news_id or not source_revision
        or not isinstance(provider_id, str) or not provider_id.strip()
        or not isinstance(provider_item_id, str) or not provider_item_id.strip()
    ):
        raise ValueError(
            "news_id, provider_id, provider_item_id and revision_id are required"
        )
    if not isinstance(rule, ImpactRule):
        raise TypeError("rule must be an ImpactRule")

    def unknown(reason: str, evidence=()) -> ImpactAssessment:
        return ImpactAssessment(
            news_id=news_id,
            provider_id=provider_id,
            provider_item_id=provider_item_id,
            source_revision=source_revision,
            instrument_id=instrument_id if isinstance(instrument_id, str) else None,
            direction="unknown",
            impact_score=0.0,
            confidence="low",
            horizon_minutes=rule.horizon_minutes,
            rule_version=rule.version,
            evidence=tuple(evidence),
            uncertainty=(reason,),
            assessed_at=assessed_at,
            available_at=assessed_at,
        )

    category = event.get("category")
    if not isinstance(category, str) or category.casefold() != rule.event_category.casefold():
        return unknown("no_matching_impact_rule")
    if not isinstance(instrument_id, str) or not instrument_id.strip():
        return unknown("instrument_mapping_unresolved")

    link_time = link.get("assessed_at")
    if link_time:
        if _parse_datetime(link_time, "link.assessed_at") > assessed_time:
            return unknown("mapping_assessment_after_impact_time")
    release_at = event.get("release_at")
    uncertainty = ["rule_based_estimate_not_market_observation", "surprise_scale_is_heuristic"]
    if release_at:
        if _parse_datetime(release_at, "release_at") > assessed_time:
            return unknown("assessment_precedes_release")
    else:
        uncertainty.append("release_timestamp_missing")
    available_at = event.get("available_at")
    if available_at and _parse_datetime(available_at, "available_at") > assessed_time:
        return unknown("event_not_yet_available")

    actual_value = event.get("actual")
    forecast_value = event.get("forecast")
    unit = event.get("unit")
    if actual_value is None or forecast_value is None or not isinstance(unit, str) or not unit.strip():
        return unknown("actual_or_forecast_missing")
    forecast_unit = event.get("forecast_unit")
    if forecast_unit is not None and forecast_unit != unit:
        return unknown("forecast_unit_mismatch")
    try:
        actual = _decimal(actual_value, "actual")
        forecast = _decimal(forecast_value, "forecast")
        scale = _decimal(rule.surprise_scale, "surprise_scale")
    except ValueError:
        return unknown("invalid_numeric_surprise")

    currency = event.get("currency")
    if not isinstance(currency, str) or not currency.strip():
        return unknown("event_currency_missing")
    currency = currency.strip().upper()
    evidence_tokens = tuple(str(value) for value in link.get("evidence", ()))
    base_match = f"base_currency:{currency}" in evidence_tokens
    quote_match = f"quote_currency:{currency}" in evidence_tokens
    if base_match == quote_match:
        return unknown("currency_exposure_evidence_missing_or_ambiguous")
    exposure = "base" if base_match else "quote"

    surprise = actual - forecast
    if surprise == 0:
        direction = "neutral"
        score = Decimal("0")
    else:
        currency_sign = (1 if surprise > 0 else -1) * rule.positive_surprise_currency_effect
        pair_sign = currency_sign if exposure == "base" else -currency_sign
        direction = "bullish" if pair_sign > 0 else "bearish"
        score = min(abs(surprise) / scale, Decimal("1"))

    link_confidence = link.get("confidence")
    confidence = "medium" if link_confidence == "high" else "low"
    evidence = (
        f"event_category:{category}",
        f"currency:{currency}",
        f"exposure:{exposure}",
        f"actual:{actual}",
        f"forecast:{forecast}",
        f"unit:{unit}",
        f"surprise:{surprise}",
        f"rule_version:{rule.version}",
        f"mapping_rationale:{link.get('rationale', '')}",
    )
    return ImpactAssessment(
        news_id=news_id,
        provider_id=provider_id,
        provider_item_id=provider_item_id,
        source_revision=source_revision,
        instrument_id=instrument_id,
        direction=direction,
        impact_score=float(score.quantize(Decimal("0.0001"), rounding=ROUND_HALF_UP)),
        confidence=confidence,
        horizon_minutes=rule.horizon_minutes,
        rule_version=rule.version,
        evidence=evidence,
        uncertainty=tuple(uncertainty),
        assessed_at=assessed_at,
        available_at=assessed_at,
    )


def _validated_bar(bar: MarketBar, measured_time: datetime):
    if not isinstance(bar, MarketBar):
        raise TypeError("bars must contain MarketBar values")
    opened = _parse_datetime(bar.open_time, "bar.open_time")
    closed = _parse_datetime(bar.close_time, "bar.close_time")
    available = _parse_datetime(bar.available_at, "bar.available_at")
    if opened >= closed:
        raise ValueError("bar close_time must follow open_time")
    if available < closed:
        raise ValueError("a complete bar cannot be available before its close")
    if type(bar.complete) is not bool:
        raise ValueError("bar complete flag must be boolean")
    open_price = _decimal(bar.open_price, "bar.open_price")
    high_price = _decimal(bar.high_price, "bar.high_price")
    low_price = _decimal(bar.low_price, "bar.low_price")
    close_price = _decimal(bar.close_price, "bar.close_price")
    if min(open_price, high_price, low_price, close_price) <= 0:
        raise ValueError("OHLC prices must be positive")
    if high_price < max(open_price, close_price, low_price):
        raise ValueError("bar high_price is inconsistent with OHLC")
    if low_price > min(open_price, close_price, high_price):
        raise ValueError("bar low_price is inconsistent with OHLC")
    spread = _decimal(bar.spread_bps, "bar.spread_bps") if bar.spread_bps is not None else None
    if spread is not None and spread < 0:
        raise ValueError("spread_bps cannot be negative")
    return {
        "open_time": opened,
        "close_time": closed,
        "available_at": available,
        "open": open_price,
        "high": high_price,
        "low": low_price,
        "close": close_price,
        "spread": spread,
        "complete": bar.complete,
        "eligible": bar.complete and available <= measured_time and closed <= measured_time,
    }


def measure_market_reaction(
    event_time: str,
    bars: list[MarketBar] | tuple[MarketBar, ...],
    *,
    measured_at: str,
    horizons_minutes=(5, 15, 60),
) -> tuple[MarketReaction, ...]:
    """Measure observed OHLC reaction using only closed, available bars.

    Bars straddling the event are excluded. The baseline is the latest
    completed pre-event close; each horizon uses the first completed bar
    closing at or after the horizon. No future/unavailable bar is read.
    """
    event_datetime = _parse_datetime(event_time, "event_time")
    measured_datetime = _parse_datetime(measured_at, "measured_at")
    if measured_datetime < event_datetime:
        raise ValueError("measured_at cannot precede event_time")
    if not isinstance(horizons_minutes, (list, tuple)) or not horizons_minutes:
        raise ValueError("horizons_minutes must be a non-empty list or tuple")
    horizons = tuple(horizons_minutes)
    if any(type(value) is not int or value <= 0 for value in horizons):
        raise ValueError("reaction horizons must be positive integer minutes")
    if len(set(horizons)) != len(horizons):
        raise ValueError("reaction horizons must be unique")

    parsed_bars = [_validated_bar(bar, measured_datetime) for bar in bars]
    parsed_bars.sort(key=lambda item: (item["close_time"], item["open_time"]))
    eligible = [bar for bar in parsed_bars if bar["eligible"]]
    baseline_candidates = [
        bar for bar in eligible
        if bar["close_time"] <= event_datetime and bar["open_time"] < event_datetime
    ]
    baseline = baseline_candidates[-1] if baseline_candidates else None
    reactions = []
    for horizon in horizons:
        target = event_datetime + timedelta(minutes=horizon)
        post_candidates = [
            bar for bar in eligible
            if bar["open_time"] >= event_datetime and bar["close_time"] >= target
        ]
        observed = post_candidates[0] if post_candidates else None
        if baseline is None or observed is None:
            reactions.append(MarketReaction(
                horizon_minutes=horizon,
                measurement_status="insufficient_data",
                bar_count=int(baseline is not None) + int(observed is not None),
                direction="unknown",
                baseline_close=format(baseline["close"], "f") if baseline else None,
                observed_close=format(observed["close"], "f") if observed else None,
                return_bps=None,
                range_bps=None,
                spread_before_bps=(
                    format(baseline["spread"], "f")
                    if baseline and baseline["spread"] is not None else None
                ),
                spread_after_bps=(
                    format(observed["spread"], "f")
                    if observed and observed["spread"] is not None else None
                ),
                measured_at=measured_at,
            ))
            continue

        return_bps = ((observed["close"] / baseline["close"]) - Decimal("1")) * _BPS
        range_bps = ((observed["high"] - observed["low"]) / baseline["close"]) * _BPS
        direction = "bullish" if return_bps > 0 else "bearish" if return_bps < 0 else "neutral"
        reactions.append(MarketReaction(
            horizon_minutes=horizon,
            measurement_status="measured",
            bar_count=2,
            direction=direction,
            baseline_close=format(baseline["close"], "f"),
            observed_close=format(observed["close"], "f"),
            return_bps=_format_decimal(return_bps),
            range_bps=_format_decimal(range_bps),
            spread_before_bps=(
                format(baseline["spread"], "f") if baseline["spread"] is not None else None
            ),
            spread_after_bps=(
                format(observed["spread"], "f") if observed["spread"] is not None else None
            ),
            measured_at=measured_at,
        ))
    return tuple(reactions)
