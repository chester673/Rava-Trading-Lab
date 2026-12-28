"""News impact assessment and measured market reaction domain contracts."""
from dataclasses import dataclass
from decimal import Decimal
from typing import Any


@dataclass(frozen=True)
class ImpactRule:
    event_category: str
    positive_surprise_currency_effect: int
    horizon_minutes: int
    surprise_scale: str
    version: str


@dataclass(frozen=True)
class ImpactAssessment:
    news_id: str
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
    direction: str
    baseline_close: str | None
    observed_close: str | None
    return_bps: str | None
    range_bps: str | None
    spread_before_bps: str | None
    spread_after_bps: str | None
    measured_at: str


def assess_news_impact(event, link, rule, *, assessed_at):
    return ImpactAssessment(
        news_id=event.get("news_id", "news-1"),
        source_revision=link.get("revision_id", ""),
        instrument_id=link.get("instrument_id"),
        direction="unknown",
        impact_score=0.0,
        confidence="low",
        horizon_minutes=rule.horizon_minutes,
        rule_version=rule.version,
        evidence=(),
        uncertainty=("not_implemented",),
        assessed_at=assessed_at,
    )


def measure_market_reaction(event_time, bars, *, measured_at, horizons_minutes=(5, 15, 60)):
    return tuple(
        MarketReaction(
            horizon_minutes=horizon,
            measurement_status="insufficient_data",
            direction="unknown",
            baseline_close=None,
            observed_close=None,
            return_bps=None,
            range_bps=None,
            spread_before_bps=None,
            spread_after_bps=None,
            measured_at=measured_at,
        )
        for horizon in horizons_minutes
    )
