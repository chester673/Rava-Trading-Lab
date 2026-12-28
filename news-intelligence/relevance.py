"""Explainable news-to-instrument relevance mapping."""
from dataclasses import dataclass


@dataclass(frozen=True)
class InstrumentLink:
    news_id: str
    revision_id: str
    instrument_id: str | None
    relevance_score: float
    confidence: str
    rationale: str
    evidence: tuple[str, ...]
    method_version: str
    assessed_at: str


def map_news_to_instruments(record, instrument_master, *, assessed_at):
    return (
        InstrumentLink(
            news_id=record.get("news_id", ""),
            revision_id=record.get("revision_id", ""),
            instrument_id=None,
            relevance_score=0.0,
            confidence="low",
            rationale="no_supported_instrument_match",
            evidence=(),
            method_version="0.0.0",
            assessed_at=assessed_at,
        ),
    )
