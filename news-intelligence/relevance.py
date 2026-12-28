"""Deterministic, explainable cross-asset news relevance mapping."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import date, datetime
from typing import Any, Mapping

from instruments import InstrumentIdentity, InstrumentMaster


METHOD_VERSION = "1.0.0"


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


def _timestamp_date(value: Any) -> date:
    if isinstance(value, datetime):
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("news mapping timestamps must be timezone-aware")
        return value.date()
    if not isinstance(value, str) or not value.strip():
        raise ValueError("news mapping requires an effective timestamp")
    parsed = datetime.fromisoformat(value[:-1] + "+00:00" if value.endswith("Z") else value)
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("news mapping timestamps must be timezone-aware")
    return parsed.date()


def _normalize(value: Any) -> str | None:
    if not isinstance(value, str) or not value.strip():
        return None
    return value.strip().casefold()


def map_news_to_instruments(
    record: Mapping[str, Any],
    instrument_master: InstrumentMaster,
    *,
    assessed_at: str,
) -> tuple[InstrumentLink, ...]:
    """Map one immutable news revision using explicit deterministic evidence.

    The mapper only returns instruments present in the supplied master. It
    does not imply universal asset coverage and emits an unresolved low-
    confidence link when an external symbol is ambiguous or unsupported.
    """
    if not isinstance(record, Mapping):
        raise TypeError("news record must be a mapping")
    news_id = record.get("news_id")
    revision_id = record.get("revision_id")
    if not isinstance(news_id, str) or not news_id.strip():
        raise ValueError("news_id is required")
    if not isinstance(revision_id, str) or not revision_id.strip():
        raise ValueError("revision_id is required")
    _timestamp_date(assessed_at)
    effective_value = record.get("published_at") or record.get("event_at")
    effective_date = _timestamp_date(effective_value) if effective_value else None
    candidates: dict[str, dict[str, Any]] = {}
    unresolved: list[tuple[str, str]] = []

    def add(identity: InstrumentIdentity, score: float, confidence: str, rationale: str, evidence: str):
        if effective_date is None or not identity.is_active(effective_date):
            return
        current = candidates.get(identity.instrument_id)
        if current is None:
            candidates[identity.instrument_id] = {
                "score": score,
                "confidence": confidence,
                "rationales": [rationale],
                "evidence": {evidence},
            }
            return
        current["evidence"].add(evidence)
        if rationale not in current["rationales"]:
            current["rationales"].append(rationale)
        if score > current["score"]:
            current["score"] = score
            current["confidence"] = confidence

    currency = _normalize(record.get("currency"))
    if currency:
        currency = currency.upper()
        for identity in instrument_master.identities:
            if identity.asset_class != "fx":
                continue
            base = str(identity.metadata.get("base_currency", "")).upper()
            quote = str(identity.metadata.get("quote_currency", "")).upper()
            if currency == base:
                add(identity, 0.85, "medium", "currency_base_exposure", f"base_currency:{currency}")
            if currency == quote:
                add(identity, 0.90, "medium", "currency_quote_exposure", f"quote_currency:{currency}")

    commodity = _normalize(record.get("commodity"))
    if commodity:
        for identity in instrument_master.identities:
            if _normalize(identity.metadata.get("commodity")) == commodity:
                add(identity, 0.95, "high", "commodity_exposure_match", f"commodity:{commodity}")

    entities = record.get("entities", ())
    if isinstance(entities, str):
        entities = (entities,)
    if not isinstance(entities, (list, tuple, set)):
        entities = ()
    normalized_entities = {_normalize(value) for value in entities}
    normalized_entities.discard(None)

    for identity in instrument_master.identities:
        if identity.asset_class == "equity":
            issuer_values = {
                _normalize(identity.canonical_code),
                _normalize(identity.metadata.get("issuer_name")),
            }
            aliases = identity.metadata.get("issuer_aliases", ())
            if isinstance(aliases, (list, tuple, set)):
                issuer_values.update(_normalize(value) for value in aliases)
            issuer_values.discard(None)
            matched = normalized_entities.intersection(issuer_values)
            for entity in matched:
                add(identity, 0.98, "high", "issuer_entity_match", f"issuer_entity:{entity}")

        if identity.asset_class == "crypto":
            crypto_values = {
                _normalize(identity.canonical_code),
                _normalize(identity.metadata.get("base_asset")),
            }
            crypto_values.discard(None)
            matched = normalized_entities.intersection(crypto_values)
            for entity in matched:
                add(identity, 0.97, "high", "crypto_asset_match", f"crypto_entity:{entity}")

    sector = _normalize(record.get("sector"))
    if sector:
        for identity in instrument_master.identities:
            if identity.asset_class == "equity" and _normalize(identity.metadata.get("sector")) == sector:
                add(identity, 0.65, "medium", "sector_exposure_match", f"sector:{sector}")

    country = _normalize(record.get("country"))
    if country:
        for identity in instrument_master.identities:
            if identity.asset_class in {"equity", "equity_index"} and _normalize(identity.metadata.get("country")) == country:
                add(identity, 0.55, "low", "country_exposure_match", f"country:{country}")

    provider_id = record.get("provider_id")
    alias_effective_value = record.get("published_at") or record.get("event_at")
    external_symbols = record.get("external_symbols", ())
    if isinstance(external_symbols, str):
        external_symbols = (external_symbols,)
    if isinstance(external_symbols, (list, tuple, set)):
        for symbol in external_symbols:
            if not isinstance(provider_id, str) or not provider_id.strip():
                unresolved.append(("missing_alias_provider", str(symbol)))
                continue
            if not alias_effective_value:
                unresolved.append(("missing_alias_effective_timestamp", f"{provider_id}:{symbol}"))
                continue
            alias_effective_date = _timestamp_date(alias_effective_value)
            resolved = instrument_master.resolve_alias(provider_id, str(symbol), alias_effective_date)
            if resolved is not None:
                identity = instrument_master.get(resolved)
                if identity is not None:
                    add(identity, 0.96, "high", "effective_dated_alias_match", f"alias:{provider_id}:{symbol}")
                continue
            aliases = instrument_master.active_alias_candidates(provider_id, str(symbol), alias_effective_date)
            reason = "ambiguous_external_symbol" if len(aliases) > 1 else "unmatched_external_symbol"
            unresolved.append((reason, f"{provider_id}:{symbol}"))

    links = [
        InstrumentLink(
            news_id=news_id,
            revision_id=revision_id,
            instrument_id=instrument_id,
            relevance_score=round(data["score"], 4),
            confidence=data["confidence"],
            rationale=";".join(sorted(data["rationales"])),
            evidence=tuple(sorted(data["evidence"])),
            method_version=METHOD_VERSION,
            assessed_at=assessed_at,
        )
        for instrument_id, data in candidates.items()
    ]
    links.sort(key=lambda link: (-link.relevance_score, link.instrument_id or ""))

    if unresolved:
        for reason, evidence in sorted(set(unresolved)):
            links.append(InstrumentLink(
                news_id=news_id,
                revision_id=revision_id,
                instrument_id=None,
                relevance_score=0.0,
                confidence="low",
                rationale=reason,
                evidence=(evidence,),
                method_version=METHOD_VERSION,
                assessed_at=assessed_at,
            ))

    if not links:
        reason = "unsupported_asset_class" if record.get("asset_class") else "no_supported_instrument_match"
        links.append(InstrumentLink(
            news_id=news_id,
            revision_id=revision_id,
            instrument_id=None,
            relevance_score=0.0,
            confidence="low",
            rationale=reason,
            evidence=tuple(
                [
                    f"{key}:{record[key]}"
                    for key in ("asset_class", "commodity", "currency")
                    if record.get(key) is not None
                ] or ["no_matching_exposure_evidence"]
            ),
            method_version=METHOD_VERSION,
            assessed_at=assessed_at,
        ))
    return tuple(links)
