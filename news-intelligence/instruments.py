"""Canonical broker-independent instrument identities and effective-dated aliases."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import date, datetime
from types import MappingProxyType
from typing import Any, Mapping


ASSET_CLASSES = frozenset({
    "fx", "precious_metal", "industrial_metal", "energy",
    "equity_index", "equity", "crypto", "other",
})


def _as_date(value: str | date) -> date:
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    if not isinstance(value, str) or not value.strip():
        raise ValueError("effective date must be an ISO date")
    try:
        return date.fromisoformat(value[:10])
    except ValueError as exc:
        raise ValueError("effective date must be an ISO date") from exc


@dataclass(frozen=True)
class InstrumentIdentity:
    instrument_id: str
    asset_class: str
    canonical_code: str
    metadata: Mapping[str, Any]
    valid_from: str
    valid_to: str | None = None

    def __post_init__(self):
        if not isinstance(self.instrument_id, str) or not self.instrument_id.strip():
            raise ValueError("instrument_id must be a non-empty stable identifier")
        if self.asset_class not in ASSET_CLASSES:
            raise ValueError(f"unsupported asset_class: {self.asset_class!r}")
        if not isinstance(self.canonical_code, str) or not self.canonical_code.strip():
            raise ValueError("canonical_code must be a non-empty string")
        if not isinstance(self.metadata, Mapping):
            raise TypeError("instrument metadata must be a mapping")
        start = _as_date(self.valid_from)
        end = _as_date(self.valid_to) if self.valid_to is not None else None
        if end is not None and end < start:
            raise ValueError("valid_to cannot precede valid_from")
        object.__setattr__(self, "canonical_code", self.canonical_code.strip().upper())
        object.__setattr__(self, "metadata", MappingProxyType(dict(self.metadata)))

    def is_active(self, as_of: str | date) -> bool:
        value = _as_date(as_of)
        start = _as_date(self.valid_from)
        end = _as_date(self.valid_to) if self.valid_to is not None else None
        return start <= value and (end is None or value <= end)


@dataclass(frozen=True)
class InstrumentAlias:
    provider_or_broker: str
    external_symbol: str
    instrument_id: str
    valid_from: str
    valid_to: str | None = None

    def __post_init__(self):
        for name in ("provider_or_broker", "external_symbol", "instrument_id"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} must be a non-empty string")
        start = _as_date(self.valid_from)
        end = _as_date(self.valid_to) if self.valid_to is not None else None
        if end is not None and end < start:
            raise ValueError("alias valid_to cannot precede valid_from")
        object.__setattr__(self, "external_symbol", self.external_symbol.strip())

    def is_active(self, as_of: str | date) -> bool:
        value = _as_date(as_of)
        start = _as_date(self.valid_from)
        end = _as_date(self.valid_to) if self.valid_to is not None else None
        return start <= value and (end is None or value <= end)


class InstrumentMaster:
    """Immutable identity/alias snapshot; ambiguous aliases resolve to no match."""

    def __init__(
        self,
        identities: tuple[InstrumentIdentity, ...] | list[InstrumentIdentity],
        aliases: tuple[InstrumentAlias, ...] | list[InstrumentAlias] = (),
    ):
        identities = tuple(identities)
        aliases = tuple(aliases)
        by_id = {}
        for identity in identities:
            if not isinstance(identity, InstrumentIdentity):
                raise TypeError("identities must contain InstrumentIdentity values")
            if identity.instrument_id in by_id:
                raise ValueError(f"duplicate instrument_id: {identity.instrument_id}")
            by_id[identity.instrument_id] = identity
        for alias in aliases:
            if not isinstance(alias, InstrumentAlias):
                raise TypeError("aliases must contain InstrumentAlias values")
            if alias.instrument_id not in by_id:
                raise ValueError(f"alias references unknown instrument: {alias.instrument_id}")
        self.identities = identities
        self.aliases = aliases
        self._by_id = MappingProxyType(by_id)

    def get(self, instrument_id: str) -> InstrumentIdentity | None:
        return self._by_id.get(instrument_id)

    def resolve_alias(
        self, provider_or_broker: str, external_symbol: str, as_of: str | date
    ) -> str | None:
        """Resolve only one exact, active alias; never guess across collisions."""
        if not isinstance(provider_or_broker, str) or not isinstance(external_symbol, str):
            return None
        matches = [
            alias for alias in self.aliases
            if alias.provider_or_broker == provider_or_broker
            and alias.external_symbol == external_symbol
            and alias.is_active(as_of)
            and self._by_id[alias.instrument_id].is_active(as_of)
        ]
        if len(matches) != 1:
            return None
        return matches[0].instrument_id

    def active_alias_candidates(
        self, provider_or_broker: str, external_symbol: str, as_of: str | date
    ) -> tuple[InstrumentAlias, ...]:
        return tuple(
            alias for alias in self.aliases
            if alias.provider_or_broker == provider_or_broker
            and alias.external_symbol == external_symbol
            and alias.is_active(as_of)
            and self._by_id[alias.instrument_id].is_active(as_of)
        )
