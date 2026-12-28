"""Canonical broker-independent instrument identity contracts."""
from dataclasses import dataclass
from typing import Any, Mapping


@dataclass(frozen=True)
class InstrumentIdentity:
    instrument_id: str
    asset_class: str
    canonical_code: str
    metadata: Mapping[str, Any]
    valid_from: str
    valid_to: str | None = None


@dataclass(frozen=True)
class InstrumentAlias:
    provider_or_broker: str
    external_symbol: str
    instrument_id: str
    valid_from: str
    valid_to: str | None = None


class InstrumentMaster:
    def __init__(self, identities, aliases=()):
        self.identities = tuple(identities)
        self.aliases = tuple(aliases)

    def resolve_alias(self, provider_or_broker, external_symbol, as_of):
        return None
