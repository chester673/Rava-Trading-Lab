"""Immutable, versioned financial terminology for Persian translation."""
from dataclasses import dataclass
from types import MappingProxyType
from typing import Mapping


@dataclass(frozen=True)
class Glossary:
    version: str
    terms: Mapping[str, str]

    def __post_init__(self):
        if not isinstance(self.version, str) or not self.version.strip():
            raise ValueError("glossary version must be a non-empty string")
        if not isinstance(self.terms, Mapping):
            raise TypeError("glossary terms must be a mapping")
        normalized = {}
        for source, target in self.terms.items():
            if (
                not isinstance(source, str) or not source.strip()
                or not isinstance(target, str) or not target.strip()
            ):
                raise ValueError("glossary terms must contain non-empty strings")
            normalized[source] = target
        object.__setattr__(self, "terms", MappingProxyType(normalized))

    def translation_for(self, source_term: str) -> str | None:
        return self.terms.get(source_term)

    def protected_translations(self, source_text: str) -> dict[str, str]:
        source_folded = source_text.casefold()
        return {
            source: target
            for source, target in self.terms.items()
            if source.casefold() in source_folded
        }
