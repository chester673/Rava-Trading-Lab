"""Versioned financial translation glossary."""
from dataclasses import dataclass
from typing import Mapping


@dataclass(frozen=True)
class Glossary:
    version: str
    terms: Mapping[str, str]
