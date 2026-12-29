"""Versioned canonical source-field contract for RNI title/body derivatives."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib

SOURCE_CONTRACT_VERSION = "rni-canonical-source-v1"


@dataclass(frozen=True)
class CanonicalSourceFields:
    """Exact immutable title/body strings and their independent UTF-8 digests."""

    title_text: str
    body_text: str
    title_sha256: str
    body_sha256: str


def _required_exact_text(value: object, field: str) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{field} must be a string")
    if not value.strip():
        raise ValueError(f"{field} must contain non-whitespace text")
    # Deliberately do not strip, normalize Unicode, or rewrite whitespace.
    return value


def canonical_source_fields(title_text: object, body_text: object) -> CanonicalSourceFields:
    """Validate exact field strings and hash each independently without mutation."""
    title = _required_exact_text(title_text, "title_text")
    body = _required_exact_text(body_text, "body_text")
    return CanonicalSourceFields(
        title_text=title,
        body_text=body,
        title_sha256=hashlib.sha256(title.encode("utf-8")).hexdigest(),
        body_sha256=hashlib.sha256(body.encode("utf-8")).hexdigest(),
    )
