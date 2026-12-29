"""Canonical JSON and digest primitives for backtest provenance manifests.

The module deliberately has no filesystem, database, API, or engine dependencies.
"""
from __future__ import annotations

import hashlib
import math
from collections.abc import Mapping, Sequence
from typing import Any

import rfc8785

CANONICALIZATION_VERSION = "rfc8785-jcs-v1"


class ManifestCanonicalizationError(ValueError):
    """Raised when a value cannot be represented by the manifest JCS contract."""


def _validate_json_value(value: Any, path: str = "$") -> None:
    """Reject non-JSON values before handing them to the JCS implementation."""
    if value is None or isinstance(value, (str, bool)):
        return
    if isinstance(value, int):
        # JCS represents numbers as IEEE-754 binary64 values. Restrict integers
        # to the interoperable exact-integer range instead of allowing rounding.
        if abs(value) > (2**53 - 1):
            raise ManifestCanonicalizationError(
                f"{path} contains an integer outside the exact JSON number range"
            )
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ManifestCanonicalizationError(f"{path} contains a non-finite number")
        return
    if isinstance(value, Mapping):
        for key, item in value.items():
            if not isinstance(key, str):
                raise ManifestCanonicalizationError(
                    f"{path} contains a non-string object key"
                )
            _validate_json_value(item, f"{path}.{key}")
        return
    if isinstance(value, list):
        for index, item in enumerate(value):
            _validate_json_value(item, f"{path}[{index}]")
        return
    raise ManifestCanonicalizationError(
        f"{path} contains unsupported JSON value type: {type(value).__name__}"
    )


def canonical_json_bytes(
    value: Any, *, version: str = CANONICALIZATION_VERSION
) -> bytes:
    """Serialize JSON-compatible data using the versioned RFC 8785 JCS contract."""
    if version != CANONICALIZATION_VERSION:
        raise ManifestCanonicalizationError(
            f"unsupported canonicalization version: {version}"
        )
    _validate_json_value(value)
    try:
        return rfc8785.dumps(value)
    except (rfc8785.CanonicalizationError, OverflowError, TypeError, ValueError) as exc:
        raise ManifestCanonicalizationError(
            f"value cannot be canonicalized with {version}"
        ) from exc


def sha256_digest(data: bytes) -> str:
    """Return the lowercase hexadecimal SHA-256 digest of exact bytes."""
    if not isinstance(data, bytes):
        raise TypeError("data must be bytes")
    return hashlib.sha256(data).hexdigest()


def canonical_sha256(
    value: Any, *, version: str = CANONICALIZATION_VERSION
) -> str:
    """Return the SHA-256 digest of a value's canonical JSON representation."""
    return sha256_digest(canonical_json_bytes(value, version=version))
