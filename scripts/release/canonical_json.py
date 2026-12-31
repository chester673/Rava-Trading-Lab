"""Strict JSON parsing and RFC 8785 canonicalization for release security data."""
from __future__ import annotations

import hashlib
import json
from typing import Any

import rfc8785

DEFAULT_MAX_BYTES = 1_048_576


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON object key: {key!r}")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise ValueError(f"non-finite JSON number is forbidden: {value}")


def parse_json_bytes(data: bytes, *, max_bytes: int = DEFAULT_MAX_BYTES) -> Any:
    """Parse bounded UTF-8 JSON, rejecting BOMs, duplicate keys and non-finite numbers."""
    if not isinstance(data, bytes):
        raise TypeError("JSON input must be bytes")
    if len(data) > max_bytes:
        raise ValueError("JSON input exceeds the configured size limit")
    if data.startswith(b"\xef\xbb\xbf"):
        raise ValueError("UTF-8 BOM is forbidden")
    try:
        text = data.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ValueError("JSON input is not valid UTF-8") from exc
    try:
        return json.loads(
            text,
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
        )
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ValueError("JSON input is malformed or too deeply nested") from exc


def canonicalize(value: Any) -> bytes:
    """Return RFC 8785 JCS bytes; reject values the standard cannot represent."""
    try:
        result = rfc8785.dumps(value)
    except (TypeError, ValueError, OverflowError, RecursionError) as exc:
        raise ValueError("value cannot be represented as RFC 8785 canonical JSON") from exc
    if not isinstance(result, bytes):
        raise TypeError("RFC 8785 implementation returned a non-byte result")
    return result


def canonicalize_json_bytes(data: bytes, *, max_bytes: int = DEFAULT_MAX_BYTES) -> bytes:
    return canonicalize(parse_json_bytes(data, max_bytes=max_bytes))


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_sha256(value: Any) -> str:
    return sha256_hex(canonicalize(value))
