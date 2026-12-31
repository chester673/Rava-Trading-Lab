from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from scripts.release.canonical_json import (  # noqa: E402
    canonicalize,
    canonicalize_json_bytes,
    parse_json_bytes,
    sha256_hex,
)


def test_canonical_json_is_independent_of_object_key_order() -> None:
    left = parse_json_bytes(b'{"b":2,"a":1}')
    right = parse_json_bytes(b'{"a":1,"b":2}')
    assert canonicalize(left) == canonicalize(right)
    assert sha256_hex(canonicalize(left)) == sha256_hex(canonicalize(right))


def test_canonical_json_preserves_array_order() -> None:
    assert canonicalize([1, 2]) != canonicalize([2, 1])


@pytest.mark.parametrize(
    "payload",
    [
        b'{"a":1,"a":2}',
        b'{"a":NaN}',
        b'{"a":Infinity}',
        b'{"a":-Infinity}',
        b'\xef\xbb\xbf{"a":1}',
        b'{"a":',
        b'{"a":"\xff"}',
    ],
)
def test_strict_parser_rejects_ambiguous_or_invalid_json(payload: bytes) -> None:
    with pytest.raises(ValueError):
        parse_json_bytes(payload)


def test_strict_parser_enforces_input_size_limit() -> None:
    with pytest.raises(ValueError, match="size limit"):
        parse_json_bytes(b'{"value":"long"}', max_bytes=4)


def test_canonicalize_json_bytes_canonicalizes_parsed_input() -> None:
    assert canonicalize_json_bytes(b'{ "z": 0, "a": true }') == b'{"a":true,"z":0}'


def test_canonicalizer_rejects_non_string_object_keys() -> None:
    with pytest.raises(ValueError):
        canonicalize({1: "not-json"})
