from __future__ import annotations

import hashlib

import pytest

from reproducibility_manifest import (
    CANONICALIZATION_VERSION,
    ManifestCanonicalizationError,
    canonical_json_bytes,
    canonical_sha256,
    sha256_digest,
)


def test_jcs_sorts_object_keys_and_removes_formatting_variance():
    left = {"z": 3, "a": {"y": True, "x": None}}
    right = {"a": {"x": None, "y": True}, "z": 3}

    assert canonical_json_bytes(left) == b'{"a":{"x":null,"y":true},"z":3}'
    assert canonical_json_bytes(left) == canonical_json_bytes(right)
    assert canonical_sha256(left) == canonical_sha256(right)


def test_jcs_preserves_array_order():
    assert canonical_json_bytes({"bars": [1, 2, 3]}) != canonical_json_bytes(
        {"bars": [3, 2, 1]}
    )


def test_jcs_uses_ecmascript_number_serialization():
    assert canonical_json_bytes({"positive": 4.5, "negative_zero": -0.0}) == (
        b'{"negative_zero":0,"positive":4.5}'
    )


@pytest.mark.parametrize("value", [float("nan"), float("inf"), float("-inf")])
def test_non_finite_numbers_are_rejected(value):
    with pytest.raises(ManifestCanonicalizationError, match="non-finite"):
        canonical_json_bytes({"price": value})


def test_non_string_object_keys_are_rejected():
    with pytest.raises(ManifestCanonicalizationError, match="non-string"):
        canonical_json_bytes({1: "not a JSON object key"})


def test_integers_outside_jcs_exact_range_are_rejected():
    with pytest.raises(ManifestCanonicalizationError, match="exact JSON number range"):
        canonical_json_bytes({"unsafe_integer": 2**53})


def test_python_only_values_are_rejected():
    with pytest.raises(ManifestCanonicalizationError, match="unsupported JSON value"):
        canonical_json_bytes({"timestamp": object()})


def test_unknown_canonicalization_version_fails_closed():
    with pytest.raises(ManifestCanonicalizationError, match="unsupported"):
        canonical_json_bytes({}, version="unversioned")


def test_raw_and_canonical_digests_have_distinct_semantics():
    raw_a = b'{"a":1,"b":2}'
    raw_b = b'{ "b": 2, "a": 1 }'
    parsed_a = {"a": 1, "b": 2}
    parsed_b = {"b": 2, "a": 1}

    assert sha256_digest(raw_a) == hashlib.sha256(raw_a).hexdigest()
    assert sha256_digest(raw_a) != sha256_digest(raw_b)
    assert canonical_sha256(parsed_a) == canonical_sha256(parsed_b)


def test_sha256_requires_exact_bytes():
    with pytest.raises(TypeError, match="must be bytes"):
        sha256_digest("not bytes")  # type: ignore[arg-type]


def test_canonicalization_version_is_explicit_and_stable():
    assert CANONICALIZATION_VERSION == "rfc8785-jcs-v1"
    assert canonical_json_bytes({"x": 1}, version=CANONICALIZATION_VERSION) == b'{"x":1}'
