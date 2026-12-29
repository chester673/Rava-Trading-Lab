from __future__ import annotations

import json
from pathlib import Path

import jsonschema
import pytest

from reproducibility_manifest import build_manifest, finalize_manifest
from test_reproducibility_manifest import _manifest_inputs


SCHEMA_PATH = (
    Path(__file__).resolve().parents[2]
    / "strategy-spec"
    / "schemas"
    / "backtest-reproducibility-manifest-v1.schema.json"
)


def _schema():
    assert SCHEMA_PATH.is_file(), (
        "Backtest Reproducibility Manifest v1 JSON Schema is not implemented"
    )
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator.check_schema(schema)
    return schema


def test_manifest_schema_accepts_build_and_finalized_manifests():
    schema = _schema()
    manifest = build_manifest(**_manifest_inputs())

    jsonschema.validate(manifest, schema, format_checker=jsonschema.FormatChecker())
    finalized = finalize_manifest(
        manifest,
        execution_state="succeeded",
        result_digest="a" * 64,
    )
    jsonschema.validate(finalized, schema, format_checker=jsonschema.FormatChecker())

    failed = finalize_manifest(
        manifest,
        execution_state="failed",
        result_digest=None,
    )
    jsonschema.validate(failed, schema, format_checker=jsonschema.FormatChecker())


@pytest.mark.parametrize(
    ("path", "value"),
    [
        (("manifest_version",), "2.0.0"),
        (("execution_state",), "queued"),
        (("artifacts", "manifest_sha256"), "not-a-sha256"),
        (("reproducibility", "status"), "probably-replayable"),
    ],
)
def test_manifest_schema_rejects_invalid_contract_values(path, value):
    schema = _schema()
    manifest = build_manifest(**_manifest_inputs())
    target = manifest
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value

    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(manifest, schema, format_checker=jsonschema.FormatChecker())


@pytest.mark.parametrize(
    ("execution_state", "manifest_digest", "result_digest"),
    [
        ("running", None, "a" * 64),
        ("succeeded", None, "a" * 64),
        ("succeeded", "b" * 64, None),
        ("failed", "b" * 64, "a" * 64),
    ],
)
def test_manifest_schema_enforces_lifecycle_digest_consistency(
    execution_state, manifest_digest, result_digest
):
    schema = _schema()
    manifest = build_manifest(**_manifest_inputs())
    manifest["execution_state"] = execution_state
    manifest["artifacts"]["manifest_sha256"] = manifest_digest
    manifest["artifacts"]["result_sha256"] = result_digest

    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(manifest, schema, format_checker=jsonschema.FormatChecker())
