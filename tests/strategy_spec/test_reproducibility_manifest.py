from __future__ import annotations

import hashlib

import pytest

import reproducibility_manifest as manifest_module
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


def _manifest_inputs():
    strategy = {
        "schema_version": "1.0.0",
        "identity": {"id": "manifest-test", "name": "Manifest test", "version": 1},
        "market": {"symbol": "XAUUSD", "timeframe": "M5", "price_basis": "mid"},
    }
    bars = [
        {
            "symbol": "XAUUSD", "timeframe": "M5",
            "timestamp": "2026-12-29T10:00:00Z",
            "open": 100.0, "high": 101.0, "low": 99.0, "close": 100.5,
            "volume": 10.0, "is_closed": True,
        },
        {
            "symbol": "XAUUSD", "timeframe": "M5",
            "timestamp": "2026-12-29T10:05:00+00:00",
            "open": 100.5, "high": 102.0, "low": 100.0, "close": 101.5,
            "volume": 12.0, "is_closed": True,
        },
    ]
    dataset = {
        "dataset_id": "dataset-001",
        "source_kind": "api_payload",
        "provider": None,
        "source_name": None,
        "source_revision": None,
        "source_artifact_sha256": None,
        "symbol": "XAUUSD",
        "timeframe": "M5",
        "timestamp_policy": "offset-aware ISO-8601 normalized to UTC",
        "bar_order_policy": "oldest-to-newest",
        "closed_bar_policy": "completed bars only",
        "price_basis": "mid",
        "calendar_timezone": "UTC",
        "session_calendar_id": None,
    }
    engine = {
        "engine_name": "rava-backtest-engine",
        "engine_version": "1.0.0",
        "engine_repository_identity": "https://github.com/chester673/Rava-Trading-Lab",
        "engine_source_commit": "1" * 40,
        "engine_tree_sha256": "2" * 64,
        "application_build_digest": None,
        "adapter_version": "backend-adapter-1",
    }
    runtime = {
        "python_version": "3.12.16",
        "implementation": "CPython",
        "platform_system": "Linux",
        "platform_release": "test-kernel",
        "machine_architecture": "x86_64",
        "dependency_lock_sha256": "3" * 64,
        "dependency_lock_ref": "requirements.lock",
        "container_image_digest": None,
        "locale": "C.UTF-8",
        "timezone": "UTC",
        "randomness_policy": "not_used",
    }
    execution = {
        "initial_balance": 10000.0,
        "account_currency": "USD",
        "point_size": 0.01,
        "cost_model": {
            "spread_price": 0.2, "slippage_price_per_side": 0.05,
            "commission_per_lot_per_side": 3.0,
            "price_value_per_unit_per_lot": 100.0,
            "minimum_lot": 0.01, "lot_step": 0.01, "maximum_lot": 10.0,
        },
        "risk_sizing": {"method": "fixed_lot", "fixed_lot": 0.1},
        "price_basis": "mid",
        "trade_start_time": None,
        "split_timestamp": None,
        "warmup_policy": "engine-v1-first-bar-context",
        "session_timezone": None,
        "session_calendar_id": None,
        "engine_behavior": {
            "entry": "next_bar_open",
            "ambiguous_ohlc": "stop_first",
            "end_of_data": "liquidate_at_final_close",
        },
    }
    validation = {
        "strategy_validator_version": "1.0.0",
        "market_data_validator_version": "1.0.0",
        "strategy_valid": True,
        "bars_valid": True,
        "warnings": [],
    }
    return {
        "run_id": "6d2f2d2e-4a89-4c31-9c58-6d9b0f7a1001",
        "created_at": "2026-12-29T10:10:00Z",
        "strategy_snapshot": strategy,
        "strategy_snapshot_ref": "strategy-snapshot-001",
        "dataset_metadata": dataset,
        "bars": bars,
        "dataset_snapshot_ref": "bars-snapshot-001",
        "engine": engine,
        "runtime": runtime,
        "execution": execution,
        "validation": validation,
    }


def _builder():
    builder = getattr(manifest_module, "build_manifest", None)
    assert callable(builder), "build_manifest behavior is not implemented"
    return builder


def test_build_manifest_binds_exact_strategy_and_normalized_bars():
    inputs = _manifest_inputs()
    original_strategy = dict(inputs["strategy_snapshot"])
    manifest = _builder()(**inputs)

    assert manifest["strategy"]["specification_sha256"] == canonical_sha256(
        inputs["strategy_snapshot"]
    )
    assert manifest["strategy"]["snapshot_ref"] == "strategy-snapshot-001"
    assert manifest["dataset"]["canonical_bars_sha256"]
    assert manifest["dataset"]["snapshot_ref"] == "bars-snapshot-001"
    assert manifest["dataset"]["bar_count"] == 2
    assert manifest["dataset"]["first_timestamp_utc"] == "2026-12-29T10:00:00Z"
    assert manifest["dataset"]["last_timestamp_utc"] == "2026-12-29T10:05:00Z"
    assert manifest["reproducibility"]["input_sha256"]
    assert inputs["strategy_snapshot"] == original_strategy


@pytest.mark.parametrize("extra_fields", [
    {"bid": 99.9, "ask": 100.1},
    {"provider_sequence": 123},
])
def test_build_manifest_rejects_market_data_fields_not_in_canonical_contract(extra_fields):
    inputs = _manifest_inputs()
    inputs["bars"][0].update(extra_fields)
    with pytest.raises(ValueError, match="unsupported fields"):
        _builder()(**inputs)


def test_build_manifest_rejects_duplicate_or_out_of_order_bars():
    inputs = _manifest_inputs()
    inputs["bars"] = [inputs["bars"][1], inputs["bars"][0]]

    with pytest.raises(ValueError, match="chronological"):
        _builder()(**inputs)


def test_replayability_requires_resolvable_engine_and_dependency_pins():
    inputs = _manifest_inputs()
    inputs["runtime"]["dependency_lock_sha256"] = None
    inputs["runtime"]["dependency_lock_ref"] = None

    manifest = _builder()(**inputs)

    assert manifest["reproducibility"]["status"] == "incomplete"

    complete = _builder()(**_manifest_inputs())
    assert complete["reproducibility"]["status"] == "incomplete"


def test_finalize_manifest_is_immutable_and_hashes_the_final_result():
    manifest = _builder()(**_manifest_inputs())
    original = canonical_json_bytes(manifest)
    result_digest = "a" * 64

    finalize = getattr(manifest_module, "finalize_manifest", None)
    assert callable(finalize), "finalize_manifest behavior is not implemented"
    finalized = finalize(
        manifest, execution_state="succeeded", result_digest=result_digest
    )

    assert canonical_json_bytes(manifest) == original
    assert finalized["execution_state"] == "succeeded"
    assert finalized["artifacts"]["result_sha256"] == result_digest
    assert len(finalized["artifacts"]["manifest_sha256"]) == 64
    assert finalized["artifacts"]["manifest_sha256"] != result_digest


def test_build_manifest_rejects_strategy_dataset_and_execution_price_basis_mismatch():
    inputs = _manifest_inputs()
    inputs["strategy_snapshot"]["market"]["symbol"] = "EURUSD"

    with pytest.raises(ValueError, match="strategy market"):
        _builder()(**inputs)

    inputs = _manifest_inputs()
    inputs["execution"]["price_basis"] = "bid"

    with pytest.raises(ValueError, match="price_basis"):
        _builder()(**inputs)


def test_manifest_records_schema_supported_but_engine_unsupported_price_basis():
    inputs = _manifest_inputs()
    inputs["strategy_snapshot"]["market"]["price_basis"] = "bid"
    inputs["dataset_metadata"]["price_basis"] = "bid"
    inputs["execution"]["price_basis"] = "bid"

    manifest = _builder()(**inputs)

    assert manifest["strategy"]["specification_sha256"]
    assert manifest["dataset"]["canonical_bars_sha256"]
    assert manifest["execution"]["price_basis"] == "bid"
    assert manifest["reproducibility"]["status"] == "incomplete"


def test_replayability_is_incomplete_when_effective_cost_inputs_are_partial():
    inputs = _manifest_inputs()
    del inputs["execution"]["cost_model"]["commission_per_lot_per_side"]

    manifest = _builder()(**inputs)

    assert manifest["reproducibility"]["status"] == "incomplete"


class _ArtifactResolver:
    def __init__(self, *, strategy, dataset, dependency_lock, engine):
        self.strategy = strategy
        self.dataset = dataset
        self.dependency_lock = dependency_lock
        self.engine = engine

    def resolve_strategy_snapshot(self, reference):
        return self.strategy

    def resolve_dataset_snapshot(self, reference):
        return self.dataset

    def resolve_dependency_lock(self, reference):
        return self.dependency_lock

    def resolve_engine_artifact(self, source_commit):
        return self.engine


def _verification_fixture():
    from copy import deepcopy
    from reproducibility_verification import EngineArtifactEvidence, engine_tree_sha256

    inputs = _manifest_inputs()
    lock = b"rfc-lock-content"
    tree_files = {
        "backend/app/engine.py": b"immutable-engine-source",
        "backend/app/version.json": b'{"version":"1.0.0"}',
    }
    objects = {}

    def add_object(kind, data):
        payload = kind.encode() + b" " + str(len(data)).encode() + b"\0" + data
        oid = hashlib.sha1(payload).hexdigest()
        objects[oid] = (kind, data)
        return oid

    engine_blob = add_object("blob", tree_files["backend/app/engine.py"])
    version_blob = add_object("blob", tree_files["backend/app/version.json"])
    nested_tree_data = (
        b"100644 engine.py\0" + bytes.fromhex(engine_blob)
        + b"100644 version.json\0" + bytes.fromhex(version_blob)
    )
    nested_tree = add_object("tree", nested_tree_data)
    root_tree_data = b"40000 app\0" + bytes.fromhex(nested_tree)
    root_tree = add_object("tree", root_tree_data)
    commit_data = (
        b"tree " + root_tree.encode() + b"\n"
        b"author Test <test@example.invalid> 1 +0000\n"
        b"committer Test <test@example.invalid> 1 +0000\n\nfixture\n"
    )
    commit = add_object("commit", commit_data)

    inputs["engine"]["engine_source_commit"] = commit
    inputs["engine"]["engine_git_tree_oid"] = root_tree
    inputs["engine"]["engine_repository_identity"] = "https://github.com/chester673/Rava-Trading-Lab"
    inputs["engine"]["engine_tree_sha256"] = engine_tree_sha256(tree_files)
    inputs["runtime"]["dependency_lock_sha256"] = sha256_digest(lock)
    manifest = _builder()(**inputs)
    normalized_bars = deepcopy(inputs["bars"])
    normalized_bars[1]["timestamp"] = "2026-12-29T10:05:00Z"
    resolver = _ArtifactResolver(
        strategy=inputs["strategy_snapshot"],
        dataset=normalized_bars,
        dependency_lock=lock,
        engine=EngineArtifactEvidence(
            source_commit=commit,
            tree_files={
                "app/engine.py": tree_files["backend/app/engine.py"],
                "app/version.json": tree_files["backend/app/version.json"],
            },
            build_bytes=None,
            repository_identity=inputs["engine"]["engine_repository_identity"],
            object_format="sha1",
            git_objects=objects,
        ),
    )
    # The Git tree contains app/* paths, so the legacy digest is derived from
    # those exact repository-relative paths.
    engine_files = dict(resolver.engine.tree_files)
    inputs["engine"]["engine_tree_sha256"] = engine_tree_sha256(engine_files)
    manifest = _builder()(**inputs)
    return inputs, manifest, resolver

def test_placeholder_references_without_resolver_remain_incomplete():
    from reproducibility_verification import verify_manifest_artifacts

    manifest = _builder()(**_manifest_inputs())
    verification = verify_manifest_artifacts(manifest, None)
    assert verification.status == "unverifiable"
    assert manifest["reproducibility"]["status"] == "incomplete"


def test_missing_strategy_snapshot_remains_incomplete():
    from reproducibility_verification import verify_manifest_artifacts

    _, manifest, resolver = _verification_fixture()
    resolver.strategy = None
    verification = verify_manifest_artifacts(manifest, resolver, trusted_engine_repositories={"https://github.com/chester673/Rava-Trading-Lab"})
    assert verification.status == "missing"
    assert verification.classification == "incomplete"


def test_missing_dataset_snapshot_remains_incomplete():
    from reproducibility_verification import verify_manifest_artifacts

    _, manifest, resolver = _verification_fixture()
    resolver.dataset = None
    verification = verify_manifest_artifacts(manifest, resolver, trusted_engine_repositories={"https://github.com/chester673/Rava-Trading-Lab"})
    assert verification.status == "missing"
    assert verification.classification == "incomplete"


def test_strategy_digest_mismatch_remains_incomplete():
    from reproducibility_verification import verify_manifest_artifacts

    _, manifest, resolver = _verification_fixture()
    resolver.strategy = {"schema_version": "different"}
    verification = verify_manifest_artifacts(manifest, resolver, trusted_engine_repositories={"https://github.com/chester673/Rava-Trading-Lab"})
    assert verification.status == "digest_mismatch"
    assert verification.classification == "incomplete"


def test_dataset_digest_mismatch_remains_incomplete():
    from reproducibility_verification import verify_manifest_artifacts

    _, manifest, resolver = _verification_fixture()
    resolver.dataset[0]["close"] = 999.0
    verification = verify_manifest_artifacts(manifest, resolver, trusted_engine_repositories={"https://github.com/chester673/Rava-Trading-Lab"})
    assert verification.status == "digest_mismatch"
    assert verification.classification == "incomplete"


def test_missing_dependency_lock_remains_incomplete():
    from reproducibility_verification import verify_manifest_artifacts

    _, manifest, resolver = _verification_fixture()
    resolver.dependency_lock = None
    verification = verify_manifest_artifacts(manifest, resolver, trusted_engine_repositories={"https://github.com/chester673/Rava-Trading-Lab"})
    assert verification.status == "missing"
    assert verification.classification == "incomplete"


def test_dependency_lock_digest_mismatch_remains_incomplete():
    from reproducibility_verification import verify_manifest_artifacts

    _, manifest, resolver = _verification_fixture()
    resolver.dependency_lock = b"different-lock"
    verification = verify_manifest_artifacts(manifest, resolver, trusted_engine_repositories={"https://github.com/chester673/Rava-Trading-Lab"})
    assert verification.status == "digest_mismatch"
    assert verification.classification == "incomplete"


def test_unverifiable_engine_identity_remains_incomplete():
    from reproducibility_verification import verify_manifest_artifacts

    _, manifest, resolver = _verification_fixture()
    resolver.engine = None
    verification = verify_manifest_artifacts(manifest, resolver, trusted_engine_repositories={"https://github.com/chester673/Rava-Trading-Lab"})
    assert verification.status == "unverifiable"
    assert verification.classification == "incomplete"


def test_matching_retrievable_artifacts_can_qualify_as_replayable():
    from reproducibility_verification import verify_manifest_artifacts

    _, manifest, resolver = _verification_fixture()
    verification = verify_manifest_artifacts(manifest, resolver, trusted_engine_repositories={"https://github.com/chester673/Rava-Trading-Lab"})
    assert verification.status == "verified"
    assert verification.classification == "replayable"


@pytest.mark.parametrize("field,value", [
    ("strategy", "malformed"),
    ("dataset", {"not": "bars"}),
    ("dependency_lock", {"not": "bytes"}),
    ("engine", ["malformed"]),
])
def test_malformed_resolver_outputs_fail_closed(field, value):
    from reproducibility_verification import verify_manifest_artifacts

    _, manifest, resolver = _verification_fixture()
    setattr(resolver, field, value)
    verification = verify_manifest_artifacts(manifest, resolver, trusted_engine_repositories={"https://github.com/chester673/Rava-Trading-Lab"})
    assert verification.status == "unverifiable"
    assert verification.classification == "incomplete"


def test_resolver_exception_fails_closed():
    from reproducibility_verification import verify_manifest_artifacts

    _, manifest, resolver = _verification_fixture()

    def explode(reference):
        raise RuntimeError("secret storage path")

    resolver.resolve_strategy_snapshot = explode
    verification = verify_manifest_artifacts(manifest, resolver, trusted_engine_repositories={"https://github.com/chester673/Rava-Trading-Lab"})
    assert verification.status == "unverifiable"
    assert "secret storage path" not in str(verification)


def test_failed_verification_does_not_mutate_original_manifest():
    from copy import deepcopy
    from reproducibility_verification import verify_manifest_artifacts

    _, manifest, resolver = _verification_fixture()
    original = deepcopy(manifest)
    resolver.dataset = None
    verify_manifest_artifacts(manifest, resolver, trusted_engine_repositories={"https://github.com/chester673/Rava-Trading-Lab"})
    assert manifest == original


def test_identical_verification_inputs_are_deterministic():
    from reproducibility_verification import verify_manifest_artifacts

    _, manifest, resolver = _verification_fixture()
    first = verify_manifest_artifacts(manifest, resolver, trusted_engine_repositories={"https://github.com/chester673/Rava-Trading-Lab"})
    second = verify_manifest_artifacts(manifest, resolver, trusted_engine_repositories={"https://github.com/chester673/Rava-Trading-Lab"})
    assert first == second



def test_echoed_engine_metadata_without_artifact_evidence_is_rejected():
    from reproducibility_verification import verify_manifest_artifacts

    _, manifest, resolver = _verification_fixture()
    resolver.engine = {
        "engine_source_commit": manifest["engine"]["engine_source_commit"],
        "engine_tree_sha256": manifest["engine"]["engine_tree_sha256"],
    }
    verification = verify_manifest_artifacts(manifest, resolver, trusted_engine_repositories={"https://github.com/chester673/Rava-Trading-Lab"})
    assert verification.status == "unverifiable"
    assert verification.classification == "incomplete"


def test_independently_verified_engine_artifact_succeeds():
    from reproducibility_verification import verify_manifest_artifacts

    _, manifest, resolver = _verification_fixture()
    verification = verify_manifest_artifacts(manifest, resolver, trusted_engine_repositories={"https://github.com/chester673/Rava-Trading-Lab"})
    assert verification.checks[-1] == ("engine_identity", "verified")
    assert verification.classification == "replayable"


def test_engine_artifact_tree_mismatch_fails_closed():
    from reproducibility_verification import EngineArtifactEvidence, verify_manifest_artifacts

    _, manifest, resolver = _verification_fixture()
    resolver.engine = EngineArtifactEvidence(
        source_commit=manifest["engine"]["engine_source_commit"],
        tree_files={"backend/app/engine.py": b"tampered-engine-source"},
        build_bytes=None,
    )
    verification = verify_manifest_artifacts(manifest, resolver, trusted_engine_repositories={"https://github.com/chester673/Rava-Trading-Lab"})
    assert verification.status == "digest_mismatch"
    assert verification.classification == "incomplete"


@pytest.mark.parametrize("section,value", [
    ("strategy", None),
    ("dataset", []),
    ("engine", "unexpected"),
    ("runtime", ["unexpected"]),
    ("execution", "unexpected"),
    ("validation", ["unexpected"]),
])
def test_malformed_manifest_sections_fail_closed(section, value):
    from reproducibility_verification import verify_manifest_artifacts

    _, manifest, resolver = _verification_fixture()
    manifest[section] = value
    verification = verify_manifest_artifacts(manifest, resolver, trusted_engine_repositories={"https://github.com/chester673/Rava-Trading-Lab"})
    assert verification.status == "unverifiable"
    assert verification.classification == "incomplete"


@pytest.mark.parametrize("path,value", [
    (("strategy", "snapshot_ref"), {"unexpected": "mapping"}),
    (("dataset", "canonical_bars_sha256"), ["unexpected"]),
    (("runtime", "dependency_lock_ref"), ["unexpected"]),
    (("execution", "cost_model"), ["unexpected"]),
    (("validation", "strategy_valid"), {"unexpected": True}),
])
def test_malformed_nested_manifest_values_fail_closed(path, value):
    from reproducibility_verification import verify_manifest_artifacts

    _, manifest, resolver = _verification_fixture()
    manifest[path[0]][path[1]] = value
    verification = verify_manifest_artifacts(manifest, resolver, trusted_engine_repositories={"https://github.com/chester673/Rava-Trading-Lab"})
    assert verification.classification == "incomplete"


def test_pinned_build_digest_requires_and_verifies_raw_build_bytes():
    from reproducibility_verification import EngineArtifactEvidence, verify_manifest_artifacts

    _, manifest, resolver = _verification_fixture()
    build_bytes = b"immutable-build-output"
    manifest["engine"]["application_build_digest"] = sha256_digest(build_bytes)
    resolver.engine = EngineArtifactEvidence(
        source_commit=manifest["engine"]["engine_source_commit"],
        tree_files=resolver.engine.tree_files,
        build_bytes=build_bytes,
        repository_identity=resolver.engine.repository_identity,
        object_format=resolver.engine.object_format,
        git_objects=resolver.engine.git_objects,
    )
    verification = verify_manifest_artifacts(manifest, resolver, trusted_engine_repositories={"https://github.com/chester673/Rava-Trading-Lab"})
    assert verification.status == "verified"
    assert verification.classification == "replayable"


def test_pinned_build_digest_without_raw_build_bytes_fails_closed():
    from reproducibility_verification import verify_manifest_artifacts

    _, manifest, resolver = _verification_fixture()
    manifest["engine"]["application_build_digest"] = "a" * 64
    verification = verify_manifest_artifacts(manifest, resolver, trusted_engine_repositories={"https://github.com/chester673/Rava-Trading-Lab"})
    assert verification.status == "unverifiable"
    assert verification.classification == "incomplete"


def test_engine_repository_must_be_approved_by_trust_policy():
    from reproducibility_verification import verify_manifest_artifacts

    _, manifest, resolver = _verification_fixture()
    verification = verify_manifest_artifacts(manifest, resolver, trusted_engine_repositories=set())
    assert verification.status == "unverifiable"
    assert verification.classification == "incomplete"
    assert verification.checks[-1] == ("engine_identity", "unverifiable")


def test_engine_evidence_defensively_snapshots_mutable_mappings():
    from reproducibility_verification import EngineArtifactEvidence

    files = {"engine.py": b"original"}
    objects = {"a" * 40: ("blob", b"original")}
    evidence = EngineArtifactEvidence(
        source_commit="b" * 40,
        tree_files=files,
        repository_identity="https://github.com/chester673/Rava-Trading-Lab",
        object_format="sha1",
        git_objects=objects,
    )
    files["engine.py"] = b"changed"
    objects.clear()
    assert evidence.tree_files["engine.py"] == b"original"
    assert evidence.git_objects == {"a" * 40: ("blob", b"original")}
    with pytest.raises(TypeError):
        evidence.tree_files["other.py"] = b"blocked"


def test_engine_evidence_from_wrong_repository_is_unverifiable():
    from reproducibility_verification import verify_manifest_artifacts

    _, manifest, resolver = _verification_fixture()
    evidence = resolver.engine
    resolver.engine = type(evidence)(
        source_commit=evidence.source_commit,
        tree_files=evidence.tree_files,
        build_bytes=evidence.build_bytes,
        repository_identity="https://github.com/untrusted/other-repository",
        object_format=evidence.object_format,
        git_objects=evidence.git_objects,
    )
    verification = verify_manifest_artifacts(
        manifest,
        resolver,
        trusted_engine_repositories={"https://github.com/chester673/Rava-Trading-Lab"},
    )
    assert verification.status == "unverifiable"
    assert verification.classification == "incomplete"


def test_engine_git_root_tree_oid_mismatch_fails_closed():
    from reproducibility_verification import verify_manifest_artifacts

    _, manifest, resolver = _verification_fixture()
    manifest["engine"]["engine_git_tree_oid"] = "0" * 40
    verification = verify_manifest_artifacts(
        manifest,
        resolver,
        trusted_engine_repositories={"https://github.com/chester673/Rava-Trading-Lab"},
    )
    assert verification.status == "digest_mismatch"
    assert verification.classification == "incomplete"
