from __future__ import annotations

import hashlib

import pytest

from backend.app.composite_artifact_resolver import CompositeArtifactResolver
from reproducibility_manifest import canonical_sha256, sha256_digest
from reproducibility_verification import (
    EngineArtifactEvidence,
    engine_tree_sha256,
    verify_manifest_artifacts,
)


REPOSITORY_IDENTITY = "https://github.com/chester673/Rava-Trading-Lab"


def _git_oid(kind: str, data: bytes) -> str:
    payload = kind.encode("ascii") + b" " + str(len(data)).encode("ascii") + b"\x00" + data
    return hashlib.sha1(payload).hexdigest()


def _engine_evidence():
    blob = b"verified engine source\n"
    blob_oid = _git_oid("blob", blob)
    tree = b"100644 README.md\x00" + bytes.fromhex(blob_oid)
    tree_oid = _git_oid("tree", tree)
    commit = (
        f"tree {tree_oid}\n"
        "author Test <test@example.invalid> 1798588800 +0000\n"
        "committer Test <test@example.invalid> 1798588800 +0000\n"
        "\nverified test commit\n"
    ).encode("ascii")
    commit_oid = _git_oid("commit", commit)
    objects = {
        blob_oid: ("blob", blob),
        tree_oid: ("tree", tree),
        commit_oid: ("commit", commit),
    }
    return EngineArtifactEvidence(
        source_commit=commit_oid,
        tree_files={"README.md": blob},
        repository_identity=REPOSITORY_IDENTITY,
        object_format="sha1",
        git_objects=objects,
    ), tree_oid


def test_composite_resolver_verifies_all_four_artifact_kinds():
    strategy = {"identity": {"id": "test"}, "schema_version": "1.0.0"}
    dataset = [{"symbol": "XAUUSD", "timeframe": "M5", "timestamp": "2026-12-30T00:00:00Z"}]
    lock_bytes = b"rfc8785==0.1.4 --hash=sha256:" + (b"a" * 64) + b"\n"
    evidence, tree_oid = _engine_evidence()

    class SnapshotResolver:
        def resolve_strategy_snapshot(self, reference):
            assert reference == "sqlite://strategy/test"
            return strategy

        def resolve_dataset_snapshot(self, reference):
            assert reference == "sqlite://dataset/test"
            return dataset

    class LockResolver:
        def resolve_dependency_lock(self, reference):
            assert reference == "artifact://dependency-lock/sha256/test"
            return lock_bytes

    class EngineResolver:
        def resolve_engine_artifact(self, source_commit):
            assert source_commit == evidence.source_commit
            return evidence

    resolver = CompositeArtifactResolver(
        snapshots=SnapshotResolver(),
        dependency_locks=LockResolver(),
        engine_artifacts=EngineResolver(),
    )
    manifest = {
        "strategy": {
            "snapshot_ref": "sqlite://strategy/test",
            "specification_sha256": canonical_sha256(strategy),
        },
        "dataset": {
            "snapshot_ref": "sqlite://dataset/test",
            "canonical_bars_sha256": canonical_sha256(dataset),
        },
        "runtime": {
            "dependency_lock_ref": "artifact://dependency-lock/sha256/test",
            "dependency_lock_sha256": sha256_digest(lock_bytes),
        },
        "engine": {
            "engine_source_commit": evidence.source_commit,
            "engine_tree_sha256": engine_tree_sha256(dict(evidence.tree_files)),
            "engine_repository_identity": REPOSITORY_IDENTITY,
            "engine_git_tree_oid": tree_oid,
            "application_build_digest": None,
        },
        "execution": {},
        "validation": {},
    }

    result = verify_manifest_artifacts(
        manifest,
        resolver,
        trusted_engine_repositories={REPOSITORY_IDENTITY},
    )

    assert dict(result.checks) == {
        "strategy_snapshot": "verified",
        "dataset_snapshot": "verified",
        "dependency_lock": "verified",
        "engine_identity": "verified",
    }
    # Artifact evidence alone is not enough to satisfy all replayability fields.
    assert result.classification == "incomplete"


def test_composite_resolver_rejects_missing_component_methods():
    class Incomplete:
        def resolve_strategy_snapshot(self, reference):
            return None

    with pytest.raises(TypeError, match="required protocol"):
        CompositeArtifactResolver(
            snapshots=Incomplete(),
            dependency_locks=object(),
            engine_artifacts=object(),
        )


def test_composite_resolver_delegates_missing_artifacts_without_fabrication():
    class Snapshots:
        def resolve_strategy_snapshot(self, reference):
            return None

        def resolve_dataset_snapshot(self, reference):
            return None

    class Locks:
        def resolve_dependency_lock(self, reference):
            return None

    class Engine:
        def resolve_engine_artifact(self, source_commit):
            return None

    resolver = CompositeArtifactResolver(
        snapshots=Snapshots(),
        dependency_locks=Locks(),
        engine_artifacts=Engine(),
    )

    assert resolver.resolve_strategy_snapshot("strategy-ref") is None
    assert resolver.resolve_dataset_snapshot("dataset-ref") is None
    assert resolver.resolve_dependency_lock("lock-ref") is None
    assert resolver.resolve_engine_artifact("0" * 40) is None
