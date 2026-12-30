"""Explicit, fail-closed verification of reproducibility manifest artifacts."""
from __future__ import annotations

import hashlib
from types import MappingProxyType
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Literal, Protocol

from git_object_verification import GitObjectVerificationError, verify_git_commit_tree
from reproducibility_manifest import canonical_sha256, classify_reproducibility, sha256_digest

VerificationStatus = Literal["verified", "missing", "digest_mismatch", "unverifiable"]


@dataclass(frozen=True)
class EngineArtifactEvidence:
    """Raw engine evidence returned by a resolver, never manifest-derived metadata."""

    source_commit: str
    tree_files: Mapping[str, bytes]
    build_bytes: bytes | None = None
    repository_identity: str | None = None
    object_format: Literal["sha1", "sha256"] | None = None
    git_objects: Mapping[str, tuple[str, bytes]] | None = None

    def __post_init__(self) -> None:
        if isinstance(self.tree_files, Mapping):
            if len(self.tree_files) > 100_000:
                raise ValueError("engine evidence exceeds item limits")
            snapshot: dict[str, bytes] = {}
            total_bytes = 0
            for key, value in self.tree_files.items():
                if not isinstance(key, str) or not key or not isinstance(value, bytes):
                    raise ValueError("malformed engine tree file evidence")
                total_bytes += len(value)
                if total_bytes > 128 * 1024 * 1024:
                    raise ValueError("engine evidence exceeds byte limits")
                snapshot[key] = value
            object.__setattr__(self, "tree_files", MappingProxyType(snapshot))
        if isinstance(self.git_objects, Mapping):
            if len(self.git_objects) > 100_000:
                raise ValueError("engine evidence exceeds item limits")
            snapshot_objects: dict[str, tuple[str, bytes]] = {}
            total_bytes = 0
            for key, value in self.git_objects.items():
                if (
                    not isinstance(key, str)
                    or not isinstance(value, tuple)
                    or len(value) != 2
                    or not isinstance(value[0], str)
                    or not isinstance(value[1], bytes)
                ):
                    raise ValueError("malformed raw Git object evidence")
                total_bytes += len(value[1])
                if total_bytes > 128 * 1024 * 1024:
                    raise ValueError("engine evidence exceeds byte limits")
                snapshot_objects[key] = (value[0], value[1])
            object.__setattr__(self, "git_objects", MappingProxyType(snapshot_objects))
        if self.build_bytes is not None:
            if not isinstance(self.build_bytes, bytes) or len(self.build_bytes) > 128 * 1024 * 1024:
                raise ValueError("malformed or oversized build evidence")


class ArtifactResolver(Protocol):
    """Storage/adapter boundary; implementations own all external I/O."""

    def resolve_strategy_snapshot(self, reference: str) -> Any: ...

    def resolve_dataset_snapshot(self, reference: str) -> Any: ...

    def resolve_dependency_lock(self, reference: str) -> Any: ...

    def resolve_engine_artifact(self, source_commit: str) -> EngineArtifactEvidence | Any: ...



@dataclass(frozen=True)
class ArtifactVerificationResult:
    """Safe, deterministic verification outcome with no resolver details."""

    status: VerificationStatus
    classification: str
    checks: tuple[tuple[str, str], ...]


def engine_tree_sha256(tree_files: Mapping[str, bytes]) -> str:
    """Hash sorted raw tree entries with unambiguous path/content framing."""
    if not isinstance(tree_files, Mapping):
        raise TypeError("tree_files must be a mapping")
    digest = hashlib.sha256()
    for path in sorted(tree_files):
        if not isinstance(path, str) or not path or not isinstance(tree_files[path], bytes):
            raise TypeError("tree entries must contain non-empty paths and bytes")
        path_bytes = path.encode("utf-8")
        content = tree_files[path]
        digest.update(len(path_bytes).to_bytes(8, "big"))
        digest.update(path_bytes)
        digest.update(len(content).to_bytes(8, "big"))
        digest.update(content)
    return digest.hexdigest()


def _result(
    manifest: Any, statuses: dict[str, VerificationStatus]
) -> ArtifactVerificationResult:
    values = tuple(statuses.values())
    if "unverifiable" in values:
        status: VerificationStatus = "unverifiable"
    elif "missing" in values:
        status = "missing"
    elif "digest_mismatch" in values:
        status = "digest_mismatch"
    else:
        status = "verified"
    checks = tuple((name, statuses[name]) for name in (
        "strategy_snapshot", "dataset_snapshot", "dependency_lock", "engine_identity"
    ))
    classification = classify_reproducibility(
        manifest, artifact_verification_status=status
    )
    return ArtifactVerificationResult(status, classification, checks)


def _resolver_method(resolver: Any, name: str) -> Any:
    method = getattr(resolver, name, None)
    if not callable(method):
        raise TypeError("resolver method unavailable")
    return method


def _verify_engine_artifact(
    evidence: Any,
    expected: Mapping[str, Any],
    trusted_engine_repositories: frozenset[str] | None,
) -> VerificationStatus:
    if not isinstance(evidence, EngineArtifactEvidence):
        return "unverifiable"
    if evidence.source_commit != expected.get("engine_source_commit"):
        return "digest_mismatch"
    try:
        if engine_tree_sha256(evidence.tree_files) != expected.get("engine_tree_sha256"):
            return "digest_mismatch"
    except (TypeError, ValueError, UnicodeError, OverflowError):
        return "unverifiable"
    expected_repository = expected.get("engine_repository_identity")
    if (
        not isinstance(expected_repository, str)
        or not expected_repository.strip()
        or evidence.repository_identity != expected_repository
    ):
        return "unverifiable"
    if trusted_engine_repositories is None or expected_repository not in trusted_engine_repositories:
        return "unverifiable"
    if evidence.object_format not in {"sha1", "sha256"} or not isinstance(evidence.git_objects, Mapping):
        return "unverifiable"
    try:
        verified = verify_git_commit_tree(
            object_format=evidence.object_format,
            expected_commit_oid=expected["engine_source_commit"],
            git_objects=evidence.git_objects,
        )
        derived_files = dict(verified.tree_files)
        if dict(evidence.tree_files) != derived_files:
            return "digest_mismatch"
        derived_tree_digest = engine_tree_sha256(derived_files)
    except (GitObjectVerificationError, KeyError, TypeError, ValueError, UnicodeError, OverflowError):
        return "unverifiable"
    if derived_tree_digest != expected.get("engine_tree_sha256"):
        return "digest_mismatch"
    pinned_tree_oid = expected.get("engine_git_tree_oid")
    if pinned_tree_oid is not None and pinned_tree_oid != verified.root_tree_oid:
        return "digest_mismatch"
    expected_build = expected.get("application_build_digest")
    if expected_build is not None:
        if not isinstance(evidence.build_bytes, bytes):
            return "unverifiable"
        if sha256_digest(evidence.build_bytes) != expected_build:
            return "digest_mismatch"
    return "verified"


def verify_manifest_artifacts(
    manifest: Any,
    resolver: ArtifactResolver | None,
    *,
    trusted_engine_repositories: set[str] | frozenset[str] | None = None,
) -> ArtifactVerificationResult:
    """Verify retained artifact content and return a safe fail-closed result."""
    statuses: dict[str, VerificationStatus] = {
        "strategy_snapshot": "unverifiable",
        "dataset_snapshot": "unverifiable",
        "dependency_lock": "unverifiable",
        "engine_identity": "unverifiable",
    }
    if resolver is None:
        return _result(manifest, statuses)
    trusted_repositories = (
        frozenset(trusted_engine_repositories)
        if isinstance(trusted_engine_repositories, (set, frozenset))
        and all(isinstance(item, str) and item.strip() for item in trusted_engine_repositories)
        else None
    )

    try:
        strategy = manifest["strategy"]
        dataset = manifest["dataset"]
        runtime = manifest["runtime"]
        engine = manifest["engine"]
        execution = manifest["execution"]
        validation = manifest["validation"]
        if not all(isinstance(section, Mapping) for section in (
            strategy, dataset, runtime, engine, execution, validation
        )):
            return _result(manifest, statuses)
    except (KeyError, TypeError):
        return _result(manifest, statuses)

    try:
        strategy_content = _resolver_method(resolver, "resolve_strategy_snapshot")(
            strategy["snapshot_ref"]
        )
        if strategy_content is None:
            statuses["strategy_snapshot"] = "missing"
        elif not isinstance(strategy_content, dict):
            statuses["strategy_snapshot"] = "unverifiable"
        elif canonical_sha256(strategy_content) == strategy.get("specification_sha256"):
            statuses["strategy_snapshot"] = "verified"
        else:
            statuses["strategy_snapshot"] = "digest_mismatch"
    except Exception:
        statuses["strategy_snapshot"] = "unverifiable"

    try:
        dataset_content = _resolver_method(resolver, "resolve_dataset_snapshot")(
            dataset["snapshot_ref"]
        )
        if dataset_content is None:
            statuses["dataset_snapshot"] = "missing"
        elif (
            isinstance(dataset_content, (str, bytes, bytearray, dict))
            or not isinstance(dataset_content, list)
            or not all(isinstance(row, dict) for row in dataset_content)
        ):
            statuses["dataset_snapshot"] = "unverifiable"
        elif canonical_sha256(dataset_content) == dataset.get("canonical_bars_sha256"):
            statuses["dataset_snapshot"] = "verified"
        else:
            statuses["dataset_snapshot"] = "digest_mismatch"
    except Exception:
        statuses["dataset_snapshot"] = "unverifiable"

    try:
        lock_content = _resolver_method(resolver, "resolve_dependency_lock")(
            runtime["dependency_lock_ref"]
        )
        if lock_content is None:
            statuses["dependency_lock"] = "missing"
        elif not isinstance(lock_content, bytes):
            statuses["dependency_lock"] = "unverifiable"
        elif sha256_digest(lock_content) == runtime.get("dependency_lock_sha256"):
            statuses["dependency_lock"] = "verified"
        else:
            statuses["dependency_lock"] = "digest_mismatch"
    except Exception:
        statuses["dependency_lock"] = "unverifiable"

    try:
        engine_content = _resolver_method(resolver, "resolve_engine_artifact")(
            engine["engine_source_commit"]
        )
        statuses["engine_identity"] = _verify_engine_artifact(engine_content, engine, trusted_repositories)
    except Exception:
        statuses["engine_identity"] = "unverifiable"

    return _result(manifest, statuses)
