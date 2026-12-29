"""Explicit, fail-closed verification of reproducibility manifest artifacts."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal, Protocol

from reproducibility_manifest import canonical_sha256, classify_reproducibility, sha256_digest

VerificationStatus = Literal["verified", "missing", "digest_mismatch", "unverifiable"]


class ArtifactResolver(Protocol):
    """Storage/adapter boundary; implementations own all external I/O."""

    def resolve_strategy_snapshot(self, reference: str) -> Any: ...

    def resolve_dataset_snapshot(self, reference: str) -> Any: ...

    def resolve_dependency_lock(self, reference: str) -> Any: ...

    def resolve_engine_identity(self, engine: dict[str, Any]) -> Any: ...


@dataclass(frozen=True)
class ArtifactVerificationResult:
    """Safe, deterministic verification outcome with no resolver details."""

    status: VerificationStatus
    classification: str
    checks: tuple[tuple[str, str], ...]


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


def verify_manifest_artifacts(
    manifest: Any, resolver: ArtifactResolver | None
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

    try:
        strategy = manifest["strategy"]
        dataset = manifest["dataset"]
        runtime = manifest["runtime"]
        engine = manifest["engine"]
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
        engine_content = _resolver_method(resolver, "resolve_engine_identity")(engine)
        if not isinstance(engine_content, dict):
            statuses["engine_identity"] = "unverifiable"
        elif (
            engine_content.get("engine_source_commit") != engine.get("engine_source_commit")
            or engine_content.get("engine_tree_sha256") != engine.get("engine_tree_sha256")
        ):
            statuses["engine_identity"] = "digest_mismatch"
        elif (
            engine.get("application_build_digest") is not None
            and engine_content.get("application_build_digest")
            != engine.get("application_build_digest")
        ):
            statuses["engine_identity"] = "digest_mismatch"
        else:
            statuses["engine_identity"] = "verified"
    except Exception:
        statuses["engine_identity"] = "unverifiable"

    return _result(manifest, statuses)
