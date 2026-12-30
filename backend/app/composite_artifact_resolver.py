"""Explicit composition of bounded reproducibility artifact resolvers."""
from __future__ import annotations

from typing import Any


class CompositeArtifactResolver:
    """Implement the manifest verifier protocol without expanding any trust boundary.

    Each component is injected from application-owned configuration. This class
    does not accept paths, URLs, repository identities, or resolver choices from
    a manifest or HTTP request.
    """

    _REQUIRED_METHODS = (
        "resolve_strategy_snapshot",
        "resolve_dataset_snapshot",
    )

    def __init__(
        self,
        *,
        snapshots: Any,
        dependency_locks: Any,
        engine_artifacts: Any,
    ) -> None:
        self._require_methods(snapshots, self._REQUIRED_METHODS)
        self._require_methods(dependency_locks, ("resolve_dependency_lock",))
        self._require_methods(engine_artifacts, ("resolve_engine_artifact",))
        self._snapshots = snapshots
        self._dependency_locks = dependency_locks
        self._engine_artifacts = engine_artifacts

    @staticmethod
    def _require_methods(component: Any, names: tuple[str, ...]) -> None:
        if component is None or any(not callable(getattr(component, name, None)) for name in names):
            raise TypeError("artifact resolver component does not implement its required protocol")

    def resolve_strategy_snapshot(self, reference: str) -> Any:
        return self._snapshots.resolve_strategy_snapshot(reference)

    def resolve_dataset_snapshot(self, reference: str) -> Any:
        return self._snapshots.resolve_dataset_snapshot(reference)

    def resolve_dependency_lock(self, reference: str) -> bytes | None:
        return self._dependency_locks.resolve_dependency_lock(reference)

    def resolve_engine_artifact(self, source_commit: str) -> Any:
        return self._engine_artifacts.resolve_engine_artifact(source_commit)
