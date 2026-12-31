"""Supervisor-owned activation state machine; process control is supplied by an OS adapter."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol

from scripts.release.canonical_json import canonical_sha256
from scripts.release.journal import PromotionJournal


class ActivationBackend(Protocol):
    def current_release_id(self) -> str | None: ...
    def drain(self, timeout_seconds: int) -> bool: ...
    def switch_active(self, release_id: str) -> None: ...
    def start(self, release_id: str) -> None: ...
    def health_check(self, release_id: str) -> dict[str, Any]: ...
    def restore(self, release_id: str) -> None: ...
    def resume(self, release_id: str) -> None: ...


@dataclass(frozen=True)
class ActivationResult:
    success: bool
    active_release_id: str | None
    rolled_back: bool
    recovery_required: bool
    reason: str | None = None


def activate_runtime(
    journal: PromotionJournal,
    promotion_id: str,
    backend: ActivationBackend,
    *,
    expected_previous_release_id: str | None,
    drain_timeout_seconds: int = 60,
) -> ActivationResult:
    """Activate a validated release and preserve the previous healthy runtime on failure."""
    if type(drain_timeout_seconds) is not int or not 1 <= drain_timeout_seconds <= 600:
        raise ValueError("drain timeout must be between 1 and 600 seconds")
    operation = journal.operation(promotion_id)
    if operation is None:
        raise ValueError("promotion operation does not exist")
    if operation["state"] != "RUNTIME_VALIDATED":
        raise ValueError("only a runtime-validated promotion can be activated")
    previous = backend.current_release_id()
    if previous != expected_previous_release_id:
        raise ValueError("active release changed since the activation request was prepared")
    candidate = operation["release_id"]
    journal.transition(promotion_id, "ACTIVATION_REQUESTED", details={
        "expected_previous_release_id": previous,
        "candidate_release_id": candidate,
    })
    journal.transition(promotion_id, "ACTIVATING")
    switched = False
    try:
        if not backend.drain(drain_timeout_seconds):
            raise RuntimeError("old runtime did not drain within the approved timeout")
        backend.switch_active(candidate)
        switched = True
        backend.start(candidate)
        health = backend.health_check(candidate)
        if not isinstance(health, dict) or health.get("healthy") is not True:
            raise RuntimeError("candidate runtime health check failed")
        if health.get("release_id") != candidate:
            raise RuntimeError("candidate runtime reported a different release identity")
        journal.transition(promotion_id, "ACTIVE", details={
            "health_check_sha256": canonical_sha256(health),
        })
        return ActivationResult(True, candidate, False, False)
    except Exception as exc:
        rollback_ok = False
        try:
            if previous is None:
                raise RuntimeError("there is no previous release available for rollback")
            if switched:
                backend.restore(previous)
                backend.start(previous)
            else:
                backend.resume(previous)
            restored = backend.health_check(previous)
            rollback_ok = (
                isinstance(restored, dict)
                and restored.get("healthy") is True
                and restored.get("release_id") == previous
            )
        except Exception:
            rollback_ok = False
        journal.transition(
            promotion_id,
            "ACTIVATION_FAILED",
            failure_code="ACTIVATION_OR_HEALTH_CHECK_FAILED",
            details={"reason": str(exc)[:256], "rollback_succeeded": rollback_ok},
        )
        if rollback_ok:
            journal.transition(promotion_id, "ROLLBACK_COMPLETED")
            return ActivationResult(False, previous, True, False, str(exc))
        journal.transition(promotion_id, "RECOVERY_REQUIRED")
        return ActivationResult(False, previous, False, True, str(exc))
