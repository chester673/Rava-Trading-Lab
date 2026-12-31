"""Conservative crash reconciliation for interrupted Supervisor activation."""
from __future__ import annotations

from typing import Any

from scripts.release.journal import PromotionJournal


class RecoveryRequired(RuntimeError):
    pass


def reconcile_interrupted_activation(
    journal: PromotionJournal,
    promotion_id: str,
    backend: Any,
) -> str:
    """Reconcile an ACTIVATING operation without blindly repeating activation."""
    operation = journal.operation(promotion_id)
    if operation is None:
        raise RecoveryRequired("promotion operation is missing from the journal")
    if operation["state"] != "ACTIVATING":
        raise RecoveryRequired("only an interrupted ACTIVATING operation can be reconciled")
    events = journal.event_history(promotion_id)
    requests = [
        event["payload"].get("details", {})
        for event in events
        if event["event_type"] == "ACTIVATION_REQUESTED"
    ]
    if len(requests) != 1:
        journal.transition(promotion_id, "RECOVERY_REQUIRED", failure_code="ACTIVATION_REQUEST_EVIDENCE_MISSING")
        raise RecoveryRequired("activation request evidence is missing or ambiguous")
    previous = requests[0].get("expected_previous_release_id")
    candidate = operation["release_id"]
    observed = backend.current_release_id()

    if observed == candidate:
        candidate_health = backend.health_check(candidate)
        if (
            isinstance(candidate_health, dict)
            and candidate_health.get("healthy") is True
            and candidate_health.get("release_id") == candidate
        ):
            journal.transition(promotion_id, "ACTIVE", details={
                "recovered_after_crash": True,
            })
            return "active_confirmed"

    rollback_ok = False
    if previous is not None:
        try:
            if observed != previous:
                backend.restore(previous)
                backend.start(previous)
            else:
                backend.resume(previous)
            previous_health = backend.health_check(previous)
            rollback_ok = (
                isinstance(previous_health, dict)
                and previous_health.get("healthy") is True
                and previous_health.get("release_id") == previous
            )
        except Exception:
            rollback_ok = False

    journal.transition(
        promotion_id,
        "ACTIVATION_FAILED",
        failure_code="RECOVERY_RECONCILIATION",
        details={"observed_release_id": observed, "rollback_succeeded": rollback_ok},
    )
    if rollback_ok:
        journal.transition(promotion_id, "ROLLBACK_COMPLETED")
        return "previous_release_restored"
    journal.transition(promotion_id, "RECOVERY_REQUIRED", failure_code="SAFE_RUNTIME_NOT_CONFIRMED")
    raise RecoveryRequired("neither candidate nor previous runtime could be confirmed healthy")


def reconcile_failed_activation(
    journal: PromotionJournal,
    promotion_id: str,
    backend: Any,
) -> str:
    """Finish rollback after a crash between failure recording and rollback completion."""
    operation = journal.operation(promotion_id)
    if operation is None:
        raise RecoveryRequired("promotion operation is missing from the journal")
    if operation["state"] != "ACTIVATION_FAILED":
        raise RecoveryRequired("only an ACTIVATION_FAILED operation can finish rollback")
    events = journal.event_history(promotion_id)
    requests = [
        event["payload"].get("details", {})
        for event in events
        if event["event_type"] == "ACTIVATION_REQUESTED"
    ]
    if len(requests) != 1:
        journal.transition(
            promotion_id, "RECOVERY_REQUIRED",
            failure_code="ACTIVATION_REQUEST_EVIDENCE_MISSING",
        )
        raise RecoveryRequired("activation request evidence is missing or ambiguous")

    previous = requests[0].get("expected_previous_release_id")
    if not isinstance(previous, str) or not previous:
        journal.transition(
            promotion_id, "RECOVERY_REQUIRED",
            failure_code="NO_PREVIOUS_RELEASE_FOR_ROLLBACK",
        )
        raise RecoveryRequired("no previous release is recorded for safe rollback")

    try:
        observed = backend.current_release_id()
        if observed != previous:
            backend.restore(previous)
            backend.start(previous)
        else:
            backend.resume(previous)
        health = backend.health_check(previous)
    except Exception:
        health = None

    if (
        isinstance(health, dict)
        and health.get("healthy") is True
        and health.get("release_id") == previous
    ):
        journal.transition(
            promotion_id, "ROLLBACK_COMPLETED",
            details={"recovered_after_crash": True, "restored_release_id": previous},
        )
        return "previous_release_restored"

    journal.transition(
        promotion_id, "RECOVERY_REQUIRED",
        failure_code="SAFE_RUNTIME_NOT_CONFIRMED",
        details={"restored_release_id": previous},
    )
    raise RecoveryRequired("previous runtime could not be confirmed healthy after interrupted rollback")
