"""Install-to-Supervisor orchestration with conservative crash recovery."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from scripts.release.journal import PromotionJournal
from scripts.release.recovery import (
    RecoveryRequired,
    reconcile_failed_activation,
    reconcile_interrupted_activation,
)
from scripts.release.release_flow import ReleaseInstallResult, promote_and_install
from scripts.release.supervisor import ActivationBackend, ActivationResult, activate_runtime


@dataclass(frozen=True)
class DeploymentResult:
    install: ReleaseInstallResult
    activation: ActivationResult | None
    recovery_status: str | None = None


def promote_install_and_activate(
    *,
    journal: PromotionJournal,
    supervisor: ActivationBackend,
    expected_previous_release_id: str | None,
    install_arguments: dict[str, Any],
    drain_timeout_seconds: int = 60,
) -> DeploymentResult:
    """Verify, install, validate and activate one promotion.

    The install operation remains idempotent. A previously validated operation
    proceeds to activation; an interrupted activation is reconciled from the
    Supervisor's observed state instead of blindly switching a second time.
    """
    if "journal" in install_arguments:
        raise ValueError("journal must be supplied only to the orchestration function")
    install = promote_and_install(journal=journal, **install_arguments)
    operation = journal.operation(install.promotion_id)
    if operation is None:
        raise RecoveryRequired("promotion operation disappeared after installation")

    state = operation["state"]
    if state == "ACTIVE":
        active_release = operation["release_id"]
        observed = supervisor.current_release_id()
        if observed != active_release:
            return DeploymentResult(
                install,
                ActivationResult(
                    False, observed, False, True,
                    "journal says ACTIVE but Supervisor points to a different release",
                ),
                "active_state_mismatch",
            )
        try:
            health = supervisor.health_check(active_release)
        except Exception:
            health = None
        if (
            not isinstance(health, dict)
            or health.get("healthy") is not True
            or health.get("release_id") != active_release
        ):
            return DeploymentResult(
                install,
                ActivationResult(
                    False, observed, False, True,
                    "journal says ACTIVE but the active runtime is not healthy",
                ),
                "active_health_unconfirmed",
            )
        return DeploymentResult(install, ActivationResult(True, active_release, False, False))
    if state == "RUNTIME_VALIDATED":
        activation = activate_runtime(
            journal,
            install.promotion_id,
            supervisor,
            expected_previous_release_id=expected_previous_release_id,
            drain_timeout_seconds=drain_timeout_seconds,
        )
        return DeploymentResult(install, activation)
    if state == "ACTIVATION_REQUESTED":
        # The request was durably journaled but activation may not have started.
        # Advance to the recoverable state, then inspect actual Supervisor state.
        journal.transition(install.promotion_id, "ACTIVATING")
        state = "ACTIVATING"
    if state == "ACTIVATING":
        recovery_status = reconcile_interrupted_activation(
            journal, install.promotion_id, supervisor
        )
        current = supervisor.current_release_id()
        if recovery_status == "active_confirmed":
            activation = ActivationResult(True, current, False, False)
        elif recovery_status == "previous_release_restored":
            activation = ActivationResult(False, current, True, False, "interrupted activation was rolled back")
        else:
            activation = ActivationResult(False, current, False, True, "activation recovery requires operator intervention")
        return DeploymentResult(install, activation, recovery_status)

    if state == "ACTIVATION_FAILED":
        try:
            recovery_status = reconcile_failed_activation(
                journal, install.promotion_id, supervisor
            )
            current = supervisor.current_release_id()
            activation = ActivationResult(False, current, True, False, "interrupted rollback was completed")
        except RecoveryRequired as exc:
            recovery_status = "recovery_required"
            current = supervisor.current_release_id()
            activation = ActivationResult(False, current, False, True, str(exc))
        return DeploymentResult(install, activation, recovery_status)

    # Failed, rejected or terminal rollback states are never reactivated by retry.
    return DeploymentResult(install, None, f"not_activatable:{state}")
