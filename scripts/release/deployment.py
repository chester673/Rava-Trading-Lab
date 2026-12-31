"""Install-to-Supervisor orchestration with conservative crash recovery."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from scripts.release.journal import PromotionJournal
from scripts.release.host_preflight import run_preflight
from scripts.release.recovery import (
    RecoveryRequired,
    reconcile_failed_activation,
    reconcile_interrupted_activation,
)
from scripts.release.release_flow import ReleaseInstallResult, promote_and_install
from scripts.release.supervisor import ActivationBackend, ActivationResult, activate_runtime


class HostPreflightFailed(RuntimeError):
    """Raised when the target host is not proven ready for release promotion."""

    def __init__(self, report: dict[str, Any] | None, message: str):
        self.report = report
        super().__init__(message)


@dataclass(frozen=True)
class DeploymentResult:
    install: ReleaseInstallResult
    activation: ActivationResult | None
    recovery_status: str | None = None
    host_preflight_report: dict[str, Any] | None = None


def _require_host_preflight() -> dict[str, Any]:
    config_path = Path("/etc/rava/supervisor.json")
    try:
        report = run_preflight(config_path)
    except Exception as exc:
        raise HostPreflightFailed(None, f"host preflight execution failed: {exc}") from exc

    if not isinstance(report, dict) or set(report) != {"schema", "summary", "checks"}:
        raise HostPreflightFailed(report if isinstance(report, dict) else None, "host preflight report is malformed")
    if report.get("schema") != "rava.host-preflight/v1":
        raise HostPreflightFailed(report, "host preflight report schema is unsupported")

    checks = report.get("checks")
    summary = report.get("summary")
    if not isinstance(checks, list) or not isinstance(summary, dict) or set(summary) != {"pass", "warn", "fail"}:
        raise HostPreflightFailed(report, "host preflight report summary is malformed")

    observed = {"pass": 0, "warn": 0, "fail": 0}
    for check in checks:
        status = check.get("status") if isinstance(check, dict) else None
        if not isinstance(status, str) or status not in {"PASS", "WARN", "FAIL"}:
            raise HostPreflightFailed(report, "host preflight report contains a malformed check")
        observed[status.lower()] += 1

    for key, count in summary.items():
        if type(count) is not int or count < 0 or count != observed[key]:
            raise HostPreflightFailed(report, "host preflight report counts are malformed or inconsistent")

    if summary["fail"]:
        raise HostPreflightFailed(report, f"host preflight blocked release promotion: {summary['fail']} FAIL checks")
    return report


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
    host_preflight_report = _require_host_preflight()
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
                host_preflight_report,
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
                host_preflight_report,
            )
        return DeploymentResult(install, ActivationResult(True, active_release, False, False), host_preflight_report=host_preflight_report)
    if state == "RUNTIME_VALIDATED":
        activation = activate_runtime(
            journal,
            install.promotion_id,
            supervisor,
            expected_previous_release_id=expected_previous_release_id,
            drain_timeout_seconds=drain_timeout_seconds,
        )
        return DeploymentResult(install, activation, host_preflight_report=host_preflight_report)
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
        return DeploymentResult(install, activation, recovery_status, host_preflight_report)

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
        return DeploymentResult(install, activation, recovery_status, host_preflight_report)

    # Failed, rejected or terminal rollback states are never reactivated by retry.
    return DeploymentResult(install, None, f"not_activatable:{state}", host_preflight_report)
