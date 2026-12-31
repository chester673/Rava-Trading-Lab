from __future__ import annotations

import sys
import uuid
import pytest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from scripts.release import deployment  # noqa: E402
from scripts.release.journal import PromotionJournal  # noqa: E402
from scripts.release.release_flow import ReleaseInstallResult  # noqa: E402


class Backend:
    def __init__(self, current: str | None, healthy: bool = True):
        self.current = current
        self.healthy = healthy

    def current_release_id(self):
        return self.current

    def drain(self, timeout_seconds):
        return True

    def switch_active(self, release_id):
        self.current = release_id

    def start(self, release_id):
        self.current = release_id

    def health_check(self, release_id):
        return {"healthy": self.healthy if release_id == "release-new" else True, "release_id": release_id}

    def restore(self, release_id):
        self.current = release_id

    def resume(self, release_id):
        self.current = release_id


def _journal(path: Path, state: str):
    now = datetime.now(timezone.utc).replace(microsecond=0)
    payload = {
        "schema": "rava.promotion-envelope/v1",
        "promotion_id": str(uuid.uuid4()),
        "sequence": 1,
        "target": {"environment": "production", "os": "linux", "architecture": "x86_64"},
        "repository": {
            "repository_id": "1514120608",
            "repository": "chester673/Rava-Trading-Lab",
            "source_commit": "0123456789abcdef0123456789abcdef01234567",
        },
        "release_id": "release-new",
        "digests": {
            "manifest_sha256": "a" * 64,
            "bundle_sha256": "b" * 64,
            "verification_report_sha256": "c" * 64,
            "verifier_sha256": "d" * 64,
            "verification_policy_sha256": "e" * 64,
            "trust_policy_sha256": "f" * 64,
        },
        "trust_epoch": 1,
        "issued_at_utc": now.isoformat().replace("+00:00", "Z"),
        "expires_at_utc": (now + timedelta(hours=1)).isoformat().replace("+00:00", "Z"),
        "previous_envelope_sha256": None,
        "key_id": "operator-key-1",
        "algorithm": "Ed25519",
    }
    journal = PromotionJournal(path)
    journal.accept(payload, "f" * 64)
    for next_state in ("STAGING_CREATED", "ARTIFACTS_VERIFIED", "FILES_INSTALLED", "RUNTIME_VALIDATED"):
        journal.transition(payload["promotion_id"], next_state)
    if state in {"ACTIVATION_REQUESTED", "ACTIVATING", "ACTIVATION_FAILED", "ACTIVE"}:
        journal.transition(payload["promotion_id"], "ACTIVATION_REQUESTED", details={
            "expected_previous_release_id": "release-old",
            "candidate_release_id": "release-new",
        })
    if state in {"ACTIVATING", "ACTIVATION_FAILED", "ACTIVE"}:
        journal.transition(payload["promotion_id"], "ACTIVATING")
    if state == "ACTIVATION_FAILED":
        journal.transition(payload["promotion_id"], "ACTIVATION_FAILED", failure_code="SIMULATED_CRASH")
    if state == "ACTIVE":
        journal.transition(payload["promotion_id"], "ACTIVE")
    return journal, payload["promotion_id"]


def _install_result(promotion_id: str):
    return ReleaseInstallResult("runtime_validated", promotion_id, "f" * 64, Path("/releases/release-new"))


def _preflight_report(*, warn=0, fail=0):
    checks = [
        {"id": f"pass-{index}", "status": "PASS", "message": "fixture pass"}
        for index in range(4)
    ]
    checks.extend(
        {"id": f"warn-{index}", "status": "WARN", "message": "fixture warning"}
        for index in range(warn)
    )
    checks.extend(
        {"id": f"fail-{index}", "status": "FAIL", "message": "fixture failure"}
        for index in range(fail)
    )
    return {
        "schema": "rava.host-preflight/v1",
        "summary": {"pass": 4, "warn": warn, "fail": fail},
        "checks": checks,
    }


def _allow_host_preflight(monkeypatch, report=None):
    selected = report if report is not None else _preflight_report()
    monkeypatch.setattr(deployment, "run_preflight", lambda path: selected, raising=False)


def test_orchestration_activates_a_runtime_validated_install(tmp_path, monkeypatch):
    _allow_host_preflight(monkeypatch)
    journal, promotion_id = _journal(tmp_path / "journal.db", "RUNTIME_VALIDATED")
    monkeypatch.setattr(deployment, "promote_and_install", lambda **kwargs: _install_result(promotion_id))
    result = deployment.promote_install_and_activate(
        journal=journal, supervisor=Backend("release-old"),
        expected_previous_release_id="release-old", install_arguments={},
    )
    assert result.activation is not None and result.activation.success
    assert journal.operation(promotion_id)["state"] == "ACTIVE"
    journal.close()


def test_orchestration_recovers_interrupted_activation_without_repeating_switch(tmp_path, monkeypatch):
    _allow_host_preflight(monkeypatch)
    journal, promotion_id = _journal(tmp_path / "journal.db", "ACTIVATING")
    monkeypatch.setattr(deployment, "promote_and_install", lambda **kwargs: _install_result(promotion_id))
    backend = Backend("release-new")
    result = deployment.promote_install_and_activate(
        journal=journal, supervisor=backend,
        expected_previous_release_id="release-old", install_arguments={},
    )
    assert result.recovery_status == "active_confirmed"
    assert result.activation is not None and result.activation.success
    assert journal.operation(promotion_id)["state"] == "ACTIVE"
    journal.close()


def test_orchestration_rolls_back_when_recovery_observes_unhealthy_candidate(tmp_path, monkeypatch):
    _allow_host_preflight(monkeypatch)
    journal, promotion_id = _journal(tmp_path / "journal.db", "ACTIVATION_REQUESTED")
    monkeypatch.setattr(deployment, "promote_and_install", lambda **kwargs: _install_result(promotion_id))
    backend = Backend("release-new", healthy=False)
    result = deployment.promote_install_and_activate(
        journal=journal, supervisor=backend,
        expected_previous_release_id="release-old", install_arguments={},
    )
    assert result.recovery_status == "previous_release_restored"
    assert backend.current == "release-old"
    assert journal.operation(promotion_id)["state"] == "ROLLBACK_COMPLETED"
    journal.close()


def test_active_journal_state_is_not_trusted_when_supervisor_points_elsewhere(tmp_path, monkeypatch):
    _allow_host_preflight(monkeypatch)
    journal, promotion_id = _journal(tmp_path / "journal.db", "ACTIVE")
    monkeypatch.setattr(deployment, "promote_and_install", lambda **kwargs: _install_result(promotion_id))
    backend = Backend("release-old")
    result = deployment.promote_install_and_activate(
        journal=journal, supervisor=backend,
        expected_previous_release_id="release-old", install_arguments={},
    )
    assert result.recovery_status == "active_state_mismatch"
    assert result.activation is not None and result.activation.recovery_required
    assert backend.current == "release-old"
    assert journal.operation(promotion_id)["state"] == "ACTIVE"
    journal.close()


def test_orchestration_finishes_rollback_interrupted_after_failure_record(tmp_path, monkeypatch):
    _allow_host_preflight(monkeypatch)
    journal, promotion_id = _journal(tmp_path / "journal.db", "ACTIVATION_FAILED")
    monkeypatch.setattr(deployment, "promote_and_install", lambda **kwargs: _install_result(promotion_id))
    backend = Backend("release-new", healthy=False)
    result = deployment.promote_install_and_activate(
        journal=journal, supervisor=backend,
        expected_previous_release_id="release-old", install_arguments={},
    )
    assert result.recovery_status == "previous_release_restored"
    assert result.activation is not None and result.activation.rolled_back
    assert backend.current == "release-old"
    assert journal.operation(promotion_id)["state"] == "ROLLBACK_COMPLETED"
    journal.close()


def test_orchestration_never_reactivates_terminal_active_operation(tmp_path, monkeypatch):
    _allow_host_preflight(monkeypatch)
    journal, promotion_id = _journal(tmp_path / "journal.db", "ACTIVE")
    monkeypatch.setattr(deployment, "promote_and_install", lambda **kwargs: _install_result(promotion_id))
    backend = Backend("release-new")
    result = deployment.promote_install_and_activate(
        journal=journal, supervisor=backend,
        expected_previous_release_id="release-old", install_arguments={},
    )
    assert result.activation is not None and result.activation.success
    assert backend.current == "release-new"
    journal.close()

def test_host_preflight_failure_blocks_install_before_any_deployment_side_effect(tmp_path, monkeypatch):
    journal, promotion_id = _journal(tmp_path / "journal.db", "RUNTIME_VALIDATED")
    report = {
        "schema": "rava.host-preflight/v1",
        "summary": {"pass": 0, "warn": 0, "fail": 1},
        "checks": [{"id": "identity.file", "status": "FAIL", "message": "wrong owner"}],
    }
    monkeypatch.setattr(deployment, "run_preflight", lambda path: report, raising=False)
    install_calls = []
    monkeypatch.setattr(
        deployment, "promote_and_install",
        lambda **kwargs: install_calls.append(kwargs) or _install_result(promotion_id),
    )

    with pytest.raises(RuntimeError, match="preflight"):
        deployment.promote_install_and_activate(
            journal=journal, supervisor=Backend("release-old"),
            expected_previous_release_id="release-old", install_arguments={},
        )

    assert install_calls == []
    assert journal.operation(promotion_id)["state"] == "RUNTIME_VALIDATED"
    journal.close()

def test_malformed_preflight_summary_fails_closed_before_install(tmp_path, monkeypatch):
    journal, promotion_id = _journal(tmp_path / "journal.db", "RUNTIME_VALIDATED")
    _allow_host_preflight(
        monkeypatch,
        {
            "schema": "rava.host-preflight/v1",
            "summary": {"pass": 4, "warn": False, "fail": 0},
            "checks": [],
        },
    )
    install_calls = []
    monkeypatch.setattr(
        deployment, "promote_and_install",
        lambda **kwargs: install_calls.append(kwargs) or _install_result(promotion_id),
    )

    with pytest.raises(RuntimeError, match="preflight"):
        deployment.promote_install_and_activate(
            journal=journal, supervisor=Backend("release-old"),
            expected_previous_release_id="release-old", install_arguments={},
        )

    assert install_calls == []
    assert journal.operation(promotion_id)["state"] == "RUNTIME_VALIDATED"
    journal.close()


def test_warn_only_preflight_proceeds_and_report_is_retained(tmp_path, monkeypatch):
    report = _preflight_report(warn=2)
    _allow_host_preflight(monkeypatch, report)
    journal, promotion_id = _journal(tmp_path / "journal.db", "RUNTIME_VALIDATED")
    monkeypatch.setattr(deployment, "promote_and_install", lambda **kwargs: _install_result(promotion_id))

    result = deployment.promote_install_and_activate(
        journal=journal, supervisor=Backend("release-old"),
        expected_previous_release_id="release-old", install_arguments={},
    )

    assert result.activation is not None and result.activation.success
    assert result.host_preflight_report == report
    journal.close()


def test_host_preflight_failure_blocks_interrupted_activation_recovery(tmp_path, monkeypatch):
    report = _preflight_report(fail=1)
    _allow_host_preflight(monkeypatch, report)
    journal, promotion_id = _journal(tmp_path / "journal.db", "ACTIVATING")
    install_calls = []
    monkeypatch.setattr(
        deployment, "promote_and_install",
        lambda **kwargs: install_calls.append(kwargs) or _install_result(promotion_id),
    )

    with pytest.raises(RuntimeError, match="preflight"):
        deployment.promote_install_and_activate(
            journal=journal, supervisor=Backend("release-new"),
            expected_previous_release_id="release-old", install_arguments={},
        )

    assert install_calls == []
    assert journal.operation(promotion_id)["state"] == "ACTIVATING"
    journal.close()

def test_unhashable_preflight_status_is_reported_as_a_closed_failure(tmp_path, monkeypatch):
    _allow_host_preflight(
        monkeypatch,
        {
            "schema": "rava.host-preflight/v1",
            "summary": {"pass": 0, "warn": 0, "fail": 0},
            "checks": [{"id": "unit.syntax", "status": [], "message": "malformed"}],
        },
    )
    journal, promotion_id = _journal(tmp_path / "journal.db", "RUNTIME_VALIDATED")
    install_calls = []
    monkeypatch.setattr(
        deployment, "promote_and_install",
        lambda **kwargs: install_calls.append(kwargs) or _install_result(promotion_id),
    )

    with pytest.raises(deployment.HostPreflightFailed, match="malformed check"):
        deployment.promote_install_and_activate(
            journal=journal, supervisor=Backend("release-old"),
            expected_previous_release_id="release-old", install_arguments={},
        )

    assert install_calls == []
    assert journal.operation(promotion_id)["state"] == "RUNTIME_VALIDATED"
    journal.close()

