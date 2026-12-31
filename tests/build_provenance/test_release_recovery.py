from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from scripts.release.recovery import RecoveryRequired, reconcile_interrupted_activation  # noqa: E402
from tests.build_provenance.test_supervisor_activation import FakeBackend, _accepted_journal  # noqa: E402


def _interrupted(tmp_path: Path, backend: FakeBackend):
    journal, promotion_id = _accepted_journal(tmp_path / "journal.db")
    journal.transition(promotion_id, "ACTIVATION_REQUESTED", details={
        "expected_previous_release_id": "release-old",
        "candidate_release_id": "release-new",
    })
    journal.transition(promotion_id, "ACTIVATING")
    return journal, promotion_id


def test_recovery_confirms_candidate_when_it_is_active_and_healthy(tmp_path: Path) -> None:
    backend = FakeBackend(current="release-new")
    journal, promotion_id = _interrupted(tmp_path, backend)
    assert reconcile_interrupted_activation(journal, promotion_id, backend) == "active_confirmed"
    assert journal.operation(promotion_id)["state"] == "ACTIVE"
    journal.close()


def test_recovery_restores_previous_runtime_when_candidate_is_unhealthy(tmp_path: Path) -> None:
    backend = FakeBackend(current="release-new", candidate_healthy=False)
    journal, promotion_id = _interrupted(tmp_path, backend)
    assert reconcile_interrupted_activation(journal, promotion_id, backend) == "previous_release_restored"
    assert backend.current == "release-old"
    assert journal.operation(promotion_id)["state"] == "ROLLBACK_COMPLETED"
    journal.close()


def test_recovery_fails_closed_when_no_previous_runtime_is_healthy(tmp_path: Path) -> None:
    backend = FakeBackend(current="unknown", candidate_healthy=False)
    journal, promotion_id = _interrupted(tmp_path, backend)
    with pytest.raises(RecoveryRequired):
        reconcile_interrupted_activation(journal, promotion_id, backend)
    assert journal.operation(promotion_id)["state"] == "RECOVERY_REQUIRED"
    journal.close()
