from __future__ import annotations

import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from scripts.release.journal import PromotionJournal  # noqa: E402
from scripts.release.recovery import RecoveryRequired, reconcile_interrupted_activation  # noqa: E402


class FakeBackend:
    def __init__(self, current: str | None, candidate_healthy: bool = True):
        self.current = current
        self.candidate_healthy = candidate_healthy

    def current_release_id(self):
        return self.current

    def health_check(self, release_id: str):
        healthy = self.candidate_healthy if release_id == "release-new" else True
        return {"healthy": healthy, "release_id": release_id}

    def restore(self, release_id: str):
        self.current = release_id

    def start(self, release_id: str):
        self.current = release_id

    def resume(self, release_id: str):
        self.current = release_id


def _interrupted(tmp_path: Path, backend: FakeBackend, previous: str | None = "release-old"):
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
    journal = PromotionJournal(tmp_path / "journal.db")
    journal.accept(payload, "f" * 64)
    for state in ("STAGING_CREATED", "ARTIFACTS_VERIFIED", "FILES_INSTALLED", "RUNTIME_VALIDATED"):
        journal.transition(payload["promotion_id"], state)
    journal.transition(payload["promotion_id"], "ACTIVATION_REQUESTED", details={
        "expected_previous_release_id": previous,
        "candidate_release_id": "release-new",
    })
    journal.transition(payload["promotion_id"], "ACTIVATING")
    return journal, payload["promotion_id"]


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


def test_recovery_fails_closed_when_no_previous_runtime_exists(tmp_path: Path) -> None:
    backend = FakeBackend(current=None, candidate_healthy=False)
    journal, promotion_id = _interrupted(tmp_path, backend, previous=None)
    with pytest.raises(RecoveryRequired):
        reconcile_interrupted_activation(journal, promotion_id, backend)
    assert journal.operation(promotion_id)["state"] == "RECOVERY_REQUIRED"
    journal.close()
