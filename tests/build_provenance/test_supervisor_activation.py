from __future__ import annotations

import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from scripts.release.journal import PromotionJournal  # noqa: E402
from scripts.release.supervisor import activate_runtime  # noqa: E402


class FakeBackend:
    def __init__(self, current: str | None = "release-old", *, candidate_healthy: bool = True, drain_ok: bool = True):
        self.current = current
        self.candidate_healthy = candidate_healthy
        self.drain_ok = drain_ok
        self.calls: list[str] = []

    def current_release_id(self) -> str | None:
        return self.current

    def drain(self, timeout_seconds: int) -> bool:
        self.calls.append("drain")
        return self.drain_ok

    def switch_active(self, release_id: str) -> None:
        self.calls.append("switch")
        self.current = release_id

    def start(self, release_id: str) -> None:
        self.calls.append("start:" + release_id)

    def health_check(self, release_id: str) -> dict:
        self.calls.append("health:" + release_id)
        healthy = self.candidate_healthy if release_id == "release-new" else True
        return {"healthy": healthy, "release_id": release_id}

    def restore(self, release_id: str) -> None:
        self.calls.append("restore")
        self.current = release_id

    def resume(self, release_id: str) -> None:
        self.calls.append("resume")
        self.current = release_id


def _accepted_journal(path: Path) -> tuple[PromotionJournal, str]:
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
    for state in ("STAGING_CREATED", "ARTIFACTS_VERIFIED", "FILES_INSTALLED", "RUNTIME_VALIDATED"):
        journal.transition(payload["promotion_id"], state)
    return journal, payload["promotion_id"]


def test_supervisor_activates_only_after_successful_health_check(tmp_path: Path) -> None:
    journal, promotion_id = _accepted_journal(tmp_path / "journal.db")
    backend = FakeBackend()
    result = activate_runtime(journal, promotion_id, backend, expected_previous_release_id="release-old")
    assert result.success is True
    assert result.active_release_id == "release-new"
    assert journal.operation(promotion_id)["state"] == "ACTIVE"
    assert journal.head(journal._target_key({
        "repository": {"repository_id": "1514120608"},
        "target": {"environment": "production", "os": "linux", "architecture": "x86_64"},
    }))["active_release_id"] == "release-new"
    journal.close()


def test_supervisor_rolls_back_when_candidate_health_check_fails(tmp_path: Path) -> None:
    journal, promotion_id = _accepted_journal(tmp_path / "journal.db")
    backend = FakeBackend(candidate_healthy=False)
    result = activate_runtime(journal, promotion_id, backend, expected_previous_release_id="release-old")
    assert result.success is False
    assert result.rolled_back is True
    assert result.active_release_id == "release-old"
    assert journal.operation(promotion_id)["state"] == "ROLLBACK_COMPLETED"
    journal.close()


def test_supervisor_requires_recovery_when_no_previous_release_exists(tmp_path: Path) -> None:
    journal, promotion_id = _accepted_journal(tmp_path / "journal.db")
    backend = FakeBackend(current=None, candidate_healthy=False)
    result = activate_runtime(journal, promotion_id, backend, expected_previous_release_id=None)
    assert result.recovery_required is True
    assert journal.operation(promotion_id)["state"] == "RECOVERY_REQUIRED"
    journal.close()


def test_supervisor_rejects_stale_previous_release_expectation(tmp_path: Path) -> None:
    journal, promotion_id = _accepted_journal(tmp_path / "journal.db")
    backend = FakeBackend(current="release-other")
    with pytest.raises(ValueError, match="active release changed"):
        activate_runtime(journal, promotion_id, backend, expected_previous_release_id="release-old")
    assert journal.operation(promotion_id)["state"] == "RUNTIME_VALIDATED"
    journal.close()
