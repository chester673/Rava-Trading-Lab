from __future__ import annotations

import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from scripts.release.canonical_json import canonicalize
from scripts.release.checkpoint import (
    CheckpointError,
    VerifiedCheckpoint,
    create_checkpoint,
    reconcile_checkpoint,
    require_checkpoint_allows_promotion,
    verify_checkpoint,
)
from scripts.release.journal import PromotionJournal
from scripts.release.promotion import envelope_digest


def _active_journal(path: Path) -> tuple[PromotionJournal, str]:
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
        "release_id": "release-active",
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
        "key_id": "operator-key",
        "algorithm": "Ed25519",
    }
    operator = Ed25519PrivateKey.generate()
    signature = operator.sign(b"RAVA-PROMOTION-ENVELOPE-V1\x00" + canonicalize(payload))
    digest = envelope_digest(payload, signature)
    journal = PromotionJournal(path)
    journal.accept(payload, digest)
    for state in ("STAGING_CREATED", "ARTIFACTS_VERIFIED", "FILES_INSTALLED", "RUNTIME_VALIDATED", "ACTIVATION_REQUESTED", "ACTIVATING", "ACTIVE"):
        journal.transition(payload["promotion_id"], state)
    return journal, journal.target_key(payload)


def _pem_pair():
    private = Ed25519PrivateKey.generate()
    private_pem = private.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    public_pem = private.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return private_pem, public_pem


def test_signed_checkpoint_verifies_and_matches_local_journal(tmp_path: Path) -> None:
    journal, target_key = _active_journal(tmp_path / "journal.db")
    private_pem, public_pem = _pem_pair()
    now = datetime.now(timezone.utc).replace(microsecond=0)
    issued = now.isoformat().replace("+00:00", "Z")
    payload, signature = create_checkpoint(
        journal,
        target_key,
        trust_epoch=1,
        issued_at_utc=issued,
        private_key_pem=private_pem,
    )
    verified = verify_checkpoint(
        payload,
        signature,
        public_pem,
        expected_target_key=target_key,
        minimum_trust_epoch=1,
        now_utc=now,
    )
    assert len(verified.digest) == 64
    reconcile_checkpoint(journal, verified)
    journal.close()


def test_checkpoint_reconciles_one_accepted_interrupted_successor(tmp_path: Path) -> None:
    journal, target_key = _active_journal(tmp_path / "journal.db")
    private_pem, public_pem = _pem_pair()
    now = datetime.now(timezone.utc).replace(microsecond=0)
    payload, signature = create_checkpoint(
        journal, target_key, trust_epoch=1,
        issued_at_utc=now.isoformat().replace("+00:00", "Z"),
        private_key_pem=private_pem,
    )
    verified = verify_checkpoint(
        payload, signature, public_pem, expected_target_key=target_key,
        minimum_trust_epoch=1, now_utc=now,
    )
    head = journal.head(target_key)
    successor = {
        "schema": "rava.promotion-envelope/v1",
        "promotion_id": str(uuid.uuid4()),
        "sequence": head["last_sequence"] + 1,
        "target": {"environment": "production", "os": "linux", "architecture": "x86_64"},
        "repository": {
            "repository_id": "1514120608",
            "repository": "chester673/Rava-Trading-Lab",
            "source_commit": "1123456789abcdef0123456789abcdef01234567",
        },
        "release_id": "release-next",
        "digests": {
            "manifest_sha256": "1" * 64, "bundle_sha256": "2" * 64,
            "verification_report_sha256": "3" * 64, "verifier_sha256": "4" * 64,
            "verification_policy_sha256": "5" * 64, "trust_policy_sha256": "6" * 64,
        },
        "trust_epoch": 1,
        "issued_at_utc": now.isoformat().replace("+00:00", "Z"),
        "expires_at_utc": (now + timedelta(hours=1)).isoformat().replace("+00:00", "Z"),
        "previous_envelope_sha256": head["last_envelope_digest"],
        "key_id": "operator-key",
        "algorithm": "Ed25519",
    }
    journal.accept(successor, "7" * 64)
    reconcile_checkpoint(journal, verified)
    journal.close()


def test_journal_rejects_second_successor_while_first_is_unresolved(tmp_path: Path) -> None:
    journal, target_key = _active_journal(tmp_path / "journal.db")
    head = journal.head(target_key)
    current = journal.operation_at(target_key, head["last_sequence"])
    successor = {
        "schema": "rava.promotion-envelope/v1",
        "promotion_id": str(uuid.uuid4()),
        "sequence": head["last_sequence"] + 1,
        "target": {"environment": "production", "os": "linux", "architecture": "x86_64"},
        "repository": {
            "repository_id": "1514120608",
            "repository": "chester673/Rava-Trading-Lab",
            "source_commit": "2123456789abcdef0123456789abcdef01234567",
        },
        "release_id": "release-pending",
        "digests": {
            "manifest_sha256": "1" * 64, "bundle_sha256": "2" * 64,
            "verification_report_sha256": "3" * 64, "verifier_sha256": "4" * 64,
            "verification_policy_sha256": "5" * 64, "trust_policy_sha256": "6" * 64,
        },
        "trust_epoch": 1,
        "issued_at_utc": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "expires_at_utc": (datetime.now(timezone.utc) + timedelta(hours=1)).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "previous_envelope_sha256": head["last_envelope_digest"],
        "key_id": "operator-key",
        "algorithm": "Ed25519",
    }
    # The first successor is accepted but remains unresolved; a second chain advance is forbidden.
    journal.accept(successor, "7" * 64)
    second = dict(successor)
    second["promotion_id"] = str(uuid.uuid4())
    second["sequence"] += 1
    second["release_id"] = "release-after-pending"
    second["previous_envelope_sha256"] = "7" * 64
    with pytest.raises(ValueError, match="previous promotion must be completed"):
        journal.accept(second, "8" * 64)
    journal.close()


def test_checkpoint_signer_refuses_corrupt_local_event_chain(tmp_path: Path) -> None:
    journal, target_key = _active_journal(tmp_path / "journal.db")
    private_pem, _ = _pem_pair()
    now = datetime.now(timezone.utc).replace(microsecond=0)
    journal.connection.execute("DROP TRIGGER promotion_events_no_update")
    journal.connection.execute(
        "UPDATE promotion_events SET event_payload=? WHERE event_id=(SELECT MIN(event_id) FROM promotion_events)",
        (b"{}",),
    )
    with pytest.raises(CheckpointError, match="invalid Promotion Journal event chain"):
        create_checkpoint(
            journal, target_key, trust_epoch=1,
            issued_at_utc=now.isoformat().replace("+00:00", "Z"),
            private_key_pem=private_pem,
        )
    journal.close()


def test_checkpoint_rejects_tampering_wrong_target_and_old_epoch(tmp_path: Path) -> None:
    journal, target_key = _active_journal(tmp_path / "journal.db")
    private_pem, public_pem = _pem_pair()
    now = datetime.now(timezone.utc).replace(microsecond=0)
    issued = now.isoformat().replace("+00:00", "Z")
    payload, signature = create_checkpoint(
        journal, target_key, trust_epoch=2, issued_at_utc=issued, private_key_pem=private_pem
    )
    altered = dict(payload)
    altered["sequence"] = 2
    with pytest.raises(CheckpointError, match="signature verification failed"):
        verify_checkpoint(altered, signature, public_pem, expected_target_key=target_key, minimum_trust_epoch=1, now_utc=now)
    with pytest.raises(CheckpointError, match="target"):
        verify_checkpoint(payload, signature, public_pem, expected_target_key="0" * 64, minimum_trust_epoch=1, now_utc=now)
    with pytest.raises(CheckpointError, match="epoch rollback"):
        verify_checkpoint(payload, signature, public_pem, expected_target_key=target_key, minimum_trust_epoch=3, now_utc=now)
    journal.close()


def test_checkpoint_detects_local_journal_rollback(tmp_path: Path) -> None:
    journal, target_key = _active_journal(tmp_path / "journal.db")
    private_pem, public_pem = _pem_pair()
    now = datetime.now(timezone.utc).replace(microsecond=0)
    issued = now.isoformat().replace("+00:00", "Z")
    payload, signature = create_checkpoint(
        journal, target_key, trust_epoch=1, issued_at_utc=issued, private_key_pem=private_pem
    )
    verified = verify_checkpoint(
        payload, signature, public_pem, expected_target_key=target_key,
        minimum_trust_epoch=1, now_utc=now,
    )
    journal.connection.execute("DELETE FROM promotion_heads WHERE target_key=?", (target_key,))
    with pytest.raises(CheckpointError, match="older than the external checkpoint"):
        reconcile_checkpoint(journal, verified)
    journal.close()


def test_checkpoint_rejects_stale_external_snapshot(tmp_path: Path) -> None:
    journal, target_key = _active_journal(tmp_path / "journal.db")
    private_pem, public_pem = _pem_pair()
    now = datetime.now(timezone.utc).replace(microsecond=0)
    stale_issued = (now - timedelta(days=2)).isoformat().replace("+00:00", "Z")
    payload, signature = create_checkpoint(
        journal, target_key, trust_epoch=1, issued_at_utc=stale_issued, private_key_pem=private_pem
    )
    with pytest.raises(CheckpointError, match="stale"):
        verify_checkpoint(
            payload,
            signature,
            public_pem,
            expected_target_key=target_key,
            minimum_trust_epoch=1,
            now_utc=now,
            maximum_age_seconds=86_400,
        )
    journal.close()


def test_verified_checkpoint_wrapper_rejects_forgery_and_mutation(tmp_path: Path) -> None:
    with pytest.raises(CheckpointError, match="must come from verify_checkpoint"):
        VerifiedCheckpoint(document={}, signature=b"\\x00" * 64, digest="a" * 64, payload_sha256="b" * 64, _verification_token=None)

    journal, target_key = _active_journal(tmp_path / "journal.db")
    private_pem, public_pem = _pem_pair()
    now = datetime.now(timezone.utc).replace(microsecond=0)
    payload, signature = create_checkpoint(
        journal,
        target_key,
        trust_epoch=1,
        issued_at_utc=now.isoformat().replace("+00:00", "Z"),
        private_key_pem=private_pem,
    )
    verified = verify_checkpoint(
        payload, signature, public_pem, expected_target_key=target_key,
        minimum_trust_epoch=1, now_utc=now,
    )
    verified.document["sequence"] = 2
    with pytest.raises(CheckpointError, match="modified after signature verification"):
        reconcile_checkpoint(journal, verified)
    with pytest.raises(CheckpointError, match="modified after signature verification"):
        require_checkpoint_allows_promotion(journal, verified, str(uuid.uuid4()))

    # The record digest is part of the verified evidence too; reject tampering
    # even when the parsed payload itself still matches its verified hash.
    verified.document["sequence"] = 1
    object.__setattr__(verified, "digest", "0" * 64)
    with pytest.raises(CheckpointError, match="record digest was modified"):
        require_checkpoint_allows_promotion(journal, verified, str(uuid.uuid4()))
    journal.close()

def test_checkpoint_reconciles_rollback_completed_successor_before_checkpoint_refresh(tmp_path: Path) -> None:
    journal, target_key = _active_journal(tmp_path / "journal.db")
    private_pem, public_pem = _pem_pair()
    now = datetime.now(timezone.utc).replace(microsecond=0)
    payload, signature = create_checkpoint(
        journal, target_key, trust_epoch=1,
        issued_at_utc=now.isoformat().replace("+00:00", "Z"),
        private_key_pem=private_pem,
    )
    verified = verify_checkpoint(
        payload, signature, public_pem, expected_target_key=target_key,
        minimum_trust_epoch=1, now_utc=now,
    )
    head = journal.head(target_key)
    successor = {
        "schema": "rava.promotion-envelope/v1",
        "promotion_id": str(uuid.uuid4()),
        "sequence": head["last_sequence"] + 1,
        "target": {"environment": "production", "os": "linux", "architecture": "x86_64"},
        "repository": {
            "repository_id": "1514120608",
            "repository": "chester673/Rava-Trading-Lab",
            "source_commit": "3123456789abcdef0123456789abcdef01234567",
        },
        "release_id": "release-rolled-back",
        "digests": {
            "manifest_sha256": "1" * 64, "bundle_sha256": "2" * 64,
            "verification_report_sha256": "3" * 64, "verifier_sha256": "4" * 64,
            "verification_policy_sha256": "5" * 64, "trust_policy_sha256": "6" * 64,
        },
        "trust_epoch": 1,
        "issued_at_utc": now.isoformat().replace("+00:00", "Z"),
        "expires_at_utc": (now + timedelta(hours=1)).isoformat().replace("+00:00", "Z"),
        "previous_envelope_sha256": head["last_envelope_digest"],
        "key_id": "operator-key",
        "algorithm": "Ed25519",
    }
    promotion_id = successor["promotion_id"]
    journal.accept(successor, "7" * 64)
    for state in (
        "STAGING_CREATED", "ARTIFACTS_VERIFIED", "FILES_INSTALLED",
        "RUNTIME_VALIDATED",
    ):
        journal.transition(promotion_id, state)
    journal.transition(
        promotion_id, "ACTIVATION_REQUESTED",
        details={"expected_previous_release_id": "release-active"},
    )
    journal.transition(promotion_id, "ACTIVATING")
    journal.transition(promotion_id, "ACTIVATION_FAILED", failure_code="TEST_ROLLBACK")
    journal.transition(promotion_id, "ROLLBACK_COMPLETED")

    # The old signed checkpoint remains authoritative until the external
    # checkpoint writer publishes the completed rollback successor.
    reconcile_checkpoint(journal, verified)
    with pytest.raises(
        CheckpointError, match="refreshed before accepting a different promotion"
    ):
        require_checkpoint_allows_promotion(journal, verified, str(uuid.uuid4()))
    # Retrying the same completed rollback remains idempotently recognizable.
    require_checkpoint_allows_promotion(journal, verified, promotion_id)
    journal.close()
