from __future__ import annotations

import copy
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from scripts.release.journal import PromotionConflict, PromotionJournal  # noqa: E402
from scripts.release.promotion import envelope_digest, sign_payload  # noqa: E402
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def _payload(sequence: int = 1, previous: str | None = None) -> dict:
    now = datetime.now(timezone.utc).replace(microsecond=0)
    return {
        "schema": "rava.promotion-envelope/v1",
        "promotion_id": str(uuid.uuid4()),
        "sequence": sequence,
        "target": {"environment": "production", "os": "linux", "architecture": "x86_64"},
        "repository": {
            "repository_id": "1514120608",
            "repository": "chester673/Rava-Trading-Lab",
            "source_commit": "0123456789abcdef0123456789abcdef01234567",
        },
        "release_id": f"release-{sequence}",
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
        "previous_envelope_sha256": previous,
        "key_id": "operator-key-1",
        "algorithm": "Ed25519",
    }


def _signed(payload: dict) -> str:
    private = Ed25519PrivateKey.generate()
    signature = private.sign(b"RAVA-PROMOTION-ENVELOPE-V1\x00" + __import__(
        "scripts.release.canonical_json", fromlist=["canonicalize"]
    ).canonicalize(payload))
    return envelope_digest(payload, signature)


def test_journal_acceptance_is_idempotent_and_advances_head(tmp_path: Path) -> None:
    payload = _payload()
    digest = _signed(payload)
    with PromotionJournal(tmp_path / "state" / "journal.db") as journal:
        assert journal.accept(payload, digest) == "accepted"
        assert journal.accept(payload, digest) == "idempotent"
        target_key = journal.target_key(payload)
        head = journal.head(target_key)
        assert head["last_sequence"] == 1
        assert head["last_envelope_digest"] == digest
        assert journal.verify_event_chain()


def test_journal_rejects_promotion_id_conflict_and_sequence_replay(tmp_path: Path) -> None:
    payload = _payload()
    digest = _signed(payload)
    with PromotionJournal(tmp_path / "journal.db") as journal:
        journal.accept(payload, digest)
        altered = copy.deepcopy(payload)
        altered["release_id"] = "different"
        with pytest.raises(PromotionConflict, match="promotion_id"):
            journal.accept(altered, "f" * 64)
        replay = _payload(sequence=1)
        with pytest.raises(PromotionConflict, match="replay or rollback"):
            journal.accept(replay, _signed(replay))


def test_journal_requires_contiguous_chain_and_previous_digest(tmp_path: Path) -> None:
    first = _payload()
    first_digest = _signed(first)
    with PromotionJournal(tmp_path / "journal.db") as journal:
        journal.accept(first, first_digest)
        gap = _payload(sequence=3, previous=first_digest)
        with pytest.raises(PromotionConflict, match="gap"):
            journal.accept(gap, _signed(gap))
        wrong_link = _payload(sequence=2, previous="f" * 64)
        with pytest.raises(PromotionConflict, match="previous envelope"):
            journal.accept(wrong_link, _signed(wrong_link))
        for state in (
            "STAGING_CREATED", "ARTIFACTS_VERIFIED", "FILES_INSTALLED",
            "RUNTIME_VALIDATED", "ACTIVATION_REQUESTED", "ACTIVATING", "ACTIVE",
        ):
            journal.transition(first["promotion_id"], state)
        second = _payload(sequence=2, previous=first_digest)
        assert journal.accept(second, _signed(second)) == "accepted"


def test_journal_enforces_state_transitions_and_active_release(tmp_path: Path) -> None:
    payload = _payload()
    digest = _signed(payload)
    with PromotionJournal(tmp_path / "journal.db") as journal:
        journal.accept(payload, digest)
        with pytest.raises(PromotionConflict, match="invalid promotion state"):
            journal.transition(payload["promotion_id"], "ACTIVE")
        for state in (
            "STAGING_CREATED", "ARTIFACTS_VERIFIED", "FILES_INSTALLED",
            "RUNTIME_VALIDATED", "ACTIVATION_REQUESTED", "ACTIVATING", "ACTIVE",
        ):
            journal.transition(payload["promotion_id"], state)
        operation = journal.operation(payload["promotion_id"])
        assert operation["state"] == "ACTIVE"
        assert journal.head(journal.target_key(payload))["active_release_id"] == payload["release_id"]
        assert journal.verify_event_chain()


def test_journal_events_are_append_only(tmp_path: Path) -> None:
    payload = _payload()
    digest = _signed(payload)
    with PromotionJournal(tmp_path / "journal.db") as journal:
        journal.accept(payload, digest)
        with pytest.raises(Exception, match="append-only"):
            journal.connection.execute("DELETE FROM promotion_events")


@pytest.mark.parametrize(
    ("column", "replacement"),
    [
        ("release_id", "attacker-controlled-release"),
        ("state", "ACTIVE"),
        ("sequence", 99),
        ("target_key", "0" * 64),
        ("envelope_digest", "f" * 64),
    ],
)
def test_journal_rejects_operation_projection_tampering(
    tmp_path: Path, column: str, replacement: object
) -> None:
    payload = _payload()
    digest = _signed(payload)
    with PromotionJournal(tmp_path / "journal.db") as journal:
        journal.accept(payload, digest)
        # Promotion rows are mutable SQLite state; their accepted-event projection
        # must be checked before checkpointing or recovery trusts those columns.
        journal.connection.execute(
            f"UPDATE promotion_operations SET {column}=? WHERE promotion_id=?",
            (replacement, payload["promotion_id"]),
        )
        assert journal.verify_event_chain() is False


@pytest.mark.parametrize(
    ("column", "replacement"),
    [
        ("event_type", "ACTIVE"),
        ("promotion_id", str(uuid.uuid4())),
        ("recorded_at_utc", "2099-01-01T00:00:00Z"),
    ],
)
def test_journal_rejects_row_metadata_that_disagrees_with_hashed_event(
    tmp_path: Path, column: str, replacement: str
) -> None:
    payload = _payload()
    digest = _signed(payload)
    with PromotionJournal(tmp_path / "journal.db") as journal:
        journal.accept(payload, digest)
        journal.connection.execute("DROP TRIGGER promotion_events_no_update")
        if column == "promotion_id":
            # Simulate direct offline database tampering, which bypasses SQLite
            # connection-level foreign-key enforcement.
            journal.connection.execute("PRAGMA foreign_keys=OFF")
        journal.connection.execute(
            f"UPDATE promotion_events SET {column}=? WHERE event_id=1",
            (replacement,),
        )
        assert journal.verify_event_chain() is False


@pytest.mark.parametrize(
    "tampered_payload",
    [
        lambda raw: raw.replace(
            b'"event_type":"PROMOTION_ACCEPTED"',
            b'"event_type":"PROMOTION_ACCEPTED","event_type":"PROMOTION_ACCEPTED"',
        ),
        lambda raw: b" " + raw,
    ],
    ids=["duplicate-json-key", "noncanonical-json-bytes"],
)
def test_journal_rejects_noncanonical_or_ambiguous_event_payload_bytes(
    tmp_path: Path, tampered_payload
) -> None:
    payload = _payload()
    digest = _signed(payload)
    with PromotionJournal(tmp_path / "journal.db") as journal:
        journal.accept(payload, digest)
        raw = bytes(journal.connection.execute(
            "SELECT event_payload FROM promotion_events WHERE event_id=1"
        ).fetchone()[0])
        altered = tampered_payload(raw)
        assert altered != raw
        journal.connection.execute("DROP TRIGGER promotion_events_no_update")
        journal.connection.execute(
            "UPDATE promotion_events SET event_payload=? WHERE event_id=1",
            (altered,),
        )
        assert journal.verify_event_chain() is False
