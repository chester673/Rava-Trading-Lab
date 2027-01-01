from __future__ import annotations

import base64
import json
import subprocess
import os
import signal
import sqlite3
import time
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from scripts.release.canonical_json import canonicalize, sha256_hex
from scripts.release.checkpoint import DOMAIN as CHECKPOINT_DOMAIN, create_checkpoint
from scripts.release.transparency import (
    checkpoint_record_leaf_hash,
    merkle_leaf_hash,
    merkle_node_hash,
    transparency_log_key_fingerprint,
    verify_signed_tree_head,
)
from scripts.release.transparency_envelope import (
    TransparencyEnvelopeError,
    accept_transparency_promotion,
    reconcile_transparency_checkpoint,
    verify_transparency_envelope,
)
from scripts.release.transparency_pin import TransparencyPinStore
from scripts.release.journal import PromotionConflict, PromotionJournal


_NOW = datetime(2026, 12, 31, tzinfo=timezone.utc)
_TARGET = "a" * 64


def _assert_sqlite_integrity(path: Path) -> None:
    with sqlite3.connect(path) as connection:
        result = connection.execute("PRAGMA integrity_check").fetchone()
    assert result == ("ok",)


def _public_pem(private_key: Ed25519PrivateKey) -> bytes:
    return private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def _checkpoint(timestamp: datetime):
    private = Ed25519PrivateKey.generate()
    payload = {
        "schema": "rava.promotion-checkpoint/v1",
        "target_key": _TARGET,
        "sequence": 4,
        "last_envelope_digest": "b" * 64,
        "active_release_id": "release-4",
        "last_event_digest": "c" * 64,
        "trust_epoch": 2,
        "issued_at_utc": timestamp.isoformat().replace("+00:00", "Z"),
    }
    signature = private.sign(CHECKPOINT_DOMAIN + canonicalize(payload))
    return payload, signature, _public_pem(private)


def _tree_head(private: Ed25519PrivateKey, size: int, root: bytes):
    document = {
        "schema": "rava.transparency-tree-head/v1",
        "log_id": "rava-test-log",
        "tree_size": size,
        "root_hash": root.hex(),
        "sth_timestamp_utc": _NOW.isoformat().replace("+00:00", "Z"),
    }
    signature = private.sign(
        b"RAVA-TRANSPARENCY-TREE-HEAD-V1\x00" + canonicalize(document)
    )
    verified = verify_signed_tree_head(
        document,
        signature,
        _public_pem(private),
        expected_log_id="rava-test-log",
        now_utc=_NOW,
    )
    return document, signature, verified


def _envelope(payload, checkpoint_signature, tree_document, tree_signature, *,
              leaf_index=0, inclusion=(), consistency=()):
    return json.dumps({
        "schema": "rava.transparency-proof-envelope/v1",
        "checkpoint": {
            "payload": payload,
            "signature_base64": base64.b64encode(checkpoint_signature).decode("ascii"),
        },
        "tree_head": {
            "document": tree_document,
            "signature_base64": base64.b64encode(tree_signature).decode("ascii"),
        },
        "leaf_index": leaf_index,
        "inclusion_proof": [item.hex() for item in inclusion],
        "consistency_proof": [item.hex() for item in consistency],
    }).encode("utf-8")


def test_transparency_envelope_verifies_checkpoint_inclusion_and_pinned_head(tmp_path: Path):
    log_private = Ed25519PrivateKey.generate()
    payload, checkpoint_signature, checkpoint_public = _checkpoint(_NOW)
    leaf = checkpoint_record_leaf_hash(
        payload=payload,
        signature=checkpoint_signature,
        target_key=_TARGET,
        record_digest=sha256_hex(
            CHECKPOINT_DOMAIN + canonicalize(payload) + checkpoint_signature
        ),
    )
    tree_document, tree_signature, verified_head = _tree_head(log_private, 1, leaf)
    store = TransparencyPinStore(
        tmp_path / "pin.sqlite3",
        expected_log_id="rava-test-log",
        expected_log_key_sha256=transparency_log_key_fingerprint(_public_pem(log_private)),
    )
    store.bootstrap(verified_head)

    result = verify_transparency_envelope(
        _envelope(payload, checkpoint_signature, tree_document, tree_signature),
        checkpoint_anchor_public_key_pem=checkpoint_public,
        expected_target_key=_TARGET,
        minimum_trust_epoch=2,
        log_public_key_pem=_public_pem(log_private),
        expected_log_id="rava-test-log",
        pin_store=store,
        now_utc=_NOW,
    )
    assert result.pin.tree_size == 1
    assert result.leaf_index == 0


def test_invalid_inclusion_proof_does_not_advance_pin(tmp_path: Path):
    log_private = Ed25519PrivateKey.generate()
    payload, checkpoint_signature, checkpoint_public = _checkpoint(_NOW)
    leaf = checkpoint_record_leaf_hash(
        payload=payload,
        signature=checkpoint_signature,
        target_key=_TARGET,
        record_digest=sha256_hex(
            CHECKPOINT_DOMAIN + canonicalize(payload) + checkpoint_signature
        ),
    )
    tree_document, tree_signature, verified_head = _tree_head(log_private, 1, leaf)
    store = TransparencyPinStore(
        tmp_path / "pin.sqlite3",
        expected_log_id="rava-test-log",
        expected_log_key_sha256=transparency_log_key_fingerprint(_public_pem(log_private)),
    )
    initial = store.bootstrap(verified_head)
    bad = _envelope(
        payload, checkpoint_signature, tree_document, tree_signature,
        inclusion=(merkle_leaf_hash(b"not-the-sibling"),),
    )
    with pytest.raises(TransparencyEnvelopeError, match="inclusion proof"):
        verify_transparency_envelope(
            bad,
            checkpoint_anchor_public_key_pem=checkpoint_public,
            expected_target_key=_TARGET,
            minimum_trust_epoch=2,
            log_public_key_pem=_public_pem(log_private),
            expected_log_id="rava-test-log",
            pin_store=store,
            now_utc=_NOW,
        )
    assert store.read() == initial


def test_stale_checkpoint_cannot_reconcile_but_valid_head_advances_pin(tmp_path: Path):
    log_private = Ed25519PrivateKey.generate()
    old_leaf = merkle_leaf_hash(b"older-existing-log-entry")
    stale_time = _NOW - timedelta(days=2)
    payload, checkpoint_signature, checkpoint_public = _checkpoint(stale_time)
    stale_leaf = checkpoint_record_leaf_hash(
        payload=payload,
        signature=checkpoint_signature,
        target_key=_TARGET,
        record_digest=sha256_hex(
            CHECKPOINT_DOMAIN + canonicalize(payload) + checkpoint_signature
        ),
    )
    _old_document, _old_signature, old_verified = _tree_head(log_private, 1, old_leaf)
    new_root = merkle_node_hash(old_leaf, stale_leaf)
    new_document, new_signature, _new_verified = _tree_head(log_private, 2, new_root)
    store = TransparencyPinStore(
        tmp_path / "pin.sqlite3",
        expected_log_id="rava-test-log",
        expected_log_key_sha256=transparency_log_key_fingerprint(_public_pem(log_private)),
    )
    store.bootstrap(old_verified)
    data = _envelope(
        payload, checkpoint_signature, new_document, new_signature,
        leaf_index=1, inclusion=(old_leaf,), consistency=(stale_leaf,),
    )

    with pytest.raises(TransparencyEnvelopeError, match="stale"):
        verify_transparency_envelope(
            data,
            checkpoint_anchor_public_key_pem=checkpoint_public,
            expected_target_key=_TARGET,
            minimum_trust_epoch=2,
            log_public_key_pem=_public_pem(log_private),
            expected_log_id="rava-test-log",
            pin_store=store,
            now_utc=_NOW,
        )
    assert store.read().tree_size == 2


def test_transparency_envelope_rejects_unknown_fields_and_noncanonical_signatures(tmp_path: Path):
    log_private = Ed25519PrivateKey.generate()
    payload, checkpoint_signature, checkpoint_public = _checkpoint(_NOW)
    leaf = merkle_leaf_hash(b"placeholder")
    tree_document, tree_signature, verified_head = _tree_head(log_private, 1, leaf)
    store = TransparencyPinStore(
        tmp_path / "pin.sqlite3",
        expected_log_id="rava-test-log",
        expected_log_key_sha256=transparency_log_key_fingerprint(_public_pem(log_private)),
    )
    store.bootstrap(verified_head)

    data = json.loads(_envelope(payload, checkpoint_signature, tree_document, tree_signature))
    data["unrecognized"] = True
    with pytest.raises(TransparencyEnvelopeError, match="unknown fields"):
        verify_transparency_envelope(
            json.dumps(data).encode(),
            checkpoint_anchor_public_key_pem=checkpoint_public,
            expected_target_key=_TARGET,
            minimum_trust_epoch=2,
            log_public_key_pem=_public_pem(log_private),
            expected_log_id="rava-test-log",
            pin_store=store,
            now_utc=_NOW,
        )

    data.pop("unrecognized")
    data["checkpoint"]["signature_base64"] = "not base64"
    with pytest.raises(TransparencyEnvelopeError, match="canonical base64"):
        verify_transparency_envelope(
            json.dumps(data).encode(),
            checkpoint_anchor_public_key_pem=checkpoint_public,
            expected_target_key=_TARGET,
            minimum_trust_epoch=2,
            log_public_key_pem=_public_pem(log_private),
            expected_log_id="rava-test-log",
            pin_store=store,
            now_utc=_NOW,
        )


def test_invalid_checkpoint_freshness_policy_does_not_advance_pin(tmp_path: Path):
    log_private = Ed25519PrivateKey.generate()
    payload, checkpoint_signature, checkpoint_public = _checkpoint(_NOW)
    leaf = checkpoint_record_leaf_hash(
        payload=payload,
        signature=checkpoint_signature,
        target_key=_TARGET,
        record_digest=sha256_hex(CHECKPOINT_DOMAIN + canonicalize(payload) + checkpoint_signature),
    )
    tree_document, tree_signature, verified_head = _tree_head(log_private, 1, leaf)
    store = TransparencyPinStore(
        tmp_path / "pin.sqlite3",
        expected_log_id="rava-test-log",
        expected_log_key_sha256=transparency_log_key_fingerprint(_public_pem(log_private)),
    )
    initial = store.bootstrap(verified_head)
    with pytest.raises(TransparencyEnvelopeError, match="freshness policy"):
        verify_transparency_envelope(
            _envelope(payload, checkpoint_signature, tree_document, tree_signature),
            checkpoint_anchor_public_key_pem=checkpoint_public,
            expected_target_key=_TARGET,
            minimum_trust_epoch=2,
            log_public_key_pem=_public_pem(log_private),
            expected_log_id="rava-test-log",
            pin_store=store,
            now_utc=_NOW,
            checkpoint_maximum_age_seconds=0,
        )
    assert store.read() == initial


def test_verified_envelope_is_invalidated_when_durable_pin_advances(tmp_path: Path):
    log_private = Ed25519PrivateKey.generate()
    payload, checkpoint_signature, checkpoint_public = _checkpoint(_NOW)
    leaf = checkpoint_record_leaf_hash(
        payload=payload,
        signature=checkpoint_signature,
        target_key=_TARGET,
        record_digest=sha256_hex(CHECKPOINT_DOMAIN + canonicalize(payload) + checkpoint_signature),
    )
    tree_document, tree_signature, initial_head = _tree_head(log_private, 1, leaf)
    store = TransparencyPinStore(
        tmp_path / "pin.sqlite3",
        expected_log_id="rava-test-log",
        expected_log_key_sha256=transparency_log_key_fingerprint(_public_pem(log_private)),
    )
    store.bootstrap(initial_head)
    verified = verify_transparency_envelope(
        _envelope(payload, checkpoint_signature, tree_document, tree_signature),
        checkpoint_anchor_public_key_pem=checkpoint_public,
        expected_target_key=_TARGET,
        minimum_trust_epoch=2,
        log_public_key_pem=_public_pem(log_private),
        expected_log_id="rava-test-log",
        pin_store=store,
        now_utc=_NOW,
    )

    appended_leaf = merkle_leaf_hash(b"later-log-entry")
    _later_document, _later_signature, later_head = _tree_head(
        log_private, 2, merkle_node_hash(leaf, appended_leaf)
    )
    store.advance(later_head, (appended_leaf,))
    with pytest.raises(TransparencyEnvelopeError, match="no longer bound"):
        reconcile_transparency_checkpoint(None, verified, now_utc=_NOW)

def test_accept_transparency_promotion_reconciles_and_accepts_under_current_pin(tmp_path: Path):
    log_private = Ed25519PrivateKey.generate()
    payload, checkpoint_signature, checkpoint_public = _checkpoint(_NOW)
    leaf = checkpoint_record_leaf_hash(
        payload=payload,
        signature=checkpoint_signature,
        target_key=_TARGET,
        record_digest=sha256_hex(
            CHECKPOINT_DOMAIN + canonicalize(payload) + checkpoint_signature
        ),
    )
    tree_document, tree_signature, initial_head = _tree_head(log_private, 1, leaf)
    store = TransparencyPinStore(
        tmp_path / "pin.sqlite3",
        expected_log_id="rava-test-log",
        expected_log_key_sha256=transparency_log_key_fingerprint(_public_pem(log_private)),
    )
    store.bootstrap(initial_head)
    verified = verify_transparency_envelope(
        _envelope(payload, checkpoint_signature, tree_document, tree_signature),
        checkpoint_anchor_public_key_pem=checkpoint_public,
        expected_target_key=_TARGET,
        minimum_trust_epoch=2,
        log_public_key_pem=_public_pem(log_private),
        expected_log_id="rava-test-log",
        pin_store=store,
        now_utc=_NOW,
    )

    class JournalStub:
        accepted = []

        def target_key(self, promotion):
            return _TARGET

        def head(self, target_key):
            return {
                "last_sequence": 4,
                "last_envelope_digest": "b" * 64,
                "active_release_id": "release-4",
            }

        def verify_event_chain(self):
            return True

        def operation_at(self, target_key, sequence):
            return {
                "promotion_id": "prior-promotion",
                "envelope_digest": "b" * 64,
                "state": "ACTIVE",
                "release_id": "release-4",
            }

        def event_digest_for(self, promotion_id, event_type):
            return "c" * 64

        def last_event_digest_for_target(self, target_key):
            return "c" * 64

        def accept(self, promotion, digest):
            self.accepted.append((promotion, digest))
            return "accepted"

        def operation(self, promotion_id):
            return {"promotion_id": promotion_id, "state": "ACCEPTED"}

    journal = JournalStub()
    promotion = {
        "promotion_id": "next-promotion",
        "repository": {"repository_id": "1514120608"},
        "target": {"environment": "production"},
    }
    digest = "d" * 64

    result = accept_transparency_promotion(
        journal,
        verified,
        promotion,
        digest,
        now_utc=_NOW,
    )

    assert result == "accepted"
    assert journal.accepted == [(promotion, digest)]

def test_pin_lock_preserves_sqlite_errors_from_journal_callback(tmp_path: Path):
    log_private = Ed25519PrivateKey.generate()
    payload, checkpoint_signature, _checkpoint_public = _checkpoint(_NOW)
    leaf = checkpoint_record_leaf_hash(
        payload=payload,
        signature=checkpoint_signature,
        target_key=_TARGET,
        record_digest=sha256_hex(
            CHECKPOINT_DOMAIN + canonicalize(payload) + checkpoint_signature
        ),
    )
    _tree_document, _tree_signature, initial_head = _tree_head(log_private, 1, leaf)
    store = TransparencyPinStore(
        tmp_path / "pin.sqlite3",
        expected_log_id="rava-test-log",
        expected_log_key_sha256=transparency_log_key_fingerprint(_public_pem(log_private)),
    )
    pin = store.bootstrap(initial_head)

    def fail_like_journal():
        raise sqlite3.OperationalError("journal write failed")

    with pytest.raises(sqlite3.OperationalError, match="journal write failed"):
        store.run_if_current(pin, fail_like_journal)



@pytest.mark.skipif(os.name != "posix", reason="SIGKILL recovery test requires POSIX")
def test_journal_commit_survives_sigkill_before_pin_commit_and_retry_is_idempotent(
    tmp_path: Path,
):
    """A hard process kill after Journal commit but before Pin commit is retryable."""
    log_private = Ed25519PrivateKey.generate()
    checkpoint_private = Ed25519PrivateKey.generate()
    checkpoint_private_pem = checkpoint_private.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    checkpoint_public = _public_pem(checkpoint_private)
    journal_path = tmp_path / "journal" / "promotion.sqlite3"
    journal = PromotionJournal(journal_path)

    def promotion_payload(sequence: int, previous_digest: str | None, release_id: str):
        return {
            "schema": "rava.promotion-envelope/v1",
            "promotion_id": str(uuid.uuid4()),
            "sequence": sequence,
            "target": {
                "environment": "production",
                "os": "linux",
                "architecture": "x86_64",
            },
            "repository": {
                "repository_id": "1514120608",
                "repository": "chester673/Rava-Trading-Lab",
                "source_commit": "1" * 40,
            },
            "release_id": release_id,
            "digests": {
                "manifest_sha256": "2" * 64,
                "bundle_sha256": "3" * 64,
                "verification_report_sha256": "4" * 64,
                "verifier_sha256": "5" * 64,
                "verification_policy_sha256": "6" * 64,
                "trust_policy_sha256": "7" * 64,
            },
            "trust_epoch": 2,
            "issued_at_utc": (_NOW - timedelta(seconds=5)).isoformat().replace("+00:00", "Z"),
            "expires_at_utc": (_NOW + timedelta(hours=1)).isoformat().replace("+00:00", "Z"),
            "previous_envelope_sha256": previous_digest,
            "key_id": "operator-key-1",
            "algorithm": "Ed25519",
        }

    baseline = promotion_payload(1, None, "release-1")
    baseline_digest = "8" * 64
    journal.accept(baseline, baseline_digest)
    for state in (
        "STAGING_CREATED",
        "ARTIFACTS_VERIFIED",
        "FILES_INSTALLED",
        "RUNTIME_VALIDATED",
        "ACTIVATION_REQUESTED",
        "ACTIVATING",
        "ACTIVE",
    ):
        journal.transition(baseline["promotion_id"], state)

    target_key = journal.target_key(baseline)
    checkpoint_payload, checkpoint_signature = create_checkpoint(
        journal,
        target_key,
        trust_epoch=2,
        issued_at_utc=_NOW.isoformat().replace("+00:00", "Z"),
        private_key_pem=checkpoint_private_pem,
    )
    leaf = checkpoint_record_leaf_hash(
        payload=checkpoint_payload,
        signature=checkpoint_signature,
        target_key=target_key,
        record_digest=sha256_hex(
            CHECKPOINT_DOMAIN + canonicalize(checkpoint_payload) + checkpoint_signature
        ),
    )
    tree_document, tree_signature, verified_head = _tree_head(log_private, 1, leaf)
    pin_directory = tmp_path / "pin"
    pin_directory.mkdir(mode=0o700)
    pin_directory.chmod(0o700)
    pin_path = pin_directory / "transparency.sqlite3"
    pin_store = TransparencyPinStore(
        pin_path,
        expected_log_id="rava-test-log",
        expected_log_key_sha256=transparency_log_key_fingerprint(_public_pem(log_private)),
    )
    initial_pin = pin_store.bootstrap(verified_head)
    verified_envelope = verify_transparency_envelope(
        _envelope(
            checkpoint_payload,
            checkpoint_signature,
            tree_document,
            tree_signature,
        ),
        checkpoint_anchor_public_key_pem=checkpoint_public,
        expected_target_key=target_key,
        minimum_trust_epoch=2,
        log_public_key_pem=_public_pem(log_private),
        expected_log_id="rava-test-log",
        pin_store=pin_store,
        now_utc=_NOW,
    )

    successor = promotion_payload(2, baseline_digest, "release-2")
    successor_digest = "9" * 64

    # Failure inside Journal.accept() must roll back the entire Journal
    # acceptance transaction and leave the operation retryable.
    journal.connection.execute(
        """
        CREATE TRIGGER reject_promotion_acceptance
        BEFORE INSERT ON promotion_events
        WHEN NEW.event_type = 'PROMOTION_ACCEPTED'
        BEGIN
            SELECT RAISE(ABORT, 'simulated journal transaction failure');
        END
        """
    )
    with pytest.raises(sqlite3.IntegrityError, match="simulated journal transaction failure"):
        accept_transparency_promotion(
            journal,
            verified_envelope,
            successor,
            successor_digest,
            now_utc=_NOW,
        )
    assert journal.operation(successor["promotion_id"]) is None
    assert journal.head(target_key)["last_sequence"] == 1
    assert journal.event_history(successor["promotion_id"]) == []
    journal.connection.execute("DROP TRIGGER reject_promotion_acceptance")

    envelope_bytes = _envelope(
        checkpoint_payload,
        checkpoint_signature,
        tree_document,
        tree_signature,
    )
    envelope_path = tmp_path / "proof-envelope.json"
    checkpoint_key_path = tmp_path / "checkpoint-public.pem"
    log_key_path = tmp_path / "log-public.pem"
    promotion_path = tmp_path / "successor-promotion.json"
    marker_path = tmp_path / "journal-committed.marker"
    envelope_path.write_bytes(envelope_bytes)
    checkpoint_key_path.write_bytes(checkpoint_public)
    log_public_pem = _public_pem(log_private)
    log_key_path.write_bytes(log_public_pem)
    promotion_path.write_text(json.dumps(successor), encoding="utf-8")
    for private_test_file in (envelope_path, checkpoint_key_path, log_key_path, promotion_path):
        private_test_file.chmod(0o600)

    child_code = r"""
import json
import sys
import time
from datetime import datetime
from pathlib import Path

sys.path.insert(0, sys.argv[1])

from scripts.release.journal import PromotionJournal
from scripts.release.transparency_envelope import accept_transparency_promotion, verify_transparency_envelope
from scripts.release.transparency_pin import TransparencyPinStore

(
    _root, journal_path, pin_path, envelope_path, checkpoint_key_path,
    log_key_path, promotion_path, marker_path, target_key,
    expected_log_fingerprint, now_text,
) = sys.argv[1:]
journal = PromotionJournal(Path(journal_path))
pin_store = TransparencyPinStore(
    Path(pin_path),
    expected_log_id="rava-test-log",
    expected_log_key_sha256=expected_log_fingerprint,
)
promotion = json.loads(Path(promotion_path).read_text(encoding="utf-8"))
verified = verify_transparency_envelope(
    Path(envelope_path).read_bytes(),
    checkpoint_anchor_public_key_pem=Path(checkpoint_key_path).read_bytes(),
    expected_target_key=target_key,
    minimum_trust_epoch=2,
    log_public_key_pem=Path(log_key_path).read_bytes(),
    expected_log_id="rava-test-log",
    pin_store=pin_store,
    now_utc=datetime.fromisoformat(now_text),
)
original = pin_store.run_if_current

def hold_pin_transaction(expected_pin, operation):
    def commit_journal_then_wait_for_sigkill():
        operation()
        Path(marker_path).write_text("journal-committed", encoding="ascii")
        while True:
            time.sleep(1)
    return original(expected_pin, commit_journal_then_wait_for_sigkill)

pin_store.run_if_current = hold_pin_transaction
accept_transparency_promotion(
    journal,
    verified,
    promotion,
    "9" * 64,
    now_utc=datetime.fromisoformat(now_text),
)
"""
    child = subprocess.Popen(
        [
            sys.executable,
            "-c",
            child_code,
            str(ROOT),
            str(journal_path),
            str(pin_path),
            str(envelope_path),
            str(checkpoint_key_path),
            str(log_key_path),
            str(promotion_path),
            str(marker_path),
            target_key,
            transparency_log_key_fingerprint(log_public_pem),
            _NOW.isoformat(),
        ],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    deadline = time.monotonic() + 15
    while not marker_path.exists() and child.poll() is None and time.monotonic() < deadline:
        time.sleep(0.05)

    if not marker_path.exists():
        if child.poll() is None:
            child.kill()
        stdout, stderr = child.communicate(timeout=10)
        pytest.fail(
            "child did not reach the post-Journal/pre-Pin crash window; "
            f"returncode={child.returncode}; stdout={stdout}; stderr={stderr}"
        )

    # The marker is written only after Journal.accept() committed, while
    # run_if_current still owns the uncommitted Pin transaction.
    child.kill()
    stdout, stderr = child.communicate(timeout=10)
    assert child.returncode == -signal.SIGKILL, f"child was not hard-killed: {stdout} {stderr}"

    # Reopen both independent databases after actual process death. The
    # child's uncommitted Pin transaction must be rolled back, while the
    # already-committed Journal transaction must remain durable.
    journal.close()
    journal = PromotionJournal(journal_path)
    pin_store = TransparencyPinStore(
        pin_path,
        expected_log_id="rava-test-log",
        expected_log_key_sha256=transparency_log_key_fingerprint(log_public_pem),
    )
    assert journal.connection.execute("PRAGMA integrity_check").fetchone() == ("ok",)
    assert journal.connection.execute("PRAGMA journal_mode").fetchone() == ("wal",)
    assert journal.connection.execute("PRAGMA synchronous").fetchone() == (2,)
    _assert_sqlite_integrity(pin_path)
    pin_connection = pin_store._connect()
    try:
        assert pin_connection.execute("PRAGMA journal_mode").fetchone() == ("delete",)
        assert pin_connection.execute("PRAGMA synchronous").fetchone() == (2,)
    finally:
        pin_connection.close()
    assert pin_store.read() == initial_pin

    accepted = journal.operation(successor["promotion_id"])
    assert accepted is not None
    assert accepted["state"] == "ACCEPTED"
    assert journal.head(target_key)["last_sequence"] == 2
    assert journal.verify_event_chain() is True
    assert sum(
        event["event_type"] == "PROMOTION_ACCEPTED"
        for event in journal.event_history(successor["promotion_id"])
    ) == 1

    result = accept_transparency_promotion(
        journal,
        verified_envelope,
        successor,
        successor_digest,
        now_utc=_NOW,
    )
    assert result == "idempotent"
    assert journal.operation(successor["promotion_id"])["state"] == "ACCEPTED"
    assert sum(
        event["event_type"] == "PROMOTION_ACCEPTED"
        for event in journal.event_history(successor["promotion_id"])
    ) == 1

    with pytest.raises(PromotionConflict, match="different envelope digest"):
        accept_transparency_promotion(
            journal,
            verified_envelope,
            successor,
            "a" * 64,
            now_utc=_NOW,
        )
    assert sum(
        event["event_type"] == "PROMOTION_ACCEPTED"
        for event in journal.event_history(successor["promotion_id"])
    ) == 1
    journal.close()



@pytest.mark.skipif(os.name != "posix", reason="SIGKILL recovery test requires POSIX")
def test_journal_accept_rolls_back_uncommitted_operation_after_sigkill(tmp_path: Path):
    """A hard kill after the operation insert but before Journal commit rolls back."""
    journal_path = tmp_path / "journal" / "promotion.sqlite3"
    journal = PromotionJournal(journal_path)

    def promotion_payload(sequence: int, previous_digest: str | None, release_id: str):
        return {
            "schema": "rava.promotion-envelope/v1",
            "promotion_id": str(uuid.uuid4()),
            "sequence": sequence,
            "target": {
                "environment": "production",
                "os": "linux",
                "architecture": "x86_64",
            },
            "repository": {
                "repository_id": "1514120608",
                "repository": "chester673/Rava-Trading-Lab",
                "source_commit": "1" * 40,
            },
            "release_id": release_id,
            "digests": {
                "manifest_sha256": "2" * 64,
                "bundle_sha256": "3" * 64,
                "verification_report_sha256": "4" * 64,
                "verifier_sha256": "5" * 64,
                "verification_policy_sha256": "6" * 64,
                "trust_policy_sha256": "7" * 64,
            },
            "trust_epoch": 2,
            "issued_at_utc": (_NOW - timedelta(seconds=5)).isoformat().replace("+00:00", "Z"),
            "expires_at_utc": (_NOW + timedelta(hours=1)).isoformat().replace("+00:00", "Z"),
            "previous_envelope_sha256": previous_digest,
            "key_id": "operator-key-1",
            "algorithm": "Ed25519",
        }

    baseline = promotion_payload(1, None, "release-1")
    baseline_digest = "8" * 64
    journal.accept(baseline, baseline_digest)
    for state in (
        "STAGING_CREATED",
        "ARTIFACTS_VERIFIED",
        "FILES_INSTALLED",
        "RUNTIME_VALIDATED",
        "ACTIVATION_REQUESTED",
        "ACTIVATING",
        "ACTIVE",
    ):
        journal.transition(baseline["promotion_id"], state)

    successor = promotion_payload(2, baseline_digest, "release-2")
    successor_digest = "9" * 64
    target_key = journal.target_key(baseline)
    marker_path = tmp_path / "journal-inserted.marker"
    payload_path = tmp_path / "successor.json"
    payload_path.write_text(json.dumps(successor), encoding="utf-8")
    payload_path.chmod(0o600)

    child_code = r"""
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, sys.argv[1])
from scripts.release.journal import PromotionJournal

_, journal_path, payload_path, marker_path = sys.argv[1:]
journal = PromotionJournal(Path(journal_path))
promotion = json.loads(Path(payload_path).read_text(encoding="utf-8"))

def stop_after_operation_insert(_promotion_id, _event_type, _details=None):
    Path(marker_path).write_text("operation-inserted", encoding="ascii")
    while True:
        time.sleep(1)

journal._append_event = stop_after_operation_insert
journal.accept(promotion, "9" * 64)
"""
    child = subprocess.Popen(
        [sys.executable, "-c", child_code, str(ROOT), str(journal_path), str(payload_path), str(marker_path)],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    deadline = time.monotonic() + 15
    while not marker_path.exists() and child.poll() is None and time.monotonic() < deadline:
        time.sleep(0.05)

    if not marker_path.exists():
        if child.poll() is None:
            child.kill()
        stdout, stderr = child.communicate(timeout=10)
        pytest.fail(
            "child did not reach the uncommitted Journal state; "
            f"returncode={child.returncode}; stdout={stdout}; stderr={stderr}"
        )

    child.kill()
    stdout, stderr = child.communicate(timeout=10)
    assert child.returncode == -signal.SIGKILL, f"child was not hard-killed: {stdout} {stderr}"

    journal.close()
    journal = PromotionJournal(journal_path)
    assert journal.connection.execute("PRAGMA integrity_check").fetchone() == ("ok",)
    assert journal.verify_event_chain() is True
    assert journal.operation(successor["promotion_id"]) is None
    assert journal.head(target_key)["last_sequence"] == 1
    assert journal.event_history(successor["promotion_id"]) == []

    assert journal.accept(successor, successor_digest) == "accepted"
    assert journal.operation(successor["promotion_id"])["state"] == "ACCEPTED"
    assert journal.head(target_key)["last_sequence"] == 2
    journal.close()
