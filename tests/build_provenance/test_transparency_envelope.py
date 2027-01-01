from __future__ import annotations

import base64
import json
import sqlite3
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from scripts.release.canonical_json import canonicalize, sha256_hex
from scripts.release.checkpoint import DOMAIN as CHECKPOINT_DOMAIN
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


_NOW = datetime(2026, 12, 31, tzinfo=timezone.utc)
_TARGET = "a" * 64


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
