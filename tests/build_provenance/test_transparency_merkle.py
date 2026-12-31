from __future__ import annotations

import hashlib
import os
import threading
import time
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from scripts.release.transparency import (
    merkle_leaf_hash,
    merkle_node_hash,
    verify_consistency_proof,
    verify_inclusion_proof,
    TransparencyError,
    checkpoint_record_leaf_hash,
    verify_signed_tree_head,
)
from scripts.release.canonical_json import canonicalize, sha256_hex
from scripts.release.checkpoint import DOMAIN as CHECKPOINT_DOMAIN


def _tree_four():
    leaves = [merkle_leaf_hash(value) for value in (b"a", b"b", b"c", b"d")]
    left = merkle_node_hash(leaves[0], leaves[1])
    right = merkle_node_hash(leaves[2], leaves[3])
    return leaves, left, right, merkle_node_hash(left, right)


def _largest_power_of_two_less_than(size: int) -> int:
    return 1 << ((size - 1).bit_length() - 1)


def _tree_hash(leaves: list[bytes]) -> bytes:
    if not leaves:
        return hashlib.sha256(b"").digest()
    if len(leaves) == 1:
        return leaves[0]
    split = _largest_power_of_two_less_than(len(leaves))
    return merkle_node_hash(_tree_hash(leaves[:split]), _tree_hash(leaves[split:]))


def _inclusion_proof(leaves: list[bytes], index: int) -> tuple[bytes, ...]:
    if len(leaves) == 1:
        return ()
    split = _largest_power_of_two_less_than(len(leaves))
    if index < split:
        return _inclusion_proof(leaves[:split], index) + (_tree_hash(leaves[split:]),)
    return _inclusion_proof(leaves[split:], index - split) + (_tree_hash(leaves[:split]),)


def _consistency_subproof(
    old_size: int, leaves: list[bytes], complete_subtree: bool
) -> tuple[bytes, ...]:
    if old_size == len(leaves):
        return () if complete_subtree else (_tree_hash(leaves),)
    split = _largest_power_of_two_less_than(len(leaves))
    if old_size <= split:
        return _consistency_subproof(old_size, leaves[:split], complete_subtree) + (
            _tree_hash(leaves[split:]),
        )
    return _consistency_subproof(old_size - split, leaves[split:], False) + (
        _tree_hash(leaves[:split]),
    )


def _consistency_proof(leaves: list[bytes], old_size: int) -> tuple[bytes, ...]:
    return _consistency_subproof(old_size, leaves, True)


def test_leaf_and_node_hashes_use_rfc6962_domain_separation_bytes():
    leaf = hashlib.sha256(b"\x00" + b"canonical leaf").digest()
    left = hashlib.sha256(b"\x00left").digest()
    right = hashlib.sha256(b"\x00right").digest()
    expected_node = hashlib.sha256(b"\x01" + left + right).digest()

    assert merkle_leaf_hash(b"canonical leaf") == leaf
    assert merkle_node_hash(left, right) == expected_node


def test_inclusion_proof_accepts_each_leaf_in_four_leaf_tree():
    leaves, left, right, root = _tree_four()
    proofs = (
        (leaves[1], right),
        (leaves[0], right),
        (leaves[3], left),
        (leaves[2], left),
    )
    for index, proof in enumerate(proofs):
        assert verify_inclusion_proof(
            leaf_hash=leaves[index],
            leaf_index=index,
            tree_size=4,
            proof=proof,
            expected_root=root,
        )


def test_inclusion_proofs_cover_non_power_of_two_tree_shapes():
    leaves = [merkle_leaf_hash(f"leaf-{index}".encode()) for index in range(1, 25)]
    for tree_size in range(1, len(leaves) + 1):
        root = _tree_hash(leaves[:tree_size])
        for leaf_index in range(tree_size):
            proof = _inclusion_proof(leaves[:tree_size], leaf_index)
            assert verify_inclusion_proof(
                leaf_hash=leaves[leaf_index],
                leaf_index=leaf_index,
                tree_size=tree_size,
                proof=proof,
                expected_root=root,
            )


@pytest.mark.parametrize(
    "leaf_index,proof",
    [
        (0, (merkle_leaf_hash(b"wrong"),)),
        (4, ()),
        (-1, ()),
        (0, (b"short",)),
        (0, (merkle_leaf_hash(b"b"), merkle_leaf_hash(b"c"), merkle_leaf_hash(b"d"))),
    ],
)
def test_inclusion_proof_rejects_invalid_inputs(leaf_index, proof):
    leaves, _left, _right, root = _tree_four()
    assert not verify_inclusion_proof(
        leaf_hash=leaves[0],
        leaf_index=leaf_index,
        tree_size=4,
        proof=proof,
        expected_root=root,
    )


def test_consistency_proof_accepts_two_leaf_prefix_of_four_leaf_tree():
    _leaves, old_root, right, new_root = _tree_four()
    assert verify_consistency_proof(
        old_tree_size=2,
        new_tree_size=4,
        old_root=old_root,
        new_root=new_root,
        proof=(right,),
    )


def test_consistency_proofs_cover_all_prefixes_for_non_power_of_two_sizes():
    leaves = [merkle_leaf_hash(f"leaf-{index}".encode()) for index in range(1, 25)]
    for new_size in range(2, len(leaves) + 1):
        new_root = _tree_hash(leaves[:new_size])
        for old_size in range(1, new_size):
            old_root = _tree_hash(leaves[:old_size])
            proof = _consistency_proof(leaves[:new_size], old_size)
            assert verify_consistency_proof(
                old_tree_size=old_size,
                new_tree_size=new_size,
                old_root=old_root,
                new_root=new_root,
                proof=proof,
            )


def test_consistency_proof_rejects_mutation_and_invalid_tree_transitions():
    _leaves, old_root, right, new_root = _tree_four()
    assert not verify_consistency_proof(
        old_tree_size=2,
        new_tree_size=4,
        old_root=old_root,
        new_root=new_root,
        proof=(merkle_leaf_hash(b"wrong"),),
    )
    assert not verify_consistency_proof(
        old_tree_size=3,
        new_tree_size=2,
        old_root=old_root,
        new_root=new_root,
        proof=(),
    )
    assert not verify_consistency_proof(
        old_tree_size=2,
        new_tree_size=2,
        old_root=old_root,
        new_root=new_root,
        proof=(),
    )
    assert verify_consistency_proof(
        old_tree_size=4,
        new_tree_size=4,
        old_root=new_root,
        new_root=new_root,
        proof=(),
    )


def test_checkpoint_leaf_binds_target_payload_signature_and_record_digest():
    payload = {"schema": "rava.promotion-checkpoint/v1", "target_key": "a" * 64, "sequence": 7}
    signature = b"s" * 64
    digest = sha256_hex(CHECKPOINT_DOMAIN + canonicalize(payload) + signature)

    leaf = checkpoint_record_leaf_hash(
        payload=payload, signature=signature, target_key="a" * 64, record_digest=digest
    )
    changed_signature_leaf = checkpoint_record_leaf_hash(
        payload=payload, signature=b"t" * 64, target_key="a" * 64,
        record_digest=sha256_hex(CHECKPOINT_DOMAIN + canonicalize(payload) + b"t" * 64),
    )
    assert leaf != changed_signature_leaf

    with pytest.raises(TransparencyError):
        checkpoint_record_leaf_hash(
            payload=payload, signature=signature, target_key="b" * 64, record_digest=digest
        )
    with pytest.raises(TransparencyError):
        checkpoint_record_leaf_hash(
            payload=payload, signature=signature, target_key="a" * 64, record_digest="0" * 64
        )


def test_signed_tree_head_requires_pinned_log_key_and_exact_statement():
    private_key = Ed25519PrivateKey.generate()
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    now = datetime(2026, 12, 31, tzinfo=timezone.utc)
    document = {
        "schema": "rava.transparency-tree-head/v1",
        "log_id": "rava-test-log",
        "tree_size": 9,
        "root_hash": "ab" * 32,
        "sth_timestamp_utc": "2026-12-31T00:00:00Z",
    }
    domain = b"RAVA-TRANSPARENCY-TREE-HEAD-V1\x00"
    signature = private_key.sign(domain + canonicalize(document))

    verified = verify_signed_tree_head(
        document, signature, public_pem, expected_log_id="rava-test-log", now_utc=now
    )
    assert verified.log_id == "rava-test-log"
    assert verified.tree_size == 9
    assert verified.root_hash == bytes.fromhex("ab" * 32)

    with pytest.raises(TransparencyError):
        verify_signed_tree_head(
            document, signature, public_pem, expected_log_id="different-log", now_utc=now
        )
    mutated = dict(document, tree_size=10)
    with pytest.raises(TransparencyError):
        verify_signed_tree_head(
            mutated, signature, public_pem, expected_log_id="rava-test-log", now_utc=now
        )


def test_signed_tree_head_rejects_malformed_and_non_ed25519_public_keys():
    document = {
        "schema": "rava.transparency-tree-head/v1",
        "log_id": "rava-test-log",
        "tree_size": 1,
        "root_hash": "ab" * 32,
        "sth_timestamp_utc": "2026-12-31T00:00:00Z",
    }
    with pytest.raises(TransparencyError, match="malformed or unsupported"):
        verify_signed_tree_head(
            document, b"s" * 64, b"not a PEM key",
            expected_log_id="rava-test-log",
            now_utc=datetime(2026, 12, 31, tzinfo=timezone.utc),
        )

    rsa_private = rsa.generate_private_key(
        public_exponent=65537, key_size=2048
    )
    rsa_public = rsa_private.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    with pytest.raises(TransparencyError, match="must be Ed25519"):
        verify_signed_tree_head(
            document, b"s" * 64, rsa_public,
            expected_log_id="rava-test-log",
            now_utc=datetime(2026, 12, 31, tzinfo=timezone.utc),
        )


def _log_key_fingerprint(private_key: Ed25519PrivateKey) -> str:
    public_der = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return sha256_hex(public_der)


def _signed_head(private_key, tree_size: int, root: bytes, *, timestamp="2026-12-31T00:00:00Z"):
    document = {
        "schema": "rava.transparency-tree-head/v1",
        "log_id": "rava-test-log",
        "tree_size": tree_size,
        "root_hash": root.hex(),
        "sth_timestamp_utc": timestamp,
    }
    signature = private_key.sign(
        b"RAVA-TRANSPARENCY-TREE-HEAD-V1\x00" + canonicalize(document)
    )
    return verify_signed_tree_head(
        document, signature,
        private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ),
        expected_log_id="rava-test-log",
        now_utc=datetime(2026, 12, 31, tzinfo=timezone.utc),
    )


def test_durable_pin_bootstrap_advance_and_restart(tmp_path: Path):
    from scripts.release.transparency_pin import TransparencyPinError, TransparencyPinStore
    private = Ed25519PrivateKey.generate()
    leaves = [merkle_leaf_hash(f"leaf-{i}".encode()) for i in range(4)]
    old_head = _signed_head(private, 2, _tree_hash(leaves[:2]))
    new_head = _signed_head(private, 4, _tree_hash(leaves))
    database = tmp_path / "pin.sqlite3"
    store = TransparencyPinStore(database, expected_log_id="rava-test-log", expected_log_key_sha256=_log_key_fingerprint(private))

    first = store.bootstrap(old_head)
    assert first.tree_size == 2
    with pytest.raises(TransparencyPinError, match="already initialized"):
        store.bootstrap(old_head)
    with pytest.raises(TransparencyPinError, match="consistency proof"):
        store.advance(new_head, (merkle_leaf_hash(b"wrong"),))
    assert store.read() == first

    advanced = store.advance(new_head, _consistency_proof(leaves, 2))
    assert advanced.tree_size == 4
    reopened = TransparencyPinStore(database, expected_log_id="rava-test-log", expected_log_key_sha256=_log_key_fingerprint(private))
    assert reopened.read() == advanced


def test_durable_pin_rejects_rollback_and_same_size_equivocation(tmp_path: Path):
    from scripts.release.transparency_pin import TransparencyPinError, TransparencyPinStore
    private = Ed25519PrivateKey.generate()
    leaves = [merkle_leaf_hash(f"leaf-{i}".encode()) for i in range(4)]
    store = TransparencyPinStore(tmp_path / "pin.sqlite3", expected_log_id="rava-test-log", expected_log_key_sha256=_log_key_fingerprint(private))
    current = _signed_head(private, 3, _tree_hash(leaves[:3]))
    store.bootstrap(current)
    older = _signed_head(private, 2, _tree_hash(leaves[:2]))
    equivocation = _signed_head(private, 3, merkle_leaf_hash(b"different root"))

    with pytest.raises(TransparencyPinError, match="rollback"):
        store.advance(older, ())
    with pytest.raises(TransparencyPinError, match="equivocation"):
        store.advance(equivocation, ())
    assert store.read() == store._pin_from_head(current)


def test_durable_pin_rejects_symlinked_database_and_parent(tmp_path: Path):
    from scripts.release.transparency_pin import TransparencyPinError, TransparencyPinStore
    real = tmp_path / "real.sqlite3"
    real.touch()
    linked = tmp_path / "linked.sqlite3"
    linked.symlink_to(real)
    with pytest.raises(TransparencyPinError, match="symlinks"):
        TransparencyPinStore(linked, expected_log_id="rava-test-log", expected_log_key_sha256="a" * 64)

    parent = tmp_path / "real-parent"
    parent.mkdir()
    parent_link = tmp_path / "parent-link"
    parent_link.symlink_to(parent, target_is_directory=True)
    with pytest.raises(TransparencyPinError, match="symlinks"):
        TransparencyPinStore(parent_link / "pin.sqlite3", expected_log_id="rava-test-log", expected_log_key_sha256="a" * 64)


def test_durable_pin_serializes_concurrent_competing_tree_heads(tmp_path: Path):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier
    from scripts.release.transparency_pin import TransparencyPinError, TransparencyPinStore

    private = Ed25519PrivateKey.generate()
    initial_leaf = merkle_leaf_hash(b"initial")
    store = TransparencyPinStore(tmp_path / "pin.sqlite3", expected_log_id="rava-test-log", expected_log_key_sha256=_log_key_fingerprint(private))
    store.bootstrap(_signed_head(private, 1, initial_leaf))
    candidates = []
    for suffix in (b"candidate-a", b"candidate-b"):
        leaves = [initial_leaf, merkle_leaf_hash(suffix)]
        candidates.append((_signed_head(private, 2, _tree_hash(leaves)), _consistency_proof(leaves, 1)))

    barrier = Barrier(2)
    def publish(candidate):
        barrier.wait()
        try:
            return store.advance(candidate[0], candidate[1])
        except TransparencyPinError as exc:
            return exc

    with ThreadPoolExecutor(max_workers=2) as executor:
        outcomes = list(executor.map(publish, candidates))
    assert sum(not isinstance(item, Exception) for item in outcomes) == 1
    assert sum(isinstance(item, TransparencyPinError) for item in outcomes) == 1
    assert store.read().tree_size == 2


def test_durable_pin_revalidates_mutated_verified_tree_head(tmp_path: Path):
    from scripts.release.transparency_pin import TransparencyPinError, TransparencyPinStore
    private = Ed25519PrivateKey.generate()
    head = _signed_head(private, 1, merkle_leaf_hash(b"leaf"))
    object.__setattr__(head, "tree_size", 0)
    store = TransparencyPinStore(tmp_path / "pin.sqlite3", expected_log_id="rava-test-log", expected_log_key_sha256=_log_key_fingerprint(private))
    with pytest.raises(TransparencyPinError, match="invalid tree size"):
        store.bootstrap(head)
    assert store.read() is None


def test_durable_pin_requires_private_parent_directory(tmp_path: Path):
    from scripts.release.transparency_pin import TransparencyPinError, TransparencyPinStore
    public_parent = tmp_path / "public-parent"
    public_parent.mkdir()
    public_parent.chmod(0o755)
    with pytest.raises(TransparencyPinError, match="owner-only"):
        TransparencyPinStore(public_parent / "pin.sqlite3", expected_log_id="rava-test-log", expected_log_key_sha256="a" * 64)


def test_durable_pin_rejects_writable_non_sticky_ancestor(tmp_path: Path):
    from scripts.release.transparency_pin import TransparencyPinError, TransparencyPinStore

    writable_ancestor = tmp_path / "writable-ancestor"
    private_parent = writable_ancestor / "private-parent"
    private_parent.mkdir(parents=True)
    writable_ancestor.chmod(0o777)
    private_parent.chmod(0o700)

    with pytest.raises(TransparencyPinError, match="ancestor directory"):
        TransparencyPinStore(
            private_parent / "pin.sqlite3",
            expected_log_id="rava-test-log",
            expected_log_key_sha256="a" * 64,
        )


def test_durable_pin_rejects_root_mutation_after_tree_head_verification(tmp_path: Path):
    from scripts.release.transparency_pin import TransparencyPinError, TransparencyPinStore
    private = Ed25519PrivateKey.generate()
    head = _signed_head(private, 1, merkle_leaf_hash(b"leaf"))
    object.__setattr__(head, "root_hash", b"x" * 32)
    store = TransparencyPinStore(tmp_path / "pin.sqlite3", expected_log_id="rava-test-log", expected_log_key_sha256=_log_key_fingerprint(private))
    with pytest.raises(TransparencyPinError, match="evidence was modified"):
        store.bootstrap(head)
    assert store.read() is None


def test_durable_pin_rejects_hard_link_aliases(tmp_path: Path):
    from scripts.release.transparency_pin import TransparencyPinError, TransparencyPinStore
    original = tmp_path / "original.db"
    original.touch()
    alias = tmp_path / "pin.sqlite3"
    os.link(original, alias)
    with pytest.raises(TransparencyPinError, match="hard-link aliases"):
        TransparencyPinStore(alias, expected_log_id="rava-test-log", expected_log_key_sha256="a" * 64)


def test_inclusion_proof_rejects_trailing_nodes_after_tree_path_is_exhausted():
    leaf = merkle_leaf_hash(b"single-leaf-tree")
    extra = merkle_leaf_hash(b"attacker-controlled-extra-node")
    forged_root = merkle_node_hash(extra, leaf)
    assert not verify_inclusion_proof(
        leaf_hash=leaf,
        leaf_index=0,
        tree_size=1,
        proof=(extra,),
        expected_root=forged_root,
    )


def test_durable_pin_requires_empty_consistency_proof_for_equal_size_head(tmp_path: Path):
    from scripts.release.transparency_pin import TransparencyPinError, TransparencyPinStore
    private = Ed25519PrivateKey.generate()
    leaf = merkle_leaf_hash(b"one-leaf")
    head = _signed_head(private, 1, leaf)
    store = TransparencyPinStore(tmp_path / "pin.sqlite3", expected_log_id="rava-test-log", expected_log_key_sha256=_log_key_fingerprint(private))
    store.bootstrap(head)
    with pytest.raises(TransparencyPinError, match="equal-size.*empty"):
        store.advance(head, (merkle_leaf_hash(b"extraneous"),))


def test_durable_pin_rejects_log_key_change_without_rotation(tmp_path: Path):
    from scripts.release.transparency_pin import TransparencyPinError, TransparencyPinStore
    original_key = Ed25519PrivateKey.generate()
    replacement_key = Ed25519PrivateKey.generate()
    old_leaf = merkle_leaf_hash(b"old-log-entry")
    appended_leaf = merkle_leaf_hash(b"appended-entry")
    store = TransparencyPinStore(tmp_path / "pin.sqlite3", expected_log_id="rava-test-log", expected_log_key_sha256=_log_key_fingerprint(original_key))
    store.bootstrap(_signed_head(original_key, 1, old_leaf))
    replacement_head = _signed_head(
        replacement_key, 2, merkle_node_hash(old_leaf, appended_leaf)
    )
    with pytest.raises(TransparencyPinError, match="fingerprint"):
        store.advance(replacement_head, (appended_leaf,))
    assert store.read().tree_size == 1


def test_durable_pin_refuses_to_claim_nonempty_foreign_sqlite_database(tmp_path: Path):
    import sqlite3
    from scripts.release.transparency_pin import TransparencyPinError, TransparencyPinStore

    database = tmp_path / "foreign.sqlite3"
    connection = sqlite3.connect(database)
    connection.execute("CREATE TABLE unrelated_data (value TEXT NOT NULL)")
    connection.commit()
    connection.close()

    with pytest.raises(TransparencyPinError, match="non-empty foreign database"):
        TransparencyPinStore(
            database,
            expected_log_id="rava-test-log",
            expected_log_key_sha256="a" * 64,
        )
    connection = sqlite3.connect(database)
    tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    connection.close()
    assert tables == {"unrelated_data"}


def test_durable_pin_rejects_tree_head_timestamp_rollback(tmp_path: Path):
    from scripts.release.transparency_pin import TransparencyPinError, TransparencyPinStore
    private = Ed25519PrivateKey.generate()
    old_leaf = merkle_leaf_hash(b"timestamp-old-leaf")
    new_leaf = merkle_leaf_hash(b"timestamp-new-leaf")
    old_head = _signed_head(private, 1, old_leaf, timestamp="2026-12-31T00:00:10Z")
    new_head = _signed_head(
        private, 2, merkle_node_hash(old_leaf, new_leaf), timestamp="2026-12-31T00:00:09Z"
    )
    store = TransparencyPinStore(
        tmp_path / "pin.sqlite3",
        expected_log_id="rava-test-log",
        expected_log_key_sha256=_log_key_fingerprint(private),
    )
    store.bootstrap(old_head)
    with pytest.raises(TransparencyPinError, match="timestamp rollback"):
        store.advance(new_head, (new_leaf,))
    assert store.read().tree_size == 1


def test_pin_lock_serializes_protected_operation_against_advance(tmp_path: Path):
    from scripts.release.transparency_pin import TransparencyPinStore

    private = Ed25519PrivateKey.generate()
    first_leaf = merkle_leaf_hash(b"locked-first")
    second_leaf = merkle_leaf_hash(b"locked-second")
    first_head = _signed_head(private, 1, first_leaf)
    second_head = _signed_head(private, 2, merkle_node_hash(first_leaf, second_leaf))
    store = TransparencyPinStore(
        tmp_path / "pin.sqlite3",
        expected_log_id="rava-test-log",
        expected_log_key_sha256=_log_key_fingerprint(private),
    )
    pin = store.bootstrap(first_head)
    callback_entered = threading.Event()
    release_callback = threading.Event()
    advance_finished = threading.Event()
    errors: list[BaseException] = []

    def protected_operation():
        callback_entered.set()
        if not release_callback.wait(timeout=5):
            raise AssertionError("test did not release protected operation")

    def run_gate():
        try:
            store.run_if_current(pin, protected_operation)
        except BaseException as exc:
            errors.append(exc)

    def advance_pin():
        try:
            store.advance(second_head, (second_leaf,))
        except BaseException as exc:
            errors.append(exc)
        finally:
            advance_finished.set()

    gate_thread = threading.Thread(target=run_gate)
    gate_thread.start()
    assert callback_entered.wait(timeout=5)
    advance_thread = threading.Thread(target=advance_pin)
    advance_thread.start()
    time.sleep(0.1)
    assert not advance_finished.is_set()
    release_callback.set()
    gate_thread.join(timeout=5)
    advance_thread.join(timeout=5)
    assert not gate_thread.is_alive()
    assert not advance_thread.is_alive()
    assert errors == []
    assert advance_finished.is_set()
    assert store.read().tree_size == 2


def _advance_pin_in_separate_process(
    database_path,
    log_public_key_pem,
    document,
    signature,
    expected_log_key_sha256,
    proof,
    started,
    results,
):
    """Child-process entry point: independently verify and attempt a pin advance."""
    from scripts.release.transparency_pin import TransparencyPinStore

    started.set()
    try:
        head = verify_signed_tree_head(
            document,
            signature,
            log_public_key_pem,
            expected_log_id="rava-test-log",
            now_utc=datetime(2026, 12, 31, tzinfo=timezone.utc),
        )
        store = TransparencyPinStore(
            database_path,
            expected_log_id="rava-test-log",
            expected_log_key_sha256=expected_log_key_sha256,
        )
        advanced = store.advance(head, proof)
        results.put(("ok", advanced.tree_size))
    except BaseException as exc:
        results.put(("error", repr(exc)))


def test_pin_lock_serializes_protected_operation_against_separate_process(tmp_path: Path):
    import multiprocessing

    # Use spawn so the child starts with an independent interpreter and
    # cannot inherit the parent's live SQLite connection or thread state.
    context = multiprocessing.get_context("spawn")
    private = Ed25519PrivateKey.generate()
    public_pem = private.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    first_leaf = merkle_leaf_hash(b"process-locked-first")
    second_leaf = merkle_leaf_hash(b"process-locked-second")
    database = tmp_path / "pin-process.sqlite3"
    fingerprint = _log_key_fingerprint(private)
    from scripts.release.transparency_pin import TransparencyPinStore

    store = TransparencyPinStore(
        database,
        expected_log_id="rava-test-log",
        expected_log_key_sha256=fingerprint,
    )
    pin = store.bootstrap(_signed_head(private, 1, first_leaf))

    document = {
        "schema": "rava.transparency-tree-head/v1",
        "log_id": "rava-test-log",
        "tree_size": 2,
        "root_hash": merkle_node_hash(first_leaf, second_leaf).hex(),
        "sth_timestamp_utc": "2026-12-31T00:00:00Z",
    }
    signature = private.sign(
        b"RAVA-TRANSPARENCY-TREE-HEAD-V1\x00" + canonicalize(document)
    )
    proof = (second_leaf,)
    child_started = context.Event()
    child_results = context.Queue()
    child = context.Process(
        target=_advance_pin_in_separate_process,
        args=(
            str(database),
            public_pem,
            document,
            signature,
            fingerprint,
            proof,
            child_started,
            child_results,
        ),
    )

    callback_entered = threading.Event()
    release_callback = threading.Event()
    gate_errors = []

    def protected_operation():
        callback_entered.set()
        if not release_callback.wait(timeout=5):
            raise AssertionError("test did not release protected operation")

    def run_gate():
        try:
            store.run_if_current(pin, protected_operation)
        except BaseException as exc:
            gate_errors.append(exc)

    gate = threading.Thread(target=run_gate)
    gate.start()
    assert callback_entered.wait(timeout=5)
    child.start()
    assert child_started.wait(timeout=5)
    child.join(timeout=0.25)
    assert child.is_alive(), "separate process advanced the pin while the gate lock was held"

    release_callback.set()
    gate.join(timeout=5)
    # SQLite's configured busy_timeout is 10 seconds; allow the blocked
    # writer to resume after the protected transaction releases its lock.
    child.join(timeout=15)
    assert not gate.is_alive()
    assert not child.is_alive()
    assert gate_errors == []
    assert child.exitcode == 0
    assert child_results.get(timeout=1) == ("ok", 2)
    assert store.read().tree_size == 2
