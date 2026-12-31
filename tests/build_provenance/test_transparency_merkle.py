from __future__ import annotations

import hashlib
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from scripts.release.transparency import (
    merkle_leaf_hash,
    merkle_node_hash,
    verify_consistency_proof,
    verify_inclusion_proof,
)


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


from datetime import datetime, timezone

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from scripts.release.canonical_json import canonicalize, sha256_hex
from scripts.release.checkpoint import DOMAIN as CHECKPOINT_DOMAIN
from scripts.release.transparency import (
    TransparencyError,
    checkpoint_record_leaf_hash,
    verify_signed_tree_head,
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

    rsa_private = __import__("cryptography.hazmat.primitives.asymmetric.rsa", fromlist=["generate_private_key"]).generate_private_key(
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
