from __future__ import annotations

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
