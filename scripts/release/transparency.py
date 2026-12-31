"""RFC 6962-style SHA-256 Merkle proof primitives for release transparency."""
from __future__ import annotations

import hashlib
from collections.abc import Sequence


_HASH_SIZE = hashlib.sha256().digest_size
_MAX_PROOF_NODES = 64


def merkle_leaf_hash(leaf: bytes) -> bytes:
    """Hash a raw, already-canonically-encoded leaf with RFC 6962 domain separation."""
    if not isinstance(leaf, bytes):
        raise TypeError("Merkle leaf must be bytes")
    return hashlib.sha256(b"\\x00" + leaf).digest()


def merkle_node_hash(left: bytes, right: bytes) -> bytes:
    """Hash two 32-byte child hashes with RFC 6962 node domain separation."""
    if not _valid_hash(left) or not _valid_hash(right):
        raise ValueError("Merkle child hashes must each be exactly 32 bytes")
    return hashlib.sha256(b"\\x01" + left + right).digest()


def _valid_hash(value: object) -> bool:
    return isinstance(value, bytes) and len(value) == _HASH_SIZE


def _valid_proof(proof: object) -> bool:
    return (
        isinstance(proof, (tuple, list))
        and len(proof) <= _MAX_PROOF_NODES
        and all(_valid_hash(item) for item in proof)
    )


def verify_inclusion_proof(
    *,
    leaf_hash: bytes,
    leaf_index: int,
    tree_size: int,
    proof: Sequence[bytes],
    expected_root: bytes,
) -> bool:
    """Verify an inclusion path for a leaf in a tree of the stated size.

    The caller supplies the domain-separated leaf hash, not the raw leaf bytes.
    Invalid or malformed proof material returns False; no provider data is trusted.
    """
    if (
        not _valid_hash(leaf_hash)
        or not _valid_hash(expected_root)
        or type(leaf_index) is not int
        or type(tree_size) is not int
        or tree_size < 1
        or leaf_index < 0
        or leaf_index >= tree_size
        or not _valid_proof(proof)
    ):
        return False

    fn = leaf_index
    sn = tree_size - 1
    calculated = leaf_hash
    for sibling in proof:
        if fn & 1 or fn == sn:
            calculated = merkle_node_hash(sibling, calculated)
            while fn != 0 and (fn & 1) == 0:
                fn >>= 1
                sn >>= 1
        else:
            calculated = merkle_node_hash(calculated, sibling)
        fn >>= 1
        sn >>= 1

    return sn == 0 and calculated == expected_root


def verify_consistency_proof(
    *,
    old_tree_size: int,
    new_tree_size: int,
    old_root: bytes,
    new_root: bytes,
    proof: Sequence[bytes],
) -> bool:
    """Verify that the old tree is an unchanged prefix of the new tree.

    A zero-sized bootstrap tree is deliberately not accepted here: bootstrap
    requires a separately authenticated initial pin. Equal-size heads require
    identical roots and an empty proof.
    """
    if (
        type(old_tree_size) is not int
        or type(new_tree_size) is not int
        or old_tree_size < 1
        or new_tree_size < old_tree_size
        or not _valid_hash(old_root)
        or not _valid_hash(new_root)
        or not _valid_proof(proof)
    ):
        return False

    if old_tree_size == new_tree_size:
        return len(proof) == 0 and old_root == new_root

    fn = old_tree_size - 1
    sn = new_tree_size - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1

    proof_index = 0
    if fn == 0:
        first = old_root
        second = old_root
    else:
        if not proof:
            return False
        first = proof[0]
        second = proof[0]
        proof_index = 1

    for sibling in proof[proof_index:]:
        if sn == 0:
            return False
        if (fn & 1) or fn == sn:
            first = merkle_node_hash(sibling, first)
            second = merkle_node_hash(sibling, second)
            while fn != 0 and (fn & 1) == 0:
                fn >>= 1
                sn >>= 1
        else:
            second = merkle_node_hash(second, sibling)
        fn >>= 1
        sn >>= 1

    return first == old_root and second == new_root and sn == 0
