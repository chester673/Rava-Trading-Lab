from __future__ import annotations

import hashlib

import pytest

from git_object_verification import (
    GitObjectVerificationError,
    verify_git_commit_tree,
)


def _oid(kind: str, data: bytes, fmt: str = "sha1") -> str:
    payload = kind.encode() + b" " + str(len(data)).encode() + b"\0" + data
    return (hashlib.sha1 if fmt == "sha1" else hashlib.sha256)(payload).hexdigest()


def _fixture(*, fmt: str = "sha1", mode: bytes = b"100644", content: bytes = b"engine") :
    width = 20 if fmt == "sha1" else 32
    objects: dict[str, tuple[str, bytes]] = {}

    def add(kind: str, data: bytes) -> str:
        oid = _oid(kind, data, fmt)
        objects[oid] = (kind, data)
        return oid

    blob_oid = add("blob", content)
    tree_data = mode + b" engine.py\0" + bytes.fromhex(blob_oid)
    tree_oid = add("tree", tree_data)
    commit_data = (
        b"tree " + tree_oid.encode() + b"\n"
        b"author Test <test@example.invalid> 1 +0000\n"
        b"committer Test <test@example.invalid> 1 +0000\n\nfixture\n"
    )
    commit_oid = add("commit", commit_data)
    return fmt, commit_oid, tree_oid, objects, {"engine.py": content}


def test_verifies_real_git_object_hashes_and_tree_contents():
    fmt, commit, tree, objects, files = _fixture()
    verified = verify_git_commit_tree(
        object_format=fmt, expected_commit_oid=commit, git_objects=objects
    )
    assert verified.commit_oid == commit
    assert verified.root_tree_oid == tree
    assert dict(verified.tree_files) == files
    assert dict(verified.tree_modes) == {"engine.py": "100644"}


def test_supports_sha256_git_object_format():
    fmt, commit, _, objects, files = _fixture(fmt="sha256")
    verified = verify_git_commit_tree(
        object_format=fmt, expected_commit_oid=commit, git_objects=objects
    )
    assert dict(verified.tree_files) == files


def test_rejects_tampered_object_bytes():
    fmt, commit, _, objects, _ = _fixture()
    tampered = dict(objects)
    oid, (kind, data) = next(iter(tampered.items()))
    tampered[oid] = (kind, data + b"tampered")
    with pytest.raises(GitObjectVerificationError, match="identifier mismatch"):
        verify_git_commit_tree(
            object_format=fmt, expected_commit_oid=commit, git_objects=tampered
        )


def test_rejects_missing_reachable_blob():
    fmt, commit, _, objects, _ = _fixture()
    missing = dict(objects)
    blob_oid = next(oid for oid, record in missing.items() if record[0] == "blob")
    del missing[blob_oid]
    with pytest.raises(GitObjectVerificationError, match="blob object is missing"):
        verify_git_commit_tree(
            object_format=fmt, expected_commit_oid=commit, git_objects=missing
        )


def test_rejects_unresolved_gitlink_submodule():
    fmt = "sha1"
    submodule_oid = "a" * 40
    tree_data = b"160000 submodule\0" + bytes.fromhex(submodule_oid)
    tree_oid = _oid("tree", tree_data)
    commit_data = b"tree " + tree_oid.encode() + b"\n\na"
    commit_oid = _oid("commit", commit_data)
    objects = {
        tree_oid: ("tree", tree_data),
        commit_oid: ("commit", commit_data),
    }
    with pytest.raises(GitObjectVerificationError, match="unresolved Git submodule"):
        verify_git_commit_tree(
            object_format=fmt, expected_commit_oid=commit_oid, git_objects=objects
        )


def test_rejects_unresolved_git_lfs_pointer():
    pointer = (
        b"version https://git-lfs.github.com/spec/v1\n"
        b"oid sha256:" + b"1" * 64 + b"\nsize 6\n"
    )
    fmt, commit, _, objects, _ = _fixture(content=pointer)
    with pytest.raises(GitObjectVerificationError, match="unresolved Git LFS"):
        verify_git_commit_tree(
            object_format=fmt, expected_commit_oid=commit, git_objects=objects
        )


def test_rejects_unsupported_object_format():
    with pytest.raises(GitObjectVerificationError, match="unsupported"):
        verify_git_commit_tree(
            object_format="sha-1", expected_commit_oid="a" * 40, git_objects={}
        )


def test_preserves_symlink_mode_without_following_target():
    fmt, commit, _, objects, _ = _fixture(mode=b"120000", content=b"../outside")
    verified = verify_git_commit_tree(
        object_format=fmt, expected_commit_oid=commit, git_objects=objects
    )
    assert dict(verified.tree_modes) == {"engine.py": "120000"}
    assert dict(verified.tree_files) == {"engine.py": b"../outside"}


def test_rejects_wrong_commit_bytes_even_when_expected_oid_is_echoed():
    fmt, commit, _, objects, _ = _fixture()
    altered = dict(objects)
    kind, raw = altered[commit]
    altered[commit] = (kind, raw + b" altered")
    with pytest.raises(GitObjectVerificationError, match="identifier mismatch"):
        verify_git_commit_tree(
            object_format=fmt, expected_commit_oid=commit, git_objects=altered
        )
