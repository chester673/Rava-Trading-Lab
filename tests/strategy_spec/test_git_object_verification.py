from __future__ import annotations

import hashlib
import os
import shutil
import subprocess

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


@pytest.mark.skipif(shutil.which("git") is None, reason="Git CLI is required for this fixture")
def test_verifies_objects_exported_from_a_real_local_git_repository(tmp_path):
    env = os.environ.copy()
    env.update({
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "HOME": str(tmp_path),
        "GIT_AUTHOR_NAME": "Fixture",
        "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
        "GIT_COMMITTER_NAME": "Fixture",
        "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
        "GIT_AUTHOR_DATE": "2001-01-01T00:00:00Z",
        "GIT_COMMITTER_DATE": "2001-01-01T00:00:00Z",
    })

    def git(*args):
        return subprocess.run(
            ["git", *args],
            cwd=tmp_path,
            env=env,
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        ).stdout

    git("init", "--quiet", "--object-format=sha1")
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "engine.py").write_bytes(b"def run(): return 42\n")
    git("add", "src/engine.py")
    git("commit", "--quiet", "-m", "fixture")
    commit_oid = git("rev-parse", "HEAD").decode().strip()
    root_tree_oid = git("rev-parse", "HEAD^{tree}").decode().strip()

    reachable = {commit_oid, root_tree_oid}
    listing = git("ls-tree", "-r", "-t", "-z", "--full-tree", "HEAD")
    for record in listing.split(b"\0"):
        if not record:
            continue
        metadata = record.split(b"\t", 1)[0].decode("ascii")
        _, _, oid = metadata.split(" ")
        reachable.add(oid)

    batch = subprocess.run(
        ["git", "cat-file", "--batch"],
        cwd=tmp_path,
        env=env,
        input=("".join(oid + "\n" for oid in sorted(reachable))).encode(),
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ).stdout
    objects = {}
    offset = 0
    while offset < len(batch):
        header_end = batch.index(b"\n", offset)
        oid, kind, size_text = batch[offset:header_end].decode("ascii").split(" ")
        size = int(size_text)
        data_start = header_end + 1
        data_end = data_start + size
        objects[oid] = (kind, batch[data_start:data_end])
        offset = data_end + 1

    verified = verify_git_commit_tree(
        object_format="sha1",
        expected_commit_oid=commit_oid,
        git_objects=objects,
    )
    assert verified.root_tree_oid == root_tree_oid
    assert dict(verified.tree_files) == {"src/engine.py": b"def run(): return 42\n"}


def test_rejects_file_mode_tampering_in_tree_object():
    fmt, commit, _, objects, _ = _fixture()
    altered = dict(objects)
    tree_oid = next(oid for oid, record in altered.items() if record[0] == "tree")
    _, tree_data = altered[tree_oid]
    altered[tree_oid] = ("tree", tree_data.replace(b"100644 ", b"100755 ", 1))
    with pytest.raises(GitObjectVerificationError, match="identifier mismatch"):
        verify_git_commit_tree(
            object_format=fmt, expected_commit_oid=commit, git_objects=altered
        )
