from __future__ import annotations

import hashlib
import os

import pytest

from backend.app.dependency_lock_resolver import (
    ContentAddressedDependencyLockResolver,
    DependencyLockArtifactError,
)


def _reference(content: bytes) -> str:
    return "artifact://dependency-lock/sha256/" + hashlib.sha256(content).hexdigest()


def _store(tmp_path, content: bytes):
    root = tmp_path / "lock-store"
    digest_dir = root / "sha256"
    digest_dir.mkdir(parents=True)
    (digest_dir / hashlib.sha256(content).hexdigest()).write_bytes(content)
    return root


def test_resolver_returns_exact_content_addressed_lock_bytes(tmp_path):
    content = b"package-a==1.2.3 --hash=sha256:" + (b"a" * 64) + b"\n"
    root = _store(tmp_path, content)
    resolver = ContentAddressedDependencyLockResolver(root)

    assert resolver.resolve_dependency_lock(_reference(content)) == content


def test_resolver_returns_none_for_missing_digest_object(tmp_path):
    root = tmp_path / "lock-store"
    (root / "sha256").mkdir(parents=True)
    resolver = ContentAddressedDependencyLockResolver(root)

    assert resolver.resolve_dependency_lock("artifact://dependency-lock/sha256/" + "0" * 64) is None


@pytest.mark.parametrize("reference", [
    "",
    "file:///etc/passwd",
    "https://example.invalid/lock",
    "artifact://dependency-lock/sha256/" + "A" * 64,
    "artifact://dependency-lock/sha256/" + "0" * 63,
    "artifact://dependency-lock/sha256/" + "0" * 64 + "/../../secret",
    "artifact://dependency-lock/sha256/" + "0" * 64 + "?download=1",
])
def test_resolver_rejects_noncanonical_or_path_like_references(tmp_path, reference):
    resolver = ContentAddressedDependencyLockResolver(tmp_path)

    with pytest.raises(DependencyLockArtifactError):
        resolver.resolve_dependency_lock(reference)


def test_resolver_rejects_content_that_does_not_match_address(tmp_path):
    expected = b"expected-lock-content"
    actual = b"tampered-lock-content"
    root = tmp_path / "lock-store"
    digest_dir = root / "sha256"
    digest_dir.mkdir(parents=True)
    (digest_dir / hashlib.sha256(expected).hexdigest()).write_bytes(actual)
    resolver = ContentAddressedDependencyLockResolver(root)

    with pytest.raises(DependencyLockArtifactError, match="does not match"):
        resolver.resolve_dependency_lock(_reference(expected))


def test_resolver_rejects_symlink_artifact(tmp_path):
    content = b"lock-content"
    root = tmp_path / "lock-store"
    digest_dir = root / "sha256"
    digest_dir.mkdir(parents=True)
    target = tmp_path / "outside-lock"
    target.write_bytes(content)
    (digest_dir / hashlib.sha256(content).hexdigest()).symlink_to(target)
    resolver = ContentAddressedDependencyLockResolver(root)

    with pytest.raises(OSError):
        resolver.resolve_dependency_lock(_reference(content))


def test_resolver_rejects_symlink_digest_directory(tmp_path):
    content = b"lock-content"
    root = tmp_path / "lock-store"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / hashlib.sha256(content).hexdigest()).write_bytes(content)
    (root / "sha256").symlink_to(outside, target_is_directory=True)
    resolver = ContentAddressedDependencyLockResolver(root)

    with pytest.raises(OSError):
        resolver.resolve_dependency_lock(_reference(content))


def test_resolver_rejects_oversized_artifact_before_reading(tmp_path):
    content = b"x" * (16 * 1024 * 1024 + 1)
    root = _store(tmp_path, b"placeholder")
    digest = hashlib.sha256(content).hexdigest()
    (root / "sha256" / digest).write_bytes(content)
    resolver = ContentAddressedDependencyLockResolver(root)

    with pytest.raises(DependencyLockArtifactError, match="size limit"):
        resolver.resolve_dependency_lock("artifact://dependency-lock/sha256/" + digest)


def test_resolver_rejects_symlinked_store_root(tmp_path):
    content = b"lock-content"
    real_root = _store(tmp_path, content)
    linked_root = tmp_path / "linked-store"
    linked_root.symlink_to(real_root, target_is_directory=True)
    resolver = ContentAddressedDependencyLockResolver(linked_root)

    with pytest.raises(OSError):
        resolver.resolve_dependency_lock(_reference(content))
