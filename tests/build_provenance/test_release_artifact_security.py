"""Regression tests for Release Artifact Pipeline audit findings.

Covers symlink/TOCTOU hardening in manifest inventory, staging
extraction, install rename, and artifact digest hashing. These tests
exercise only the in-scope pipeline files; Crash Recovery/Checkpoint
files are intentionally untouched.
"""
from __future__ import annotations

import hashlib
import io
import sys
import tarfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from scripts.release.installer import install_release, safe_extract_release  # noqa: E402
from scripts.release.manifest import _validate_path, build_manifest, verify_manifest  # noqa: E402
from scripts.release.release_flow import _file_sha256  # noqa: E402

COMMIT = "0123456789abcdef0123456789abcdef01234567"


def _manifest(root: Path, release_id: str = "rel-sec-1") -> dict:
    return build_manifest(
        root,
        release_id=release_id,
        repository="chester673/Rava-Trading-Lab",
        repository_id="1514120608",
        source_commit=COMMIT,
        target_os="linux",
        architecture="x86_64",
        python_version="3.12",
        source_archive_sha256="a" * 64,
        runtime_lock_sha256="b" * 64,
        attestation_bundle_sha256="c" * 64,
    )


def _tar(path: Path, entries: list[tuple[str, bytes]]) -> None:
    with tarfile.open(path, "w:gz") as archive:
        for name, data in entries:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))


# --- manifest inventory: symlinked root -------------------------------------

def test_verify_manifest_rejects_symlinked_root(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / "app.py").write_bytes(b"trusted")
    manifest = _manifest(source)
    link_root = tmp_path / "link-root"
    link_root.symlink_to(source, target_is_directory=True)
    with pytest.raises(ValueError, match="release root must be a directory"):
        verify_manifest(link_root, manifest)


def test_build_manifest_rejects_symlinked_root(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / "app.py").write_bytes(b"trusted")
    link_root = tmp_path / "link-root"
    link_root.symlink_to(source, target_is_directory=True)
    with pytest.raises(ValueError, match="release root must be a directory"):
        _manifest(link_root)


# --- manifest inventory: TOCTOU symlink swap fails closed --------------------

def test_inventory_open_does_not_follow_swapped_symlink(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Swap a regular file for a symlink between lstat and open: the
    O_NOFOLLOW open must fail closed with ValueError, never hash the
    symlink target outside the release root."""
    source = tmp_path / "source"
    source.mkdir()
    (source / "app.py").write_bytes(b"trusted")
    manifest = _manifest(source)
    outside = tmp_path / "outside"
    outside.write_bytes(b"trusted")  # same bytes: following would pass digest

    import scripts.release.manifest as manifest_module

    real_open = manifest_module.os.open
    swapped = False

    def swapping_open(path, flags, *args, **kwargs):
        nonlocal swapped
        if not swapped and str(path).endswith("app.py"):
            swapped = True
            target = source / "app.py"
            target.unlink()
            target.symlink_to(outside)
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(manifest_module.os, "open", swapping_open)
    with pytest.raises(ValueError):
        verify_manifest(source, manifest)
    assert swapped


def test_inventory_missing_file_during_walk_raises_value_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A file deleted mid-walk must surface as ValueError, not a raw
    FileNotFoundError escaping verify_manifest."""
    source = tmp_path / "source"
    source.mkdir()
    (source / "app.py").write_bytes(b"trusted")
    manifest = _manifest(source)

    import scripts.release.manifest as manifest_module

    real_open = manifest_module.os.open
    removed = False

    def removing_open(path, flags, *args, **kwargs):
        nonlocal removed
        if not removed and str(path).endswith("app.py"):
            removed = True
            (source / "app.py").unlink()
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(manifest_module.os, "open", removing_open)
    with pytest.raises(ValueError):
        verify_manifest(source, manifest)


# --- path depth/length bound --------------------------------------------------

def test_validate_path_rejects_excessive_depth_and_length() -> None:
    with pytest.raises(ValueError, match="depth or length"):
        _validate_path("/".join(["d"] * 1200) + "/f.py")
    with pytest.raises(ValueError, match="depth or length"):
        _validate_path("/".join(["d"] * 40) + "/f.py")
    with pytest.raises(ValueError, match="depth or length"):
        _validate_path("a" * 2000 + ".py")
    assert _validate_path("a/b/c.py") == "a/b/c.py"


# --- installer: symlinked staging parent --------------------------------------

def test_safe_extract_rejects_symlinked_staging_parent(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / "app.py").write_bytes(b"trusted")
    manifest = _manifest(source)
    archive = tmp_path / "release.tar.gz"
    _tar(archive, [("app.py", b"trusted")])
    real_parent = tmp_path / "real"
    real_parent.mkdir()
    link_parent = tmp_path / "link"
    link_parent.symlink_to(real_parent, target_is_directory=True)
    with pytest.raises(ValueError, match="staging parent"):
        safe_extract_release(archive, link_parent / "staging", manifest)
    assert not (real_parent / "staging").exists()


# --- installer: symlinked releases root ---------------------------------------

def test_install_release_rejects_symlinked_releases_root(tmp_path: Path) -> None:
    staging = tmp_path / "staging"
    staging.mkdir()
    (staging / "app.py").write_bytes(b"x")
    real_root = tmp_path / "real-releases"
    real_root.mkdir()
    link_root = tmp_path / "link-releases"
    link_root.symlink_to(real_root, target_is_directory=True)
    with pytest.raises(ValueError, match="release root must not be a symlink"):
        install_release(staging, link_root, "rel-sec-1")
    assert staging.exists()


# --- release_flow: digest hashing must not follow symlinks --------------------

def test_file_sha256_rejects_symlink(tmp_path: Path) -> None:
    target = tmp_path / "target"
    target.write_bytes(b"payload")
    link = tmp_path / "link"
    link.symlink_to(target)
    with pytest.raises(ValueError, match="without following symlinks"):
        _file_sha256(link)


def test_file_sha256_rejects_non_regular_file(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="regular non-symlink"):
        _file_sha256(tmp_path)


def test_file_sha256_hashes_regular_file(tmp_path: Path) -> None:
    target = tmp_path / "data"
    target.write_bytes(b"payload")
    assert _file_sha256(target) == hashlib.sha256(b"payload").hexdigest()
