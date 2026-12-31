from __future__ import annotations

import io
import sys
import tarfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from scripts.release.installer import install_release, safe_extract_release  # noqa: E402
from scripts.release.manifest import build_manifest  # noqa: E402
from scripts.release.canonical_json import sha256_hex  # noqa: E402


def _manifest(root: Path) -> dict:
    return build_manifest(
        root,
        release_id="release-test-1",
        repository="chester673/Rava-Trading-Lab",
        repository_id="1514120608",
        source_commit="0123456789abcdef0123456789abcdef01234567",
        target_os="linux",
        architecture="x86_64",
        python_version="3.12",
        source_archive_sha256="a" * 64,
        runtime_lock_sha256="b" * 64,
        attestation_bundle_sha256="c" * 64,
    )


def _archive(path: Path, entries: list[tuple[str, bytes, str]]) -> None:
    with tarfile.open(path, "w:gz") as archive:
        for name, data, kind in entries:
            info = tarfile.TarInfo(name)
            if kind == "symlink":
                info.type = tarfile.SYMTYPE
                info.linkname = data.decode()
                archive.addfile(info)
            else:
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))


def test_safe_extractor_installs_only_manifest_files(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / "app.py").write_bytes(b"trusted")
    manifest = _manifest(source)
    archive = tmp_path / "release.tar.gz"
    _archive(archive, [("app.py", b"trusted", "file")])
    staging = tmp_path / "staging"
    digest = safe_extract_release(archive, staging, manifest)
    assert len(digest) == 64
    assert (staging / "app.py").read_bytes() == b"trusted"
    installed = install_release(staging, tmp_path / "releases", "release-test-1")
    assert (installed / "app.py").read_bytes() == b"trusted"
    assert not staging.exists()


def test_safe_extractor_rejects_path_traversal_and_cleans_staging(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / "app.py").write_bytes(b"trusted")
    manifest = _manifest(source)
    archive = tmp_path / "bad.tar.gz"
    _archive(archive, [("../escape", b"bad", "file")])
    staging = tmp_path / "staging"
    with pytest.raises(ValueError, match="unsafe manifest path"):
        safe_extract_release(archive, staging, manifest)
    assert not staging.exists()


def test_safe_extractor_rejects_symlinks_and_extra_files(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / "app.py").write_bytes(b"trusted")
    manifest = _manifest(source)
    for entries in (
        [("app.py", b"trusted", "file"), ("link", b"app.py", "symlink")],
        [("app.py", b"trusted", "file"), ("extra", b"no", "file")],
    ):
        archive = tmp_path / "bad.tar.gz"
        _archive(archive, entries)
        with pytest.raises(ValueError):
            safe_extract_release(archive, tmp_path / "staging", manifest)
        assert not (tmp_path / "staging").exists()


def test_safe_extractor_rejects_digest_tampering(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / "app.py").write_bytes(b"trusted")
    manifest = _manifest(source)
    archive = tmp_path / "bad.tar.gz"
    _archive(archive, [("app.py", b"tampered", "file")])
    with pytest.raises(ValueError, match="size differs|digest differs"):
        safe_extract_release(archive, tmp_path / "staging", manifest)


def test_install_release_refuses_to_replace_existing_release(tmp_path: Path) -> None:
    staging = tmp_path / "staging"
    staging.mkdir()
    releases = tmp_path / "releases"
    releases.mkdir()
    (releases / "release-test-1").mkdir()
    with pytest.raises(FileExistsError):
        install_release(staging, releases, "release-test-1")
    assert staging.exists()
