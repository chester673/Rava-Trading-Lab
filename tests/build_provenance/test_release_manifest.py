from __future__ import annotations

import copy
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from scripts.release.manifest import build_manifest, verify_manifest  # noqa: E402

COMMIT = "0123456789abcdef0123456789abcdef01234567"
DIGEST = "a" * 64


def _build(root: Path) -> dict:
    return build_manifest(
        root,
        release_id="rava-test-001",
        repository="chester673/Rava-Trading-Lab",
        repository_id="1514120608",
        source_commit=COMMIT,
        target_os="linux",
        architecture="x86_64",
        python_version="3.12",
        source_archive_sha256=DIGEST,
        runtime_lock_sha256="b" * 64,
        attestation_bundle_sha256="c" * 64,
    )


def test_manifest_is_deterministic_and_verifies_exact_file_set(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("print('safe')\n", encoding="utf-8")
    (tmp_path / "bin").mkdir()
    executable = tmp_path / "bin" / "worker"
    executable.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    executable.chmod(0o755)

    manifest = _build(tmp_path)
    assert manifest["content"]["file_count"] == 2
    assert manifest["content"]["files"][0]["path"] == "app.py"
    assert manifest["content"]["files"][1]["mode"] == 0o755
    assert verify_manifest(tmp_path, manifest) == verify_manifest(tmp_path, copy.deepcopy(manifest))


def test_manifest_rejects_changed_file_bytes(tmp_path: Path) -> None:
    target = tmp_path / "app.py"
    target.write_text("original", encoding="utf-8")
    manifest = _build(tmp_path)
    target.write_text("tampered", encoding="utf-8")
    with pytest.raises(ValueError, match="differs from manifest"):
        verify_manifest(tmp_path, manifest)


def test_manifest_rejects_extra_and_missing_files(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("original", encoding="utf-8")
    manifest = _build(tmp_path)
    (tmp_path / "extra.py").write_text("extra", encoding="utf-8")
    with pytest.raises(ValueError, match="differs from manifest"):
        verify_manifest(tmp_path, manifest)
    (tmp_path / "extra.py").unlink()
    (tmp_path / "app.py").unlink()
    with pytest.raises(ValueError, match="differs from manifest"):
        verify_manifest(tmp_path, manifest)


@pytest.mark.parametrize("name", ["../escape", "/absolute", "a/../b", "CON", "bad:name", "trailing."])
def test_manifest_path_policy_rejects_unsafe_names(tmp_path: Path, name: str) -> None:
    (tmp_path / "safe").write_text("x", encoding="utf-8")
    manifest = _build(tmp_path)
    manifest["content"]["files"][0]["path"] = name
    with pytest.raises(ValueError):
        verify_manifest(tmp_path, manifest)


def test_manifest_rejects_unknown_fields_and_wrong_repository(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("x", encoding="utf-8")
    manifest = _build(tmp_path)
    altered = copy.deepcopy(manifest)
    altered["unreviewed"] = True
    with pytest.raises(ValueError, match="unrecognized"):
        verify_manifest(tmp_path, altered)
    altered = copy.deepcopy(manifest)
    altered["release"]["repository_id"] = "999"
    with pytest.raises(ValueError, match="repository identity"):
        verify_manifest(tmp_path, altered)


def test_manifest_rejects_symlink(tmp_path: Path) -> None:
    outside = tmp_path.parent / "outside-rava-manifest"
    outside.write_text("outside", encoding="utf-8")
    (tmp_path / "link").symlink_to(outside)
    with pytest.raises(ValueError, match="non-regular"):
        _build(tmp_path)


def test_manifest_rejects_hardlink(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.write_text("same inode", encoding="utf-8")
    os.link(source, tmp_path / "alias")
    with pytest.raises(ValueError, match="hard-linked"):
        _build(tmp_path)


def test_manifest_rejects_digest_and_mode_tampering(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("x", encoding="utf-8")
    manifest = _build(tmp_path)
    altered = copy.deepcopy(manifest)
    altered["content"]["files"][0]["sha256"] = "0" * 64
    with pytest.raises(ValueError, match="differs from manifest"):
        verify_manifest(tmp_path, altered)
    altered = copy.deepcopy(manifest)
    altered["content"]["files"][0]["mode"] = 0o777
    with pytest.raises(ValueError, match="unsupported file mode"):
        verify_manifest(tmp_path, altered)


def test_manifest_rejects_casefold_collisions_and_boolean_counts(tmp_path: Path) -> None:
    (tmp_path / "A.py").write_text("one", encoding="utf-8")
    (tmp_path / "a.py").write_text("two", encoding="utf-8")
    with pytest.raises(ValueError, match="collision"):
        _build(tmp_path)

    (tmp_path / "a.py").unlink()
    manifest = _build(tmp_path)
    manifest["content"]["file_count"] = True
    with pytest.raises(ValueError, match="file_count"):
        verify_manifest(tmp_path, manifest)
