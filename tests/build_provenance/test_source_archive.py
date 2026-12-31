from __future__ import annotations

import gzip
import subprocess
import sys
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BUILDER = ROOT / "scripts" / "build_source_archive.py"


def _git(repo: Path, *args: str) -> str:
    return subprocess.check_output(["git", *args], cwd=repo, text=True).strip()


def _fixture_repo(tmp_path: Path) -> tuple[Path, str]:
    repo = tmp_path / "source"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "tests@example.invalid")
    _git(repo, "config", "user.name", "Build provenance tests")

    for name in ("backend/app.py", "strategy-spec/schema.json",
                 "contracts/api.json", "requirements-runtime.in",
                 "android/private.txt", "mt5/ea.mq5", "tests/test_local.py"):
        path = repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"fixture:{name}\n", encoding="utf-8")

    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "fixture source")
    commit = _git(repo, "rev-parse", "HEAD")
    (repo / "backend/app.py").write_text("uncommitted change\n", encoding="utf-8")
    return repo, commit


def _build(repo: Path, commit: str, output: Path) -> None:
    result = subprocess.run(
        [sys.executable, str(BUILDER), "--repo", str(repo),
         "--commit", commit, "--output", str(output)],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr


def test_source_archive_is_deterministic_and_contains_only_runtime_source(tmp_path: Path) -> None:
    repo, commit = _fixture_repo(tmp_path)
    first = tmp_path / "first.tar.gz"
    second = tmp_path / "second.tar.gz"

    _build(repo, commit, first)
    _build(repo, commit, second)

    assert first.read_bytes() == second.read_bytes()
    with gzip.open(first, "rb") as compressed:
        tar_bytes = tmp_path / "archive.tar"
        tar_bytes.write_bytes(compressed.read())

    with tarfile.open(tar_bytes, "r:") as archive:
        names = set(archive.getnames())
        archived_backend = archive.extractfile("backend/app.py").read()

    assert names == {
        "backend", "backend/app.py",
        "strategy-spec", "strategy-spec/schema.json",
        "contracts", "contracts/api.json",
        "requirements-runtime.in",
    }
    assert archived_backend == b"fixture:backend/app.py\n"


def test_source_archive_rejects_a_non_commit_reference(tmp_path: Path) -> None:
    repo, _ = _fixture_repo(tmp_path)
    output = tmp_path / "invalid.tar.gz"
    result = subprocess.run(
        [sys.executable, str(BUILDER), "--repo", str(repo),
         "--commit", "not-a-commit", "--output", str(output)],
        capture_output=True,
        text=True,
    )

    assert result.returncode != 0
    assert not output.exists()



def test_source_archive_rejects_export_ignore(tmp_path: Path) -> None:
    repo, _ = _fixture_repo(tmp_path)
    (repo / ".gitattributes").write_text(
        "backend/app.py export-ignore\n", encoding="utf-8"
    )
    _git(repo, "add", ".gitattributes")
    _git(repo, "commit", "-qm", "hide a source file from Git archives")
    commit = _git(repo, "rev-parse", "HEAD")
    output = tmp_path / "rejected-ignore.tar.gz"

    result = subprocess.run(
        [sys.executable, str(BUILDER), "--repo", str(repo),
         "--commit", commit, "--output", str(output)],
        capture_output=True,
        text=True,
    )

    assert result.returncode != 0
    assert "source archive file set differs from Git tree" in result.stderr
    assert not output.exists()


def test_source_archive_rejects_export_subst_rewriting(tmp_path: Path) -> None:
    repo, _ = _fixture_repo(tmp_path)
    (repo / "contracts/api.json").write_text(
        'revision="$Format:%H$"\n', encoding="utf-8"
    )
    (repo / ".gitattributes").write_text(
        "contracts/api.json export-subst\n", encoding="utf-8"
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "rewrite source content in Git archives")
    commit = _git(repo, "rev-parse", "HEAD")
    output = tmp_path / "rejected-subst.tar.gz"

    result = subprocess.run(
        [sys.executable, str(BUILDER), "--repo", str(repo),
         "--commit", commit, "--output", str(output)],
        capture_output=True,
        text=True,
    )

    assert result.returncode != 0
    assert "source archive content differs from Git blob" in result.stderr
    assert not output.exists()


def test_source_archive_rejects_symlinks_in_release_v1(tmp_path: Path) -> None:
    repo, _ = _fixture_repo(tmp_path)
    target = repo / "backend" / "linked.txt"
    target.symlink_to("app.py")
    _git(repo, "add", "backend/linked.txt")
    _git(repo, "commit", "-qm", "add a source symlink")
    commit = _git(repo, "rev-parse", "HEAD")
    output = tmp_path / "rejected-symlink.tar.gz"

    result = subprocess.run(
        [sys.executable, str(BUILDER), "--repo", str(repo),
         "--commit", commit, "--output", str(output)],
        capture_output=True,
        text=True,
    )

    assert result.returncode != 0
    assert "symlinks are forbidden" in result.stderr
    assert not output.exists()
