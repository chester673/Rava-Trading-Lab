#!/usr/bin/env python3
"""Build a deterministic runtime-source archive from one exact Git commit."""
from __future__ import annotations

import argparse
import gzip
import io
import os
import re
import tarfile
import subprocess
import sys
import tempfile
from pathlib import Path, PurePosixPath

SOURCE_PATHS = ("backend", "strategy-spec", "contracts", "requirements-runtime.in")


def _git(repo: Path, *args: str) -> bytes:
    result = subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    return result.stdout


def _verify_archive_matches_commit(repo: Path, commit: str, archive_bytes: bytes) -> None:
    """Reject Git archive attributes that omit or rewrite committed source files."""
    tree_output = _git(
        repo, "ls-tree", "-r", "-z", "--full-tree", commit, "--", *SOURCE_PATHS
    )
    expected: dict[str, tuple[str, str]] = {}
    for record in tree_output.split(b"\0"):
        if not record:
            continue
        try:
            metadata, raw_path = record.split(b"\t", 1)
            mode, object_type, oid = metadata.decode("ascii").split(" ")
            path = raw_path.decode("utf-8")
        except (ValueError, UnicodeDecodeError) as exc:
            raise ValueError("Git source tree contains an unsupported entry") from exc
        if object_type != "blob" or mode not in {"100644", "100755", "120000"}:
            raise ValueError(f"unsupported Git source entry: {path}")
        if path in expected:
            raise ValueError(f"duplicate Git source path: {path}")
        expected[path] = (mode, oid)

    if not expected:
        raise ValueError("approved source paths contain no tracked files")

    expected_directories: set[str] = set()
    for path in expected:
        parent = PurePosixPath(path).parent
        while str(parent) != ".":
            expected_directories.add(str(parent))
            parent = parent.parent

    try:
        with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r:") as tar:
            members = tar.getmembers()
            actual_files: dict[str, tarfile.TarInfo] = {}
            actual_directories: set[str] = set()
            for member in members:
                name = member.name.rstrip("/")
                pure = PurePosixPath(name)
                if pure.is_absolute() or ".." in pure.parts or not name:
                    raise ValueError("source archive contains an unsafe path")
                if member.isdir():
                    actual_directories.add(name)
                elif member.isfile() or member.issym():
                    if name in actual_files:
                        raise ValueError(f"source archive contains duplicate path: {name}")
                    actual_files[name] = member
                else:
                    raise ValueError(f"source archive contains unsupported entry: {name}")

            if set(actual_files) != set(expected):
                missing = sorted(set(expected) - set(actual_files))
                extra = sorted(set(actual_files) - set(expected))
                raise ValueError(
                    f"source archive file set differs from Git tree; missing={missing}, extra={extra}"
                )
            if not actual_directories.issubset(expected_directories):
                raise ValueError("source archive contains unexpected directories")

            for path, (mode, oid) in expected.items():
                member = actual_files[path]
                blob = _git(repo, "cat-file", "blob", oid)
                if mode == "120000":
                    if not member.issym() or os.fsencode(member.linkname) != blob:
                        raise ValueError(f"source archive symlink differs from Git blob: {path}")
                else:
                    if not member.isfile():
                        raise ValueError(f"source archive entry type differs from Git tree: {path}")
                    stream = tar.extractfile(member)
                    if stream is None or stream.read() != blob:
                        raise ValueError(f"source archive content differs from Git blob: {path}")
                    expected_mode = 0o775 if mode == "100755" else 0o664
                    if member.mode & 0o777 != expected_mode:
                        raise ValueError(f"source archive mode differs from Git tree: {path}")
    except tarfile.TarError as exc:
        raise ValueError("source archive is not a valid tar stream") from exc


def build_source_archive(repo: Path, commit: str, output: Path) -> None:
    if not re.fullmatch(r"[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", commit):
        raise ValueError("commit must be a full Git object ID")
    repo = repo.resolve(strict=True)
    if not repo.is_dir():
        raise ValueError("repo must be a directory")

    resolved = _git(repo, "rev-parse", "--verify", f"{commit}^{{commit}}").decode("ascii").strip()
    if resolved.lower() != commit.lower():
        raise ValueError("commit did not resolve to the exact requested object")

    archive = _git(repo, "-c", "tar.umask=0002", "archive", "--format=tar", resolved, "--", *SOURCE_PATHS)
    _verify_archive_matches_commit(repo, resolved, archive)
    output = output.resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary_name = tempfile.mkstemp(
        prefix=f".{output.name}.", suffix=".tmp", dir=output.parent
    )
    try:
        with os.fdopen(fd, "wb") as raw:
            with gzip.GzipFile(
                fileobj=raw, mode="wb", filename="", mtime=0, compresslevel=9
            ) as compressed:
                compressed.write(archive)
            raw.flush()
            os.fsync(raw.fileno())
        os.replace(temporary_name, output)
    except BaseException:
        try:
            os.unlink(temporary_name)
        except FileNotFoundError:
            pass
        raise


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--commit", required=True)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        build_source_archive(args.repo, args.commit, args.output)
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"source archive failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
