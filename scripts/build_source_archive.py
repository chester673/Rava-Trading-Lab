#!/usr/bin/env python3
"""Build a deterministic runtime-source archive from one exact Git commit."""
from __future__ import annotations

import argparse
import gzip
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

SOURCE_PATHS = ("backend", "strategy-spec", "contracts", "requirements-runtime.in")


def _git(repo: Path, *args: str) -> bytes:
    result = subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    return result.stdout


def build_source_archive(repo: Path, commit: str, output: Path) -> None:
    if not re.fullmatch(r"[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", commit):
        raise ValueError("commit must be a full Git object ID")
    repo = repo.resolve(strict=True)
    if not repo.is_dir():
        raise ValueError("repo must be a directory")

    resolved = _git(repo, "rev-parse", "--verify", f"{commit}^{{commit}}").decode("ascii").strip()
    if resolved.lower() != commit.lower():
        raise ValueError("commit did not resolve to the exact requested object")

    archive = _git(repo, "archive", "--format=tar", resolved, "--", *SOURCE_PATHS)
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
