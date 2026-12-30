#!/usr/bin/env python3
"""Verify that a generated runtime lock is pinned, hashed, and runtime-only."""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

_NAME = re.compile(r"^([A-Za-z0-9][A-Za-z0-9_.-]*)")
_PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9_.-]*)==([^\s;\\]+)$")
_HASH = re.compile(r"--hash=sha256:([0-9a-fA-F]{64})(?:\s|$)")


def _normalize(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _input_names(path: Path) -> set[str]:
    names: set[str] = set()
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith(
            ("-r ", "--requirement ", "-c ", "--constraint ", "-")
        ):
            continue
        match = _NAME.match(line)
        if match:
            names.add(_normalize(match.group(1)))
    return names


def _lock_entries(path: Path) -> set[str]:
    entries: set[str] = set()
    current: str | None = None
    hashes: list[str] = []

    def finish() -> None:
        nonlocal current, hashes
        if current is not None:
            if not hashes:
                raise ValueError(f"{current} has no SHA-256 hash")
            if current in entries:
                raise ValueError(f"duplicate package in runtime lock: {current}")
            entries.add(current)
        current, hashes = None, []

    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("--hash="):
            if current is None:
                raise ValueError("hash found without a preceding pinned package")
            found = _HASH.findall(line)
            if not found:
                raise ValueError("runtime lock contains a malformed SHA-256 hash")
            hashes.extend(found)
            continue
        if line.startswith("--"):
            raise ValueError(f"unsupported lock option: {line}")
        requirement = line.split(";", 1)[0].strip().rstrip("\\").strip()
        match = _PIN.fullmatch(requirement)
        if not match:
            raise ValueError(f"runtime lock entry is not exactly pinned: {line}")
        finish()
        current = _normalize(match.group(1))
    finish()
    return entries


def verify_runtime_lock(lock: Path, runtime_input: Path, dev_input: Path) -> None:
    entries = _lock_entries(lock)
    if not entries:
        raise ValueError("runtime lock is empty")
    runtime_names = _input_names(runtime_input)
    dev_names = _input_names(dev_input)
    missing = sorted(runtime_names - entries)
    if missing:
        raise ValueError(f"runtime input packages missing from lock: {', '.join(missing)}")
    development_only = sorted((dev_names - runtime_names) & entries)
    if development_only:
        raise ValueError(
            "development-only dependency in runtime lock: " + ", ".join(development_only)
        )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lock", required=True, type=Path)
    parser.add_argument("--runtime-input", required=True, type=Path)
    parser.add_argument("--dev-input", required=True, type=Path)
    args = parser.parse_args()
    try:
        verify_runtime_lock(args.lock, args.runtime_input, args.dev_input)
    except (OSError, ValueError) as exc:
        print(f"runtime lock verification failed: {exc}", file=sys.stderr)
        return 1
    print("runtime lock verified")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
