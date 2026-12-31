#!/usr/bin/env python3
"""Verify that a generated runtime lock is pinned, hashed, and runtime-only."""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

from packaging.requirements import Requirement
from packaging.version import Version

_PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9_.-]*)==([^\s;\\]+)$")
_HASH = re.compile(r"--hash=sha256:([0-9a-fA-F]{64})(?:\s|$)")


def _normalize(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _input_requirements(path: Path) -> dict[str, Requirement]:
    requirements: dict[str, Requirement] = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith(("-r ", "--requirement ", "-c ", "--constraint ", "-")):
            continue
        requirement = Requirement(line)
        normalized = _normalize(requirement.name)
        if normalized in requirements:
            raise ValueError(f"duplicate package in requirements input: {normalized}")
        requirements[normalized] = requirement
    return requirements


def _lock_entries(path: Path) -> dict[str, str]:
    entries: dict[str, str] = {}
    current: str | None = None
    current_version: str | None = None
    hashes: list[str] = []

    def finish() -> None:
        nonlocal current, current_version, hashes
        if current is not None:
            if not hashes:
                raise ValueError(f"{current} has no SHA-256 hash")
            if current in entries:
                raise ValueError(f"duplicate package in runtime lock: {current}")
            entries[current] = current_version or ""
        current, current_version, hashes = None, None, []

    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("--hash="):
            if current is None:
                raise ValueError("hash found without a preceding pinned package")
            found = _HASH.findall(line)
            if not found or line.count("--hash=") != len(found):
                raise ValueError("runtime lock contains a malformed or unsupported hash")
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
        current_version = match.group(2)
    finish()
    return entries


def verify_runtime_lock(lock: Path, runtime_input: Path, dev_input: Path) -> None:
    entries = _lock_entries(lock)
    if not entries:
        raise ValueError("runtime lock is empty")
    runtime_requirements = _input_requirements(runtime_input)
    dev_requirements = _input_requirements(dev_input)
    missing = sorted(runtime_requirements.keys() - entries.keys())
    if missing:
        raise ValueError(f"runtime input packages missing from lock: {', '.join(missing)}")
    for name, requirement in runtime_requirements.items():
        locked_version = Version(entries[name])
        if requirement.specifier and locked_version not in requirement.specifier:
            raise ValueError(
                f"locked version for {name} does not satisfy runtime input: {locked_version}"
            )
    development_only = sorted(
        (dev_requirements.keys() - runtime_requirements.keys()) & entries.keys()
    )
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
