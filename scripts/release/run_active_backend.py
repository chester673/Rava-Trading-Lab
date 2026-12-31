#!/usr/bin/env python3
"""Root-provisioned launcher for the immutable active Rava release."""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping


SAFE_RELEASE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
FULL_COMMIT = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")


@dataclass(frozen=True)
class RuntimeExecPlan:
    release_id: str
    source_commit: str
    release_root: Path
    python_executable: Path
    argv: list[str]
    environment: dict[str, str]


def _strict_json(raw: bytes):
    def unique_pairs(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate JSON key: {key}")
            result[key] = value
        return result

    def reject_constant(value):
        raise ValueError(f"non-finite JSON number is forbidden: {value}")

    try:
        return json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=unique_pairs,
            parse_constant=reject_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("active release manifest is not valid UTF-8 JSON") from exc


def build_runtime_exec_plan(
    *,
    active_root: Path,
    releases_root: Path,
    manifest_root: Path,
    runtime_root: Path,
    environment: Mapping[str, str],
) -> RuntimeExecPlan:
    for root in (active_root, releases_root, manifest_root, runtime_root):
        if root.is_symlink():
            raise ValueError("runtime launcher roots must not be symlinks")
    pointer = active_root / "current"
    if pointer.is_symlink() is False:
        raise ValueError("active/current must be a symlink")
    release_root = pointer.resolve(strict=True)
    releases = releases_root.resolve(strict=True)
    if release_root.parent != releases or not release_root.is_dir():
        raise ValueError("active release resolves outside the approved releases root")
    release_id = release_root.name
    if not SAFE_RELEASE_ID.fullmatch(release_id):
        raise ValueError("active release ID is unsafe")

    if manifest_root.is_symlink():
        raise ValueError("manifest root must not be a symlink")
    manifest_path = manifest_root / f"{release_id}.json"
    if manifest_path.is_symlink() or not manifest_path.is_file():
        raise ValueError("active release manifest is missing or unsafe")
    manifest = _strict_json(manifest_path.read_bytes())
    release = manifest.get("release") if isinstance(manifest, dict) else None
    if not isinstance(release, dict) or release.get("release_id") != release_id:
        raise ValueError("active release manifest identity mismatch")
    source_commit = release.get("source_commit")
    if not isinstance(source_commit, str) or not FULL_COMMIT.fullmatch(source_commit):
        raise ValueError("active release source Commit is invalid")

    if environment.get("RAVA_RELEASE_ID") != release_id:
        raise ValueError("systemd release identity environment does not match active pointer")
    if environment.get("RAVA_SOURCE_COMMIT") != source_commit:
        raise ValueError("systemd source Commit environment does not match active manifest")

    if runtime_root.is_symlink():
        raise ValueError("runtime root must not be a symlink")
    venv_root = runtime_root / release_id
    if venv_root.is_symlink() or not venv_root.is_dir():
        raise ValueError("per-release runtime environment is missing or unsafe")
    python_executable = venv_root / "bin" / "python"
    if not python_executable.is_file():
        raise ValueError("per-release Python interpreter is missing")
    resolved_python = python_executable.resolve(strict=True)
    if not resolved_python.is_file() or not os.access(resolved_python, os.X_OK):
        raise ValueError("per-release Python interpreter is not executable")

    clean_environment = dict(environment)
    for key in ("PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP", "PYTHONUSERBASE"):
        clean_environment.pop(key, None)
    clean_environment.update({
        "RAVA_RELEASE_ID": release_id,
        "RAVA_SOURCE_COMMIT": source_commit,
        "PYTHONNOUSERSITE": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONUNBUFFERED": "1",
    })
    argv = [
        str(resolved_python),
        "-m",
        "uvicorn",
        "backend.app.main:app",
        "--host",
        "127.0.0.1",
        "--port",
        "8000",
    ]
    return RuntimeExecPlan(
        release_id=release_id,
        source_commit=source_commit,
        release_root=release_root,
        python_executable=resolved_python,
        argv=argv,
        environment=clean_environment,
    )


def main() -> None:
    plan = build_runtime_exec_plan(
        active_root=Path("/var/lib/rava/active"),
        releases_root=Path("/var/lib/rava/releases"),
        manifest_root=Path("/var/lib/rava/manifests"),
        runtime_root=Path("/var/lib/rava/runtime"),
        environment=os.environ,
    )
    os.chdir(plan.release_root)
    os.execve(str(plan.python_executable), plan.argv, plan.environment)


if __name__ == "__main__":
    main()
