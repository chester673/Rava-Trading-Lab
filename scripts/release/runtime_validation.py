"""Offline validation of an installed candidate Python runtime and FastAPI health endpoint."""
from __future__ import annotations

import json
import os
import platform
import re
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Callable

from scripts.release.manifest import verify_manifest
from scripts.release.canonical_json import sha256_hex


def _platform_os() -> str:
    value = platform.system().lower()
    if value == "darwin":
        return "macos"
    return value


def _locked_versions(lock_path: Path) -> dict[str, str]:
    pins: dict[str, str] = {}
    pattern = re.compile(r"^([A-Za-z0-9][A-Za-z0-9_.-]*)==([A-Za-z0-9][A-Za-z0-9.+!_-]*)")
    for raw_line in lock_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("#", "--")):
            continue
        match = pattern.match(line)
        if match:
            name = re.sub(r"[-_.]+", "-", match.group(1)).lower()
            if name in pins:
                raise ValueError(f"runtime lock contains duplicate package pin: {name}")
            pins[name] = match.group(2)
    if not pins:
        raise ValueError("runtime lock contains no exact package pins")
    return pins


def _verify_installed_versions(lock_path: Path, pip_list_json: str) -> None:
    try:
        installed_rows = json.loads(pip_list_json)
    except json.JSONDecodeError as exc:
        raise ValueError("pip list returned malformed JSON") from exc
    if not isinstance(installed_rows, list):
        raise ValueError("pip list did not return a package array")
    installed: dict[str, str] = {}
    for row in installed_rows:
        if not isinstance(row, dict) or not isinstance(row.get("name"), str) or not isinstance(row.get("version"), str):
            raise ValueError("pip list contains a malformed package record")
        name = re.sub(r"[-_.]+", "-", row["name"]).lower()
        if name in installed:
            raise ValueError(f"installed runtime contains duplicate package name: {name}")
        installed[name] = row["version"]
    locked = _locked_versions(lock_path)
    bootstrap = {"pip", "setuptools", "wheel"}
    missing_or_changed = {
        name: version for name, version in locked.items()
        if installed.get(name) != version
    }
    unexpected = sorted(set(installed) - set(locked) - bootstrap)
    if missing_or_changed or unexpected:
        raise ValueError(
            f"installed runtime differs from exact lock pins; mismatched={missing_or_changed}, unexpected={unexpected}"
        )


def validate_runtime(
    release_root: Path,
    *,
    python_executable: Path,
    runtime_lock_path: Path,
    manifest: dict[str, Any],
    timeout_seconds: int = 45,
    command_runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> dict[str, Any]:
    """Validate package identity, interpreter, locked dependencies and local /health endpoint."""
    if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= 300:
        raise ValueError("runtime validation timeout must be between 1 and 300 seconds")
    release = manifest.get("release") if isinstance(manifest, dict) else None
    target = release.get("target") if isinstance(release, dict) else None
    if not isinstance(target, dict):
        raise ValueError("manifest target is missing")
    manifest_digest = verify_manifest(release_root, manifest)
    lock_digest = sha256_hex(runtime_lock_path.read_bytes())
    if manifest.get("provenance", {}).get("runtime_lock_sha256") != lock_digest:
        raise ValueError("runtime lock digest differs from manifest")
    if target.get("os") != _platform_os():
        raise ValueError("candidate operating system does not match release target")
    if target.get("architecture") != platform.machine():
        raise ValueError("candidate architecture does not match release target")
    if not python_executable.is_absolute():
        raise ValueError("Python executable path must be absolute")
    resolved_python = python_executable.resolve(strict=True)
    if not resolved_python.is_file():
        raise ValueError("Python executable is not a regular file")

    with tempfile.TemporaryDirectory(prefix="rava-runtime-check-") as temporary:
        temp_root = Path(temporary)
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(temp_root),
            "TMPDIR": str(temp_root),
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONNOUSERSITE": "1",
            "PIP_NO_INDEX": "1",
            "PIP_DISABLE_PIP_VERSION_CHECK": "1",
            "RAVA_DB_PATH": str(temp_root / "health-check.sqlite3"),
            "RAVA_RELEASE_ID": release["release_id"],
            "RAVA_SOURCE_COMMIT": release["source_commit"],
        }
        version = command_runner(
            [str(resolved_python), "--version"],
            cwd=release_root,
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
        if version.returncode != 0:
            raise ValueError("candidate Python interpreter failed to report its version")
        version_text = (version.stdout or version.stderr).strip()
        expected_version = target.get("python")
        if not version_text.startswith(f"Python {expected_version}."):
            raise ValueError("candidate Python version does not match release target")

        dependency_check = command_runner(
            [str(resolved_python), "-m", "pip", "check"],
            cwd=release_root,
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
        if dependency_check.returncode != 0:
            raise ValueError("candidate runtime dependency consistency check failed")
        installed_packages = command_runner(
            [str(resolved_python), "-m", "pip", "list", "--format=json"],
            cwd=release_root,
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
        if installed_packages.returncode != 0:
            raise ValueError("candidate runtime package inventory failed")
        _verify_installed_versions(runtime_lock_path, installed_packages.stdout or "")

        health_code = """
import asyncio
import json
import os
import sys
sys.path.insert(0, sys.argv[1])
from backend.app.main import app

async def validate_health():
    messages = []
    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}
    async def send(message):
        messages.append(message)
    scope = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.3"},
        "http_version": "1.1",
        "method": "GET",
        "scheme": "http",
        "path": "/health",
        "raw_path": b"/health",
        "query_string": b"",
        "root_path": "",
        "headers": [(b"host", b"127.0.0.1")],
        "client": ("127.0.0.1", 12345),
        "server": ("127.0.0.1", 8000),
    }
    await app(scope, receive, send)
    status = next(item["status"] for item in messages if item["type"] == "http.response.start")
    body = b"".join(item.get("body", b"") for item in messages if item["type"] == "http.response.body")
    response = json.loads(body.decode("utf-8"))
    assert status == 200 and response.get("status") == "ok"
    assert response.get("release_id") == os.environ["RAVA_RELEASE_ID"]
    assert response.get("source_commit") == os.environ["RAVA_SOURCE_COMMIT"]

asyncio.run(validate_health())
print("RAVA_RUNTIME_HEALTH_OK")
"""
        health = command_runner(
            [str(resolved_python), "-I", "-c", health_code, str(release_root)],
            cwd=release_root,
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
        if health.returncode != 0 or "RAVA_RUNTIME_HEALTH_OK" not in (health.stdout or ""):
            raise ValueError("candidate FastAPI /health validation failed")

    return {
        "valid": True,
        "release_id": release["release_id"],
        "source_commit": release["source_commit"],
        "manifest_sha256": manifest_digest,
        "runtime_lock_sha256": lock_digest,
        "python_version": expected_version,
        "architecture": target["architecture"],
        "health_endpoint": "passed",
        "dependency_check": "passed",
    }
