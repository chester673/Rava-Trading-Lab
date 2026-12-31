"""Build isolated per-release Python environments from an offline, hash-verified wheelhouse."""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Callable

from scripts.release.canonical_json import sha256_hex
from scripts.release.runtime_validation import _verify_installed_versions

SAFE_RELEASE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
MAX_WHEELHOUSE_FILES = 100_000
MAX_WHEELHOUSE_BYTES = 5 * 1024 * 1024 * 1024


def _inspect_wheelhouse(path: Path) -> None:
    if path.is_symlink() or not path.is_dir():
        raise ValueError("wheelhouse must be a real directory")
    total = 0
    count = 0
    for item in path.iterdir():
        count += 1
        if count > MAX_WHEELHOUSE_FILES:
            raise ValueError("wheelhouse contains too many files")
        if item.is_symlink() or not item.is_file() or item.suffix != ".whl":
            raise ValueError("offline wheelhouse may contain only regular wheel files")
        total += item.stat().st_size
        if total > MAX_WHEELHOUSE_BYTES:
            raise ValueError("wheelhouse exceeds configured size limit")
    if count == 0:
        raise ValueError("offline wheelhouse is empty")


def prepare_runtime_environment(
    *,
    release_id: str,
    base_python: Path,
    expected_python_version: str,
    runtime_lock_path: Path,
    expected_lock_sha256: str,
    wheelhouse: Path,
    runtime_root: Path,
    timeout_seconds: int = 900,
    command_runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> Path:
    """Create and atomically publish one immutable venv; never consult an online package index."""
    if not SAFE_RELEASE_ID.fullmatch(release_id):
        raise ValueError("release ID is unsafe")
    if type(timeout_seconds) is not int or not 30 <= timeout_seconds <= 3600:
        raise ValueError("runtime preparation timeout must be between 30 and 3600 seconds")
    if not base_python.is_absolute():
        raise ValueError("base Python path must be absolute")
    resolved_base = base_python.resolve(strict=True)
    if not resolved_base.is_file() or not os.access(resolved_base, os.X_OK):
        raise ValueError("base Python interpreter is not executable")
    lock_digest = sha256_hex(runtime_lock_path.read_bytes())
    if lock_digest != expected_lock_sha256:
        raise ValueError("runtime lock digest does not match approved release")
    _inspect_wheelhouse(wheelhouse)

    if runtime_root.is_symlink():
        raise ValueError("runtime root must not be a symlink")
    runtime_root.mkdir(parents=True, exist_ok=True, mode=0o755)
    if runtime_root.is_symlink():
        raise ValueError("runtime root must not be a symlink")
    os.chmod(runtime_root, 0o755)
    destination = runtime_root / release_id
    if destination.exists() or destination.is_symlink():
        raise ValueError("per-release runtime environment already exists")
    staging = Path(tempfile.mkdtemp(prefix=f".{release_id}.", suffix=".tmp", dir=runtime_root))
    temporary_home = Path(tempfile.mkdtemp(prefix="rava-venv-home-"))
    environment = {
        "PATH": "/usr/bin:/bin",
        "HOME": str(temporary_home),
        "TMPDIR": str(temporary_home),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PYTHONNOUSERSITE": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PIP_NO_INDEX": "1",
        "PIP_CONFIG_FILE": "/dev/null",
        "PIP_DISABLE_PIP_VERSION_CHECK": "1",
        "PIP_DEFAULT_TIMEOUT": "5",
    }

    def run(args: list[str]) -> subprocess.CompletedProcess[str]:
        result = command_runner(
            args,
            cwd=runtime_lock_path.parent,
            env=environment,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
        if result.returncode != 0:
            raise RuntimeError(f"offline runtime preparation command failed: {Path(args[0]).name} {args[1:3]}")
        return result

    try:
        version = run([str(resolved_base), "--version"])
        version_text = (version.stdout or version.stderr).strip()
        if not version_text.startswith(f"Python {expected_python_version}."):
            raise ValueError("base Python version does not match release target")
        run([str(resolved_base), "-m", "venv", str(staging)])
        python = staging / "bin" / "python"
        if not python.is_file():
            raise RuntimeError("venv builder did not create the expected Python executable")
        run([
            str(python), "-m", "pip", "install",
            "--no-index", "--require-hashes",
            "--find-links", str(wheelhouse),
            "-r", str(runtime_lock_path),
        ])
        run([str(python), "-m", "pip", "check"])
        inventory = run([str(python), "-m", "pip", "list", "--format=json"])
        _verify_installed_versions(runtime_lock_path, inventory.stdout or "")
        os.chmod(staging, 0o555)
        os.replace(staging, destination)
        directory_fd = os.open(runtime_root, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
        return destination / "bin" / "python"
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise
    finally:
        shutil.rmtree(temporary_home, ignore_errors=True)
