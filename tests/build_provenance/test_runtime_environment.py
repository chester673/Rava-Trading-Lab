from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from scripts.release.canonical_json import sha256_hex
from scripts.release.runtime_environment import prepare_runtime_environment


def _fixture(tmp_path: Path):
    lock = tmp_path / "requirements.lock"
    lock.write_text("fastapi==0.115.0 --hash=sha256:" + "a" * 64 + "\n", encoding="utf-8")
    wheelhouse = tmp_path / "wheelhouse"
    wheelhouse.mkdir()
    (wheelhouse / "fastapi-0.115.0-py3-none-any.whl").write_bytes(b"wheel-placeholder")
    runtime_root = tmp_path / "runtime"
    return lock, wheelhouse, runtime_root


def _runner(version: str, *, install_ok: bool = True):
    calls = []

    def run(args, **kwargs):
        calls.append((args, kwargs))
        assert kwargs["env"]["PIP_NO_INDEX"] == "1"
        assert kwargs["env"]["PIP_CONFIG_FILE"] == "/dev/null"
        if args[1] == "--version":
            return subprocess.CompletedProcess(args, 0, stdout=f"Python {version}.4\n", stderr="")
        if args[1:3] == ["-m", "venv"]:
            staging = Path(args[3])
            (staging / "bin").mkdir()
            python = staging / "bin" / "python"
            python.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            python.chmod(0o755)
            return subprocess.CompletedProcess(args, 0, stdout="", stderr="")
        if args[1:4] == ["-m", "pip", "install"]:
            assert "--no-index" in args
            assert "--require-hashes" in args
            assert "--find-links" in args
            return subprocess.CompletedProcess(args, 0 if install_ok else 1, stdout="", stderr="")
        if args[1:4] == ["-m", "pip", "check"]:
            return subprocess.CompletedProcess(args, 0, stdout="", stderr="")
        if args[1:4] == ["-m", "pip", "list"]:
            return subprocess.CompletedProcess(args, 0, stdout='[{"name":"fastapi","version":"0.115.0"}]', stderr="")
        raise AssertionError(f"unexpected runtime preparation command: {args}")

    return run, calls


def test_prepare_runtime_environment_uses_offline_hash_locked_wheels(tmp_path: Path) -> None:
    lock, wheelhouse, runtime_root = _fixture(tmp_path)
    version = f"{sys.version_info.major}.{sys.version_info.minor}"
    runner, calls = _runner(version)
    python = prepare_runtime_environment(
        release_id="release-venv-test",
        base_python=Path(sys.executable),
        expected_python_version=version,
        runtime_lock_path=lock,
        expected_lock_sha256=sha256_hex(lock.read_bytes()),
        wheelhouse=wheelhouse,
        runtime_root=runtime_root,
        command_runner=runner,
    )
    assert python == runtime_root / "release-venv-test" / "bin" / "python"
    assert python.is_file()
    assert python.parent.parent.stat().st_mode & 0o777 == 0o555
    assert len(calls) == 5


def test_prepare_runtime_environment_rejects_lock_or_wheelhouse_mismatch(tmp_path: Path) -> None:
    lock, wheelhouse, runtime_root = _fixture(tmp_path)
    version = f"{sys.version_info.major}.{sys.version_info.minor}"
    runner, _ = _runner(version)
    with pytest.raises(ValueError, match="lock digest"):
        prepare_runtime_environment(
            release_id="release-venv-test",
            base_python=Path(sys.executable),
            expected_python_version=version,
            runtime_lock_path=lock,
            expected_lock_sha256="0" * 64,
            wheelhouse=wheelhouse,
            runtime_root=runtime_root,
            command_runner=runner,
        )

    wheel = next(wheelhouse.iterdir())
    wheel.unlink()
    (wheelhouse / "unexpected.txt").write_text("not a wheel", encoding="utf-8")
    with pytest.raises(ValueError, match="only regular wheel files"):
        prepare_runtime_environment(
            release_id="release-venv-test",
            base_python=Path(sys.executable),
            expected_python_version=version,
            runtime_lock_path=lock,
            expected_lock_sha256=sha256_hex(lock.read_bytes()),
            wheelhouse=wheelhouse,
            runtime_root=runtime_root,
            command_runner=runner,
        )


def test_prepare_runtime_environment_cleans_failed_staging(tmp_path: Path) -> None:
    lock, wheelhouse, runtime_root = _fixture(tmp_path)
    version = f"{sys.version_info.major}.{sys.version_info.minor}"
    runner, _ = _runner(version, install_ok=False)
    with pytest.raises(RuntimeError, match="offline runtime preparation command failed"):
        prepare_runtime_environment(
            release_id="release-venv-test",
            base_python=Path(sys.executable),
            expected_python_version=version,
            runtime_lock_path=lock,
            expected_lock_sha256=sha256_hex(lock.read_bytes()),
            wheelhouse=wheelhouse,
            runtime_root=runtime_root,
            command_runner=runner,
        )
    assert list(runtime_root.iterdir()) == []


def test_prepare_runtime_environment_rejects_symlinked_runtime_root(tmp_path: Path) -> None:
    lock, wheelhouse, runtime_root = _fixture(tmp_path)
    actual = tmp_path / "actual-runtime"
    actual.mkdir()
    runtime_root.symlink_to(actual, target_is_directory=True)
    version = f"{sys.version_info.major}.{sys.version_info.minor}"
    runner, _ = _runner(version)
    with pytest.raises(ValueError, match="runtime root must not be a symlink"):
        prepare_runtime_environment(
            release_id="release-venv-test",
            base_python=Path(sys.executable),
            expected_python_version=version,
            runtime_lock_path=lock,
            expected_lock_sha256=sha256_hex(lock.read_bytes()),
            wheelhouse=wheelhouse,
            runtime_root=runtime_root,
            command_runner=runner,
        )
    assert list(actual.iterdir()) == []
