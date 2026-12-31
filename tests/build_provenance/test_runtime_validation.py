from __future__ import annotations

import platform
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from scripts.release.canonical_json import sha256_hex
from scripts.release.manifest import build_manifest
from scripts.release.runtime_validation import validate_runtime


def _fixture(tmp_path: Path):
    root = tmp_path / "release"
    root.mkdir()
    (root / "app.py").write_text("print('candidate')\n", encoding="utf-8")
    lock = tmp_path / "requirements.lock"
    lock.write_text("fastapi==0.115.0\n", encoding="utf-8")
    version = f"{sys.version_info.major}.{sys.version_info.minor}"
    manifest = build_manifest(
        root,
        release_id="runtime-check-release",
        repository="chester673/Rava-Trading-Lab",
        repository_id="1514120608",
        source_commit="0123456789abcdef0123456789abcdef01234567",
        target_os=platform.system().lower(),
        architecture=platform.machine(),
        python_version=version,
        source_archive_sha256="a" * 64,
        runtime_lock_sha256=sha256_hex(lock.read_bytes()),
        attestation_bundle_sha256="b" * 64,
    )
    return root, lock, manifest, version


def _runner(version: str, *, pip_ok: bool = True, health_ok: bool = True):
    calls = []

    def run(args, **kwargs):
        calls.append((args, kwargs))
        assert "PYTHONPATH" not in kwargs["env"]
        assert kwargs["env"]["PIP_NO_INDEX"] == "1"
        if args[1] == "--version":
            return subprocess.CompletedProcess(args, 0, stdout=f"Python {version}.4\n", stderr="")
        if args[1:3] == ["-m", "pip"]:
            if args[3:5] == ["list", "--format=json"]:
                return subprocess.CompletedProcess(args, 0, stdout='[{"name":"fastapi","version":"0.115.0"}]', stderr="")
            return subprocess.CompletedProcess(args, 0 if pip_ok else 1, stdout="", stderr="")
        if args[1] == "-I":
            return subprocess.CompletedProcess(args, 0 if health_ok else 1, stdout="RAVA_RUNTIME_HEALTH_OK" if health_ok else "", stderr="")
        raise AssertionError(f"unexpected runtime validation command: {args}")

    return run, calls


def test_runtime_validator_checks_lock_python_and_local_health(tmp_path: Path) -> None:
    root, lock, manifest, version = _fixture(tmp_path)
    runner, calls = _runner(version)
    result = validate_runtime(
        root,
        python_executable=Path(sys.executable),
        runtime_lock_path=lock,
        manifest=manifest,
        command_runner=runner,
    )
    assert result["valid"] is True
    assert result["release_id"] == "runtime-check-release"
    assert result["health_endpoint"] == "passed"
    assert result["dependency_check"] == "passed"
    assert len(calls) == 4


def test_runtime_validator_rejects_python_version_mismatch(tmp_path: Path) -> None:
    root, lock, manifest, version = _fixture(tmp_path)
    runner, _ = _runner("0.0")
    with pytest.raises(ValueError, match="Python version"):
        validate_runtime(root, python_executable=Path(sys.executable), runtime_lock_path=lock, manifest=manifest, command_runner=runner)


def test_runtime_validator_rejects_lock_digest_mismatch(tmp_path: Path) -> None:
    root, lock, manifest, version = _fixture(tmp_path)
    lock.write_text("tampered lock\n", encoding="utf-8")
    runner, _ = _runner(version)
    with pytest.raises(ValueError, match="runtime lock digest"):
        validate_runtime(root, python_executable=Path(sys.executable), runtime_lock_path=lock, manifest=manifest, command_runner=runner)


def test_runtime_validator_rejects_dependency_and_health_failures(tmp_path: Path) -> None:
    root, lock, manifest, version = _fixture(tmp_path)
    runner, _ = _runner(version, pip_ok=False)
    with pytest.raises(ValueError, match="dependency consistency"):
        validate_runtime(root, python_executable=Path(sys.executable), runtime_lock_path=lock, manifest=manifest, command_runner=runner)

    runner, _ = _runner(version, health_ok=False)
    with pytest.raises(ValueError, match="health validation"):
        validate_runtime(root, python_executable=Path(sys.executable), runtime_lock_path=lock, manifest=manifest, command_runner=runner)
