from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
VERIFIER = ROOT / ".github" / "scripts" / "verify-runtime-lock.py"
RUNTIME = "fastapi>=0.110,<1\njsonschema>=4.21,<5\n"
DEV = "-r requirements-runtime.in\npytest>=8,<9\nhttpx>=0.27,<1\n"
GOOD_LOCK = """fastapi==0.115.0 \\
    --hash=sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
jsonschema==4.23.0 \\
    --hash=sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
"""


def _run(tmp_path: Path, lock: str) -> subprocess.CompletedProcess[str]:
    runtime = tmp_path / "requirements-runtime.in"
    dev = tmp_path / "requirements-dev.txt"
    locked = tmp_path / "runtime.lock"
    runtime.write_text(RUNTIME, encoding="utf-8")
    dev.write_text(DEV, encoding="utf-8")
    locked.write_text(lock, encoding="utf-8")
    return subprocess.run(
        [
            sys.executable,
            str(VERIFIER),
            "--lock",
            str(locked),
            "--runtime-input",
            str(runtime),
            "--dev-input",
            str(dev),
        ],
        capture_output=True,
        text=True,
    )


def test_runtime_lock_accepts_pinned_hashed_runtime_only_packages(tmp_path: Path) -> None:
    result = _run(tmp_path, GOOD_LOCK)
    assert result.returncode == 0, result.stderr
    assert "runtime lock verified" in result.stdout.lower()


def test_runtime_lock_rejects_a_development_dependency(tmp_path: Path) -> None:
    lock = GOOD_LOCK + (
        "pytest==8.3.3\n"
        "    --hash=sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc\n"
    )
    result = _run(tmp_path, lock)
    assert result.returncode != 0
    assert "development-only" in result.stderr.lower()


def test_runtime_lock_rejects_an_unhashed_requirement(tmp_path: Path) -> None:
    lock = GOOD_LOCK.replace(
        "    --hash=sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n",
        "",
    )
    result = _run(tmp_path, lock)
    assert result.returncode != 0
    assert "sha-256 hash" in result.stderr.lower()


def test_runtime_lock_rejects_a_pinned_version_outside_runtime_constraints(tmp_path: Path) -> None:
    lock = GOOD_LOCK.replace("fastapi==0.115.0", "fastapi==1.0.0")
    result = _run(tmp_path, lock)
    assert result.returncode != 0
    assert "does not satisfy runtime input" in result.stderr.lower()


def test_runtime_lock_rejects_malformed_or_unsupported_extra_hashes(tmp_path: Path) -> None:
    lock = GOOD_LOCK.replace(
        "--hash=sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "--hash=sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa --hash=sha512:bad",
    )
    result = _run(tmp_path, lock)
    assert result.returncode != 0
    assert "malformed or unsupported hash" in result.stderr.lower()
