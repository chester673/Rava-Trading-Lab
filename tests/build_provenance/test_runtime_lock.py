from __future__ import annotations

import re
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



def test_build_toolchain_lock_pins_hash_verified_current_installer_stack() -> None:
    lock = ROOT / ".github" / "requirements-lock-toolchain-py312.lock"
    text = lock.read_text(encoding="utf-8")
    expected = {
        "build": "1.6.1",
        "click": "8.5.1",
        "packaging": "26.4",
        "pip": "26.3.1",
        "pip-tools": "7.7.0",
        "pyproject-hooks": "1.3.3",
        "setuptools": "84.2.1",
        "wheel": "0.48.0",
    }
    entries: dict[str, tuple[str, list[str]]] = {}
    current: str | None = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("--hash="):
            if current is None:
                raise AssertionError("toolchain hash without package")
            entries[current][1].append(line)
            continue
        match = re.fullmatch(r"([A-Za-z0-9_.-]+)==([^\\s]+) \\\\", line)
        assert match, f"unexpected toolchain lock entry: {line}"
        current = match.group(1).lower().replace("_", "-")
        assert current not in entries
        entries[current] = (match.group(2), [])
    assert {name: version for name, (version, _) in entries.items()} == expected
    for name, (_, hashes) in entries.items():
        assert len(hashes) == 1, f"{name} must have exactly one approved wheel hash"
        assert re.fullmatch(r"--hash=sha256:[0-9a-f]{64}", hashes[0]), name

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
