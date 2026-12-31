from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from scripts.release.run_active_backend import build_runtime_exec_plan


def _fixture(tmp_path: Path):
    active = tmp_path / "active"
    releases = tmp_path / "releases"
    manifests = tmp_path / "state" / "manifests"
    runtime = tmp_path / "runtime"
    release_id = "release-launch-test"
    commit = "0123456789abcdef0123456789abcdef01234567"
    release = releases / release_id
    release.mkdir(parents=True)
    (release / "backend").mkdir()
    active.mkdir()
    manifests.mkdir(parents=True)
    python = runtime / release_id / "bin" / "python"
    python.parent.mkdir(parents=True)
    python.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    python.chmod(0o755)
    (manifests / f"{release_id}.json").write_text(json.dumps({
        "schema": "rava.release-manifest/v1",
        "release": {"release_id": release_id, "source_commit": commit},
    }), encoding="utf-8")
    (active / "current").symlink_to(os.path.relpath(release, active), target_is_directory=True)
    environment = {
        "RAVA_RELEASE_ID": release_id,
        "RAVA_SOURCE_COMMIT": commit,
        "RAVA_DB_PATH": str(tmp_path / "data.sqlite3"),
        "PYTHONPATH": "/tmp/untrusted",
        "PYTHONHOME": "/tmp/untrusted-home",
    }
    return active, releases, manifests, runtime, environment, release_id, commit


def test_launcher_builds_clean_exec_plan_for_exact_active_release(tmp_path: Path) -> None:
    active, releases, manifests, runtime, environment, release_id, commit = _fixture(tmp_path)
    plan = build_runtime_exec_plan(
        active_root=active,
        releases_root=releases,
        manifest_root=manifests,
        runtime_root=runtime,
        environment=environment,
    )
    assert plan.release_id == release_id
    assert plan.source_commit == commit
    assert plan.argv[1:4] == ["-m", "uvicorn", "backend.app.main:app"]
    assert plan.environment["RAVA_DB_PATH"] == environment["RAVA_DB_PATH"]
    assert "PYTHONPATH" not in plan.environment
    assert "PYTHONHOME" not in plan.environment
    assert plan.environment["RAVA_RELEASE_ID"] == release_id


def test_launcher_rejects_environment_identity_mismatch(tmp_path: Path) -> None:
    active, releases, manifests, runtime, environment, _, _ = _fixture(tmp_path)
    environment["RAVA_SOURCE_COMMIT"] = "f" * 40
    with pytest.raises(ValueError, match="source Commit environment"):
        build_runtime_exec_plan(
            active_root=active,
            releases_root=releases,
            manifest_root=manifests,
            runtime_root=runtime,
            environment=environment,
        )


def test_launcher_rejects_active_pointer_escape_and_duplicate_manifest_keys(tmp_path: Path) -> None:
    active, releases, manifests, runtime, environment, release_id, _ = _fixture(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    (active / "current").unlink()
    (active / "current").symlink_to(outside, target_is_directory=True)
    with pytest.raises(ValueError, match="outside"):
        build_runtime_exec_plan(
            active_root=active,
            releases_root=releases,
            manifest_root=manifests,
            runtime_root=runtime,
            environment=environment,
        )

    (active / "current").unlink()
    (active / "current").symlink_to(os.path.relpath(releases / release_id, active), target_is_directory=True)
    (manifests / f"{release_id}.json").write_text(
        '{"release":{"release_id":"release-launch-test","release_id":"other","source_commit":"' + "0" * 40 + '"}}',
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="duplicate JSON key"):
        build_runtime_exec_plan(
            active_root=active,
            releases_root=releases,
            manifest_root=manifests,
            runtime_root=runtime,
            environment=environment,
        )
