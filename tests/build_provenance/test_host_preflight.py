from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from scripts.release.host_preflight import run_preflight  # noqa: E402


def _config() -> dict:
    return {
        "schema": "rava.supervisor-config/v1",
        "socket_path": "/run/rava/supervisor.sock",
        "allowed_installer_uids": [1001],
        "socket_gid": 1002,
        "journal_path": "/var/lib/rava/state/promotion-journal.db",
        "active_root": "/var/lib/rava/active",
        "releases_root": "/var/lib/rava/releases",
        "manifest_store_root": "/var/lib/rava/manifests",
        "identity_env_path": "/var/lib/rava/runtime-identity/runtime.env",
        "identity_gid": 1003,
        "unit_name": "rava-backend.service",
        "health_url": "http://127.0.0.1:8000/health",
        "drain_timeout_seconds": 60,
    }


def _write_config(root: Path) -> Path:
    config_path = root / "etc/rava/supervisor.json"
    config_path.parent.mkdir(parents=True)
    config_path.write_text(json.dumps(_config()), encoding="utf-8")
    return config_path


def _command_runner(args, **kwargs):
    return subprocess.CompletedProcess(args, 1, stdout="", stderr="fixture: disabled")


def test_preflight_reports_symlink_ancestor_as_failure_without_following_it(tmp_path: Path) -> None:
    root = tmp_path / "host"
    root.mkdir()
    config_path = _write_config(root)
    outside = tmp_path / "outside"
    outside.mkdir()
    (root / "var/lib/rava").mkdir(parents=True)
    (root / "var/lib/rava/active").symlink_to(outside, target_is_directory=True)

    report = run_preflight(
        config_path,
        root=root,
        command_runner=_command_runner,
        account_resolver=lambda kind, value: None,
    )

    active_check = next(check for check in report["checks"] if check["id"] == "path.active_root")
    assert active_check["status"] == "FAIL"
    assert report["summary"]["fail"] >= 1


def test_preflight_returns_structured_failure_for_invalid_supervisor_config(tmp_path: Path) -> None:
    root = tmp_path / "host"
    root.mkdir()
    config_path = _write_config(root)
    invalid = _config()
    invalid["allowed_installer_uids"] = [1001, 1001]
    config_path.write_text(json.dumps(invalid), encoding="utf-8")

    report = run_preflight(
        config_path,
        root=root,
        command_runner=_command_runner,
        account_resolver=lambda kind, value: None,
    )

    config_check = next(check for check in report["checks"] if check["id"] == "config.schema")
    assert config_check["status"] == "FAIL"
    assert report["summary"]["fail"] >= 1

def test_preflight_rejects_group_or_world_writable_state_directory(tmp_path: Path) -> None:
    root = tmp_path / "host"
    root.mkdir()
    config_path = _write_config(root)
    active = root / "var/lib/rava/active"
    active.mkdir(parents=True)
    active.chmod(0o777)

    report = run_preflight(
        config_path,
        root=root,
        command_runner=_command_runner,
        account_resolver=lambda kind, value: None,
    )

    active_check = next(check for check in report["checks"] if check["id"] == "path.active_root")
    assert active_check["status"] == "FAIL"
    assert "writable" in active_check["message"].lower()

