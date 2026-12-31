from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from scripts.release.supervisor_service import validate_config


def _config() -> dict:
    return json.loads((ROOT / "deploy/systemd/supervisor.example.json").read_text(encoding="utf-8"))


def test_supervisor_config_example_matches_strict_schema() -> None:
    config = validate_config(_config())
    assert config["schema"] == "rava.supervisor-config/v1"
    assert config["unit_name"] == "rava-backend.service"
    assert config["allowed_installer_uids"] == [1001]


@pytest.mark.parametrize(
    ("mutation", "message"),
    [
        (lambda value: value.update(extra=True), "missing, unknown or unsupported"),
        (lambda value: value.update(socket_path="relative.sock"), "must be absolute"),
        (lambda value: value.update(allowed_installer_uids=[1001, 1001]), "duplicates"),
        (lambda value: value.update(health_url="https://example.com/health"), "loopback"),
        (lambda value: value.update(drain_timeout_seconds=0), "outside the allowed range"),
        (lambda value: value.update(socket_gid=True), "non-negative integer"),
    ],
)
def test_supervisor_config_rejects_unsafe_values(mutation, message: str) -> None:
    value = _config()
    mutation(value)
    with pytest.raises(ValueError, match=message):
        validate_config(value)


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("unit_name", "../rava-backend.service", "systemd service name"),
        ("unit_name", "rava-backend.service\\nExecStart=/bin/sh", "systemd service name"),
        ("health_url", "http://127.0.0.1:8000@attacker.example/health", "loopback HTTP"),
        ("health_url", "http://127.0.0.1:8000/health?next=http://attacker.example", "loopback HTTP"),
        ("health_url", "http://localhost:8000/health", "loopback HTTP"),
    ],
)
def test_supervisor_config_rejects_unsafe_unit_and_health_targets(
    field: str, value: str, message: str
) -> None:
    config = _config()
    config[field] = value
    with pytest.raises(ValueError, match=message):
        validate_config(config)
