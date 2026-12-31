"""Root-owned Linux Supervisor service entry point."""
from __future__ import annotations

import argparse
import json
import logging
import os
import signal
from pathlib import Path
from threading import Event
from typing import Any

from scripts.release.activation_ipc import UnixActivationServer
from scripts.release.journal import PromotionJournal
from scripts.release.systemd_backend import LinuxSystemdBackend


def validate_config(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError("Supervisor config must be a JSON object")
    expected = {
        "schema", "socket_path", "allowed_installer_uids", "socket_gid",
        "journal_path", "active_root", "releases_root", "manifest_store_root",
        "identity_env_path", "identity_gid", "unit_name", "health_url",
        "drain_timeout_seconds",
    }
    if set(value) != expected or value.get("schema") != "rava.supervisor-config/v1":
        raise ValueError("Supervisor config has missing, unknown or unsupported fields")
    for field in (
        "socket_path", "journal_path", "active_root", "releases_root",
        "manifest_store_root", "identity_env_path",
    ):
        if not isinstance(value[field], str) or not Path(value[field]).is_absolute():
            raise ValueError(f"Supervisor config path {field} must be absolute")
    uids = value["allowed_installer_uids"]
    if not isinstance(uids, list) or not uids or any(type(uid) is not int or uid < 0 for uid in uids):
        raise ValueError("allowed_installer_uids must be a non-empty integer list")
    if len(set(uids)) != len(uids):
        raise ValueError("allowed_installer_uids must not contain duplicates")
    if value["socket_gid"] is not None and (type(value["socket_gid"]) is not int or value["socket_gid"] < 0):
        raise ValueError("socket_gid must be a non-negative integer or null")
    if type(value["identity_gid"]) is not int or value["identity_gid"] < 0:
        raise ValueError("identity_gid must be a non-negative integer")
    if type(value["drain_timeout_seconds"]) is not int or not 1 <= value["drain_timeout_seconds"] <= 600:
        raise ValueError("drain_timeout_seconds is outside the allowed range")
    if not isinstance(value["unit_name"], str) or not value["unit_name"].endswith(".service"):
        raise ValueError("unit_name must identify a systemd service")
    if not isinstance(value["health_url"], str) or not value["health_url"].startswith("http://127.0.0.1:"):
        raise ValueError("health_url must be loopback HTTP")
    return value


def _strict_json(path: Path) -> dict[str, Any]:
    if path.is_symlink():
        raise PermissionError("Supervisor config path must not be a symlink")
    metadata = path.stat()
    if metadata.st_uid != 0 or metadata.st_mode & 0o022:
        raise PermissionError("Supervisor config must be root-owned and not group/world writable")

    def unique_pairs(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate Supervisor config key: {key}")
            result[key] = value
        return result

    def reject_constant(value):
        raise ValueError(f"non-finite JSON number is forbidden: {value}")

    try:
        value = json.loads(
            path.read_text(encoding="utf-8"),
            object_pairs_hook=unique_pairs,
            parse_constant=reject_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("Supervisor config is not valid UTF-8 JSON") from exc
    return validate_config(value)


def main() -> None:
    if os.name != "posix" or not hasattr(os, "geteuid") or os.geteuid() != 0:
        raise PermissionError("Rava Supervisor service must run as root on Linux")
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", type=Path, default=Path("/etc/rava/supervisor.json"))
    args = parser.parse_args()
    config = _strict_json(args.config)
    stop_event = Event()

    def stop(signum, frame):
        stop_event.set()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

    with PromotionJournal(Path(config["journal_path"])) as journal:
        backend = LinuxSystemdBackend(
            active_root=Path(config["active_root"]),
            releases_root=Path(config["releases_root"]),
            manifest_store_root=Path(config["manifest_store_root"]),
            identity_env_path=Path(config["identity_env_path"]),
            identity_gid=config["identity_gid"],
            unit_name=config["unit_name"],
            health_url=config["health_url"],
        )
        server = UnixActivationServer(
            socket_path=Path(config["socket_path"]),
            allowed_uids=set(config["allowed_installer_uids"]),
            socket_gid=config["socket_gid"],
            journal=journal,
            backend=backend,
            drain_timeout_seconds=config["drain_timeout_seconds"],
        )
        with server:
            logging.info("Rava Supervisor IPC listening on %s", config["socket_path"])
            server.serve_forever(stop_event)


if __name__ == "__main__":
    main()
