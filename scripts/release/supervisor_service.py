"""Root-owned Linux Supervisor service entry point."""
from __future__ import annotations

import argparse
import json
import logging
import os
import re
import signal
import stat
from pathlib import Path
from threading import Event
from typing import Any
from urllib.parse import urlsplit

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
    unit_name = value["unit_name"]
    if (
        not isinstance(unit_name, str)
        or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.@:-]{0,127}\.service", unit_name)
    ):
        raise ValueError("unit_name must be a safe systemd service name")
    health_url = value["health_url"]
    try:
        parsed_health_url = urlsplit(health_url) if isinstance(health_url, str) else None
        health_port = parsed_health_url.port if parsed_health_url is not None else None
    except ValueError as exc:
        raise ValueError("health_url must be loopback HTTP") from exc
    if (
        parsed_health_url is None
        or parsed_health_url.scheme != "http"
        or parsed_health_url.hostname != "127.0.0.1"
        or health_port is None
        or not 1 <= health_port <= 65535
        or parsed_health_url.username is not None
        or parsed_health_url.password is not None
        or not parsed_health_url.path.startswith("/")
        or parsed_health_url.query
        or parsed_health_url.fragment
    ):
        raise ValueError("health_url must be loopback HTTP")
    return value


def _strict_json(path: Path) -> dict[str, Any]:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise PermissionError("Supervisor config must be opened without following symlinks") from exc
    try:
        metadata = os.fstat(descriptor)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_uid != 0
            or metadata.st_mode & 0o022
            or metadata.st_size > 65_536
        ):
            raise PermissionError(
                "Supervisor config must be a root-owned regular file, not group/world writable, and at most 64 KiB"
            )
        with os.fdopen(descriptor, "rb") as stream:
            descriptor = -1
            raw = stream.read(65_537)
        if len(raw) > 65_536:
            raise ValueError("Supervisor config exceeds the 64 KiB size limit")
    finally:
        if descriptor >= 0:
            os.close(descriptor)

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
            raw.decode("utf-8", errors="strict"),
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
