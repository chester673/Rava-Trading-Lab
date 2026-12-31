"""Linux systemd activation adapter for the Supervisor state machine."""
from __future__ import annotations

import json
import os
import re
import subprocess
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from typing import Any, Callable

UNIT_NAME = re.compile(r"^[A-Za-z0-9_.@-]+\.service$")


def _fsync_directory(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _http_health_probe(url: str, timeout_seconds: float) -> dict[str, Any] | None:
    request = urllib.request.Request(url, headers={"Accept": "application/json"}, method="GET")
    try:
        with urllib.request.urlopen(request, timeout=timeout_seconds) as response:
            if response.status != 200:
                return None
            value = json.loads(response.read(16_384).decode("utf-8"))
            return value if isinstance(value, dict) else None
    except (OSError, urllib.error.URLError, json.JSONDecodeError, UnicodeDecodeError):
        return None


class LinuxSystemdBackend:
    """Trusted local Supervisor adapter; it must not be exposed directly to untrusted callers."""

    def __init__(
        self,
        *,
        active_root: Path,
        releases_root: Path,
        unit_name: str = "rava-backend.service",
        health_url: str = "http://127.0.0.1:8000/health",
        command_runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
        health_probe: Callable[[str, float], dict[str, Any] | None] = _http_health_probe,
        monotonic: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ):
        if not UNIT_NAME.fullmatch(unit_name):
            raise ValueError("systemd unit name is invalid")
        if not health_url.startswith("http://127.0.0.1:"):
            raise ValueError("health endpoint must be loopback HTTP")
        self.active_root = active_root
        self.releases_root = releases_root
        self.unit_name = unit_name
        self.health_url = health_url
        self.command_runner = command_runner
        self.health_probe = health_probe
        self.monotonic = monotonic
        self.sleep = sleep
        self.active_root.mkdir(parents=True, exist_ok=True, mode=0o755)
        if self.active_root.is_symlink() or self.releases_root.is_symlink():
            raise ValueError("Supervisor roots must not be symlinks")
        if not self.releases_root.is_dir():
            raise ValueError("release root must already exist")

    def _systemctl(self, action: str, timeout_seconds: int) -> bool:
        if action not in {"stop", "start"}:
            raise ValueError("unsupported systemd action")
        try:
            result = self.command_runner(
                ["/usr/bin/systemctl", action, self.unit_name],
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                check=False,
                env={"PATH": "/usr/bin:/bin", "LANG": "C"},
            )
        except subprocess.TimeoutExpired:
            return False
        return result.returncode == 0

    def current_release_id(self) -> str | None:
        pointer = self.active_root / "current"
        if not pointer.exists() and not pointer.is_symlink():
            return None
        if not pointer.is_symlink():
            raise ValueError("active/current must be a symlink")
        resolved = pointer.resolve(strict=True)
        releases = self.releases_root.resolve(strict=True)
        if resolved.parent != releases or not resolved.is_dir():
            raise ValueError("active/current points outside the approved release root")
        return resolved.name

    def drain(self, timeout_seconds: int) -> bool:
        return self._systemctl("stop", timeout_seconds + 5)

    def switch_active(self, release_id: str) -> None:
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", release_id):
            raise ValueError("release ID is not a safe directory name")
        release = self.releases_root / release_id
        if release.is_symlink() or not release.is_dir():
            raise ValueError("candidate release is not a real directory")
        releases = self.releases_root.resolve(strict=True)
        resolved = release.resolve(strict=True)
        if resolved.parent != releases:
            raise ValueError("candidate release resolves outside release root")
        temporary = self.active_root / f".current.{uuid.uuid4().hex}.tmp"
        relative_target = os.path.relpath(resolved, self.active_root)
        try:
            os.symlink(relative_target, temporary)
            os.replace(temporary, self.active_root / "current")
            _fsync_directory(self.active_root)
        finally:
            try:
                temporary.unlink()
            except FileNotFoundError:
                pass

    def start(self, release_id: str) -> None:
        if self.current_release_id() != release_id:
            raise ValueError("active pointer does not identify the requested release")
        if not self._systemctl("start", 60):
            raise RuntimeError("systemd failed to start the Rava backend unit")

    def health_check(self, release_id: str) -> dict[str, Any]:
        deadline = self.monotonic() + 30
        last_response: dict[str, Any] | None = None
        while self.monotonic() <= deadline:
            if self.current_release_id() != release_id:
                return {"healthy": False, "release_id": self.current_release_id()}
            last_response = self.health_probe(self.health_url, 2.0)
            if (
                last_response is not None
                and last_response.get("status") == "ok"
                and last_response.get("release_id") == release_id
            ):
                return {
                    "healthy": True,
                    "release_id": release_id,
                    "health_response": last_response,
                }
            self.sleep(0.5)
        return {
            "healthy": False,
            "release_id": self.current_release_id(),
            "last_response": last_response,
        }

    def restore(self, release_id: str) -> None:
        self.switch_active(release_id)

    def resume(self, release_id: str) -> None:
        self.start(release_id)
