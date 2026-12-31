"""Linux systemd activation adapter for the Supervisor state machine."""
from __future__ import annotations

import json
import os
import re
import subprocess
import stat
import tempfile
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from typing import Any, Callable

from scripts.release.canonical_json import parse_json_bytes

UNIT_NAME = re.compile(r"^[A-Za-z0-9_.@-]+\.service$")


def _fsync_directory(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """A Supervisor health probe must never follow a server-controlled redirect."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _http_health_probe(url: str, timeout_seconds: float) -> dict[str, Any] | None:
    request = urllib.request.Request(url, headers={"Accept": "application/json"}, method="GET")
    opener = urllib.request.build_opener(_NoRedirectHandler)
    try:
        with opener.open(request, timeout=timeout_seconds) as response:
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
        manifest_store_root: Path | None = None,
        identity_env_path: Path = Path("/etc/rava/runtime.env"),
        identity_gid: int | None = None,
        ownership_setter: Callable[[str | bytes | os.PathLike[str] | os.PathLike[bytes], int, int], None] = os.chown,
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
        self.manifest_store_root = manifest_store_root or (active_root.parent / "manifests")
        self.identity_env_path = identity_env_path
        if type(identity_gid) is not int or identity_gid < 0:
            raise ValueError("runtime identity group ID is required")
        self.identity_gid = identity_gid
        self.ownership_setter = ownership_setter
        self.command_runner = command_runner
        self.health_probe = health_probe
        self.monotonic = monotonic
        self.sleep = sleep
        self.active_root.mkdir(parents=True, exist_ok=True, mode=0o755)
        if self.active_root.is_symlink() or self.releases_root.is_symlink():
            raise ValueError("Supervisor roots must not be symlinks")
        if not self.releases_root.is_dir():
            raise ValueError("release root must already exist")

    def _load_release_identity(self, release_id: str) -> dict[str, str]:
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", release_id):
            raise ValueError("release ID is not a safe directory name")
        directory_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
        file_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            directory_fd = os.open(self.manifest_store_root, directory_flags)
        except OSError as exc:
            raise ValueError("verified manifest store must be opened as a real directory") from exc
        try:
            try:
                descriptor = os.open(f"{release_id}.json", file_flags, dir_fd=directory_fd)
            except OSError as exc:
                raise ValueError("verified release manifest must be opened without following symlinks") from exc
            try:
                metadata = os.fstat(descriptor)
                if not stat.S_ISREG(metadata.st_mode):
                    raise ValueError("verified release manifest must be a regular non-symlink file")
                if metadata.st_size > 1024 * 1024:
                    raise ValueError("verified release manifest exceeds the 1 MiB size limit")
                with os.fdopen(descriptor, "rb") as stream:
                    descriptor = -1
                    raw = stream.read(1024 * 1024 + 1)
                if len(raw) > 1024 * 1024:
                    raise ValueError("verified release manifest exceeds the 1 MiB size limit")
            finally:
                if descriptor >= 0:
                    os.close(descriptor)
        finally:
            os.close(directory_fd)
        manifest = parse_json_bytes(raw)
        release = manifest.get("release") if isinstance(manifest, dict) else None
        if not isinstance(release, dict) or release.get("release_id") != release_id:
            raise ValueError("verified release manifest identity mismatch")
        source_commit = release.get("source_commit")
        if not isinstance(source_commit, str) or not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", source_commit):
            raise ValueError("verified release source commit is invalid")
        return {"release_id": release_id, "source_commit": source_commit}

    def _write_runtime_identity(self, release_id: str) -> dict[str, str]:
        identity = self._load_release_identity(release_id)
        parent = self.identity_env_path.parent
        parent.mkdir(parents=True, exist_ok=True, mode=0o750)
        if parent.is_symlink() or self.identity_env_path.is_symlink():
            raise ValueError("runtime identity environment path must not be a symlink")
        self.ownership_setter(parent, 0, self.identity_gid)
        os.chmod(parent, 0o750)
        content = (
            f'RAVA_RELEASE_ID="{identity["release_id"]}"\n'
            f'RAVA_SOURCE_COMMIT="{identity["source_commit"]}"\n'
        ).encode("ascii")
        descriptor, temporary = tempfile.mkstemp(prefix=".runtime-env.", suffix=".tmp", dir=parent)
        try:
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
            os.chmod(temporary, 0o640)
            self.ownership_setter(temporary, 0, self.identity_gid)
            os.replace(temporary, self.identity_env_path)
            _fsync_directory(parent)
        except BaseException:
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass
            raise
        return identity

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
        # The backend unit allows TimeoutStopSec=75s for its stop job
        # (deploy/systemd/rava-backend.service). The systemctl client
        # must wait at least that long plus margin, otherwise a backend
        # stop taking 65-75s would spuriously time out here and the
        # caller would enter resume(previous) while the stop job is
        # still in flight. Floor the client timeout at 80s; larger
        # configured drains keep their drain+5 headroom.
        return self._systemctl("stop", max(timeout_seconds + 5, 80))

    def _restore_runtime_identity(self, previous_content: bytes | None) -> None:
        parent = self.identity_env_path.parent
        if self.identity_env_path.is_symlink():
            raise ValueError("runtime identity environment path became a symlink")
        if previous_content is None:
            try:
                self.identity_env_path.unlink()
            except FileNotFoundError:
                pass
            _fsync_directory(parent)
            return
        descriptor, temporary = tempfile.mkstemp(
            prefix=".runtime-env-restore.", suffix=".tmp", dir=parent
        )
        try:
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(previous_content)
                stream.flush()
                os.fsync(stream.fileno())
            os.chmod(temporary, 0o640)
            self.ownership_setter(temporary, 0, self.identity_gid)
            os.replace(temporary, self.identity_env_path)
            _fsync_directory(parent)
        except BaseException:
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass
            raise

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
        if self.identity_env_path.is_symlink():
            raise ValueError("runtime identity environment path must not be a symlink")
        if self.identity_env_path.exists() and not self.identity_env_path.is_file():
            raise ValueError("runtime identity environment path must be a regular file")
        previous_release_id = self.current_release_id()
        previous_identity = (
            self.identity_env_path.read_bytes() if self.identity_env_path.exists() else None
        )
        if previous_release_id is None:
            if previous_identity is not None:
                raise ValueError("runtime identity exists without a previous active release")
        else:
            previous = self._load_release_identity(previous_release_id)
            expected_previous_identity = (
                f'RAVA_RELEASE_ID="{previous["release_id"]}"\n'
                f'RAVA_SOURCE_COMMIT="{previous["source_commit"]}"\n'
            ).encode("ascii")
            if previous_identity is None:
                # Recover the EnvironmentFile from the already verified manifest
                # before attempting a new switch, so rollback can restart the old release.
                self._write_runtime_identity(previous_release_id)
                previous_identity = self.identity_env_path.read_bytes()
            elif previous_identity != expected_previous_identity:
                raise ValueError("runtime identity does not match the previous active release")
        temporary = self.active_root / f".current.{uuid.uuid4().hex}.tmp"
        relative_target = os.path.relpath(resolved, self.active_root)
        try:
            self._write_runtime_identity(release_id)
            os.symlink(relative_target, temporary)
            os.replace(temporary, self.active_root / "current")
            _fsync_directory(self.active_root)
        except BaseException:
            try:
                if self.current_release_id() == release_id:
                    pointer = self.active_root / "current"
                    if previous_release_id is None:
                        pointer.unlink()
                        _fsync_directory(self.active_root)
                    else:
                        previous = self.releases_root / previous_release_id
                        rollback_link = self.active_root / f".current-restore.{uuid.uuid4().hex}.tmp"
                        try:
                            os.symlink(
                                os.path.relpath(previous.resolve(strict=True), self.active_root),
                                rollback_link,
                            )
                            os.replace(rollback_link, pointer)
                            _fsync_directory(self.active_root)
                        finally:
                            try:
                                rollback_link.unlink()
                            except FileNotFoundError:
                                pass
                self._restore_runtime_identity(previous_identity)
            except BaseException as restore_error:
                raise RuntimeError(
                    "active pointer switch failed and previous runtime state could not be restored"
                ) from restore_error
            raise
        finally:
            try:
                temporary.unlink()
            except FileNotFoundError:
                pass

    def start(self, release_id: str) -> None:
        if self.current_release_id() != release_id:
            raise ValueError("active pointer does not identify the requested release")
        identity = self._load_release_identity(release_id)
        expected_env = (
            f'RAVA_RELEASE_ID="{identity["release_id"]}"\n'
            f'RAVA_SOURCE_COMMIT="{identity["source_commit"]}"\n'
        )
        if not self.identity_env_path.is_file() or self.identity_env_path.read_text(encoding="ascii") != expected_env:
            raise ValueError("systemd runtime identity environment does not match the active release")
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
                and last_response.get("source_commit") == self._load_release_identity(release_id)["source_commit"]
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
        self._write_runtime_identity(release_id)
        self.start(release_id)
