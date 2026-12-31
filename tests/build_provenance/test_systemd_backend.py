from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from scripts.release.systemd_backend import LinuxSystemdBackend  # noqa: E402


def _write_manifests(root: Path, release_ids: list[str]) -> dict[str, str]:
    root.mkdir(parents=True, exist_ok=True)
    commits: dict[str, str] = {}
    for index, release_id in enumerate(release_ids, start=1):
        commit = f"{index:040x}"
        commits[release_id] = commit
        (root / f"{release_id}.json").write_text(
            json.dumps({
                "schema": "rava.release-manifest/v1",
                "release": {"release_id": release_id, "source_commit": commit},
            }),
            encoding="utf-8",
        )
    return commits


def _runner(calls, *, start_ok: bool = True):
    def run(args, **kwargs):
        calls.append((args, kwargs))
        ok = start_ok if args[1] == "start" else True
        return subprocess.CompletedProcess(args, 0 if ok else 1, stdout="", stderr="")
    return run


def test_systemd_backend_switches_active_pointer_atomically_and_checks_release_identity(tmp_path: Path) -> None:
    active = tmp_path / "active"
    releases = tmp_path / "releases"
    releases.mkdir()
    (releases / "release-a").mkdir()
    (releases / "release-b").mkdir()
    manifests = _write_manifests(tmp_path / "state" / "manifests", ["release-a", "release-b"])
    identity_env = tmp_path / "etc" / "runtime.env"
    calls = []
    backend = LinuxSystemdBackend(
        active_root=active,
        releases_root=releases,
        manifest_store_root=tmp_path / "state" / "manifests",
        identity_env_path=identity_env,
        identity_gid=__import__("os").getgid(),
        ownership_setter=lambda path, uid, gid: None,
        command_runner=_runner(calls),
        health_probe=lambda url, timeout: {
            "status": "ok",
            "release_id": "release-b",
            "source_commit": manifests["release-b"],
        },
    )
    assert backend.current_release_id() is None
    backend.switch_active("release-a")
    assert backend.current_release_id() == "release-a"
    assert backend.drain(20) is True
    backend.switch_active("release-b")
    backend.start("release-b")
    health = backend.health_check("release-b")
    assert health["healthy"] is True
    assert health["release_id"] == "release-b"
    identity_text = identity_env.read_text(encoding="ascii")
    assert 'RAVA_RELEASE_ID="release-b"' in identity_text
    assert f'RAVA_SOURCE_COMMIT="{manifests["release-b"]}"' in identity_text
    assert calls[0][0] == ["/usr/bin/systemctl", "stop", "rava-backend.service"]
    assert calls[1][0] == ["/usr/bin/systemctl", "start", "rava-backend.service"]
    assert not list(active.glob(".current.*.tmp"))


def test_systemd_backend_rejects_symlinked_verified_manifest(tmp_path: Path) -> None:
    releases = tmp_path / "releases"
    releases.mkdir()
    (releases / "release-a").mkdir()
    manifests_root = tmp_path / "state" / "manifests"
    _write_manifests(manifests_root, ["release-a"])
    original = manifests_root / "release-a.json"
    linked = manifests_root / "release-link.json"
    linked.symlink_to(original)
    original.rename(manifests_root / "release-target.json")
    linked.rename(original)

    backend = LinuxSystemdBackend(
        active_root=tmp_path / "active",
        releases_root=releases,
        manifest_store_root=manifests_root,
        identity_env_path=tmp_path / "runtime.env",
        identity_gid=__import__("os").getgid(),
        ownership_setter=lambda path, uid, gid: None,
    )
    with pytest.raises(ValueError, match="without following symlinks"):
        backend._load_release_identity("release-a")


def test_systemd_backend_rejects_oversized_verified_manifest(tmp_path: Path) -> None:
    releases = tmp_path / "releases"
    releases.mkdir()
    (releases / "release-a").mkdir()
    manifests_root = tmp_path / "state" / "manifests"
    _write_manifests(manifests_root, ["release-a"])
    (manifests_root / "release-a.json").write_bytes(b"x" * (1024 * 1024 + 1))

    backend = LinuxSystemdBackend(
        active_root=tmp_path / "active",
        releases_root=releases,
        manifest_store_root=manifests_root,
        identity_env_path=tmp_path / "runtime.env",
        identity_gid=__import__("os").getgid(),
        ownership_setter=lambda path, uid, gid: None,
    )
    with pytest.raises(ValueError, match="1 MiB size limit"):
        backend._load_release_identity("release-a")


def test_systemd_backend_rejects_generic_health_without_release_identity(tmp_path: Path) -> None:
    active = tmp_path / "active"
    releases = tmp_path / "releases"
    releases.mkdir()
    (releases / "release-a").mkdir()
    _write_manifests(tmp_path / "state" / "manifests", ["release-a"])
    clock_values = iter([0.0, 0.0, 31.0])
    backend = LinuxSystemdBackend(
        active_root=active,
        releases_root=releases,
        manifest_store_root=tmp_path / "state" / "manifests",
        identity_env_path=tmp_path / "runtime.env",
        identity_gid=__import__("os").getgid(),
        ownership_setter=lambda path, uid, gid: None,
        command_runner=_runner([]),
        health_probe=lambda url, timeout: {"status": "ok"},
        monotonic=lambda: next(clock_values),
        sleep=lambda delay: None,
    )
    backend.switch_active("release-a")
    result = backend.health_check("release-a")
    assert result["healthy"] is False
    assert result["release_id"] == "release-a"


def test_systemd_backend_rejects_release_symlink_escape_and_invalid_pointer(tmp_path: Path) -> None:
    active = tmp_path / "active"
    releases = tmp_path / "releases"
    releases.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (releases / "escape").symlink_to(outside, target_is_directory=True)
    backend = LinuxSystemdBackend(
        active_root=active,
        releases_root=releases,
        manifest_store_root=tmp_path / "manifests",
        identity_env_path=tmp_path / "etc" / "runtime.env",
        identity_gid=__import__("os").getgid(),
        ownership_setter=lambda path, uid, gid: None,
    )
    with pytest.raises(ValueError, match="real directory"):
        backend.switch_active("escape")
    (active / "current").write_text("not a symlink", encoding="utf-8")
    with pytest.raises(ValueError, match="must be a symlink"):
        backend.current_release_id()


def test_systemd_backend_fails_closed_on_unit_or_health_configuration(tmp_path: Path) -> None:
    releases = tmp_path / "releases"
    releases.mkdir()
    with pytest.raises(ValueError, match="unit name"):
        LinuxSystemdBackend(
            active_root=tmp_path / "active",
            releases_root=releases,
            unit_name="rava;evil.service",
        )
    with pytest.raises(ValueError, match="loopback"):
        LinuxSystemdBackend(
            active_root=tmp_path / "active",
            releases_root=releases,
            health_url="http://example.com/health",
        )


def test_systemd_backend_reports_start_failure_and_health_failure(tmp_path: Path) -> None:
    active = tmp_path / "active"
    releases = tmp_path / "releases"
    releases.mkdir()
    (releases / "release-a").mkdir()
    manifests = _write_manifests(tmp_path / "state" / "manifests", ["release-a"])
    calls = []
    clock_values = iter([0.0, 31.0])
    backend = LinuxSystemdBackend(
        active_root=active,
        releases_root=releases,
        manifest_store_root=tmp_path / "state" / "manifests",
        identity_env_path=tmp_path / "runtime.env",
        identity_gid=__import__("os").getgid(),
        ownership_setter=lambda path, uid, gid: None,
        command_runner=_runner(calls, start_ok=False),
        health_probe=lambda url, timeout: {
            "status": "ok",
            "release_id": "release-a",
            "source_commit": manifests["release-a"],
        },
        monotonic=lambda: next(clock_values),
        sleep=lambda delay: None,
    )
    backend.switch_active("release-a")
    with pytest.raises(RuntimeError, match="failed to start"):
        backend.start("release-a")
    result = backend.health_check("release-a")
    assert result["healthy"] is False


def test_systemd_backend_restores_previous_runtime_identity_when_pointer_switch_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import scripts.release.systemd_backend as systemd_backend_module

    active = tmp_path / "active"
    releases = tmp_path / "releases"
    releases.mkdir()
    (releases / "release-a").mkdir()
    (releases / "release-b").mkdir()
    manifests = _write_manifests(tmp_path / "state" / "manifests", ["release-a", "release-b"])
    identity_env = tmp_path / "etc" / "runtime.env"
    backend = LinuxSystemdBackend(
        active_root=active,
        releases_root=releases,
        manifest_store_root=tmp_path / "state" / "manifests",
        identity_env_path=identity_env,
        identity_gid=__import__("os").getgid(),
        ownership_setter=lambda path, uid, gid: None,
        command_runner=_runner([]),
    )
    backend.switch_active("release-a")
    # Simulate a host where the active pointer survived but its EnvironmentFile did not.
    identity_env.unlink()
    original_replace = systemd_backend_module.os.replace

    def fail_active_pointer_replace(source, destination):
        if Path(destination) == active / "current":
            raise OSError("injected active pointer replacement failure")
        return original_replace(source, destination)

    monkeypatch.setattr(systemd_backend_module.os, "replace", fail_active_pointer_replace)
    with pytest.raises(OSError, match="injected active pointer"):
        backend.switch_active("release-b")

    assert backend.current_release_id() == "release-a"
    assert identity_env.read_text(encoding="ascii") == (
        'RAVA_RELEASE_ID="release-a"\n'
        f'RAVA_SOURCE_COMMIT="{manifests["release-a"]}"\n'
    )


def test_systemd_backend_rejects_runtime_identity_mismatched_with_previous_pointer(
    tmp_path: Path,
) -> None:
    active = tmp_path / "active"
    releases = tmp_path / "releases"
    releases.mkdir()
    (releases / "release-a").mkdir()
    (releases / "release-b").mkdir()
    manifests = _write_manifests(tmp_path / "state" / "manifests", ["release-a", "release-b"])
    identity_env = tmp_path / "runtime.env"
    backend = LinuxSystemdBackend(
        active_root=active,
        releases_root=releases,
        manifest_store_root=tmp_path / "state" / "manifests",
        identity_env_path=identity_env,
        identity_gid=__import__("os").getgid(),
        ownership_setter=lambda path, uid, gid: None,
        command_runner=_runner([]),
    )
    backend.switch_active("release-a")
    mismatched = (
        'RAVA_RELEASE_ID="release-b"\\n'
        f'RAVA_SOURCE_COMMIT="{manifests["release-b"]}"\n'
    )
    identity_env.write_text(mismatched, encoding="ascii")

    with pytest.raises(ValueError, match="does not match the previous active release"):
        backend.switch_active("release-b")

    assert backend.current_release_id() == "release-a"
    assert identity_env.read_text(encoding="ascii") == mismatched


def test_http_health_probe_does_not_follow_redirects_to_another_origin() -> None:
    import json
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from threading import Thread

    from scripts.release.systemd_backend import _http_health_probe

    redirected_requests: list[str] = []

    class TargetHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            redirected_requests.append(self.path)
            body = json.dumps({"status": "ok"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:
            return

    target = ThreadingHTTPServer(("127.0.0.1", 0), TargetHandler)
    target_thread = Thread(target=target.serve_forever, daemon=True)
    target_thread.start()

    class RedirectHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(302)
            self.send_header(
                "Location",
                f"http://127.0.0.1:{target.server_port}/redirect-target",
            )
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:
            return

    redirector = ThreadingHTTPServer(("127.0.0.1", 0), RedirectHandler)
    redirect_thread = Thread(target=redirector.serve_forever, daemon=True)
    redirect_thread.start()
    try:
        result = _http_health_probe(
            f"http://127.0.0.1:{redirector.server_port}/health",
            1.0,
        )
        assert result is None
        assert redirected_requests == []
    finally:
        redirector.shutdown()
        target.shutdown()
        redirector.server_close()
        target.server_close()
        redirect_thread.join(timeout=2)
        target_thread.join(timeout=2)


def _backend_for_drain_test(tmp_path: Path, calls: list):
    releases = tmp_path / "releases"
    releases.mkdir(exist_ok=True)
    (releases / "release-a").mkdir(exist_ok=True)
    _write_manifests(tmp_path / "manifests", ["release-a"])
    return LinuxSystemdBackend(
        active_root=tmp_path / "active",
        releases_root=releases,
        manifest_store_root=tmp_path / "manifests",
        identity_env_path=tmp_path / "runtime.env",
        identity_gid=__import__("os").getgid(),
        ownership_setter=lambda path, uid, gid: None,
        command_runner=_runner(calls),
    )


def test_drain_client_timeout_covers_backend_stop_job_window(tmp_path: Path) -> None:
    """Regression: backend TimeoutStopSec=75s allows a stop job of 65-75s.
    drain(60) must wait >=80s (max(60+5, 80)), not 65s, otherwise the
    Supervisor spuriously enters resume(previous) while the stop job is
    still in flight."""
    calls = []
    backend = _backend_for_drain_test(tmp_path, calls)
    assert backend.drain(60) is True
    assert calls[0][0] == ["/usr/bin/systemctl", "stop", "rava-backend.service"]
    assert calls[0][1]["timeout"] == 80


def test_drain_large_config_keeps_drain_plus_five_headroom(tmp_path: Path) -> None:
    """For drain > 75 the floor must not shrink the configured headroom:
    drain(600) uses timeout 605, drain(76) uses 81."""
    calls = []
    backend = _backend_for_drain_test(tmp_path, calls)
    assert backend.drain(600) is True
    assert calls[-1][1]["timeout"] == 605
    calls.clear()
    assert backend.drain(76) is True
    assert calls[-1][1]["timeout"] == 81


def test_drain_boundary_backend_stop_finishing_at_70s_still_succeeds(tmp_path: Path) -> None:
    """Simulate a systemctl stop that needs 70s (inside the 65-75s window):
    with the old 65s client timeout this raised TimeoutExpired -> drain
    False -> resume(previous) race. With 80s it completes successfully."""
    import subprocess as _sp

    def slow_runner(args, **kwargs):
        # Model a stop job finishing at 70s: succeed iff client timeout >= 70.
        if kwargs.get("timeout", 0) >= 70:
            return _sp.CompletedProcess(args, 0, stdout="", stderr="")
        raise _sp.TimeoutExpired(args, kwargs.get("timeout"))

    releases = tmp_path / "releases"
    releases.mkdir(exist_ok=True)
    (releases / "release-a").mkdir(exist_ok=True)
    _write_manifests(tmp_path / "manifests", ["release-a"])
    backend = LinuxSystemdBackend(
        active_root=tmp_path / "active",
        releases_root=releases,
        manifest_store_root=tmp_path / "manifests",
        identity_env_path=tmp_path / "runtime.env",
        identity_gid=__import__("os").getgid(),
        ownership_setter=lambda path, uid, gid: None,
        command_runner=slow_runner,
    )
    assert backend.drain(60) is True
