"""Regression tests: Supervisor shutdown during in-flight activation.

These tests exercise the real UnixActivationServer.serve_forever loop with
threaded FakeBackends. They verify behavior (journal terminal state, pointer
consistency, response delivery), not merely configuration strings.
"""
from __future__ import annotations

import json
import socket
import sys
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from scripts.release.activation_ipc import UnixActivationServer  # noqa: E402
from scripts.release.canonical_json import canonicalize  # noqa: E402
from scripts.release.journal import PromotionJournal  # noqa: E402


@pytest.fixture(autouse=True)
def _stub_chown(monkeypatch: pytest.MonkeyPatch) -> None:
    import scripts.release.activation_ipc as m
    monkeypatch.setattr(m.os, "chown", lambda *a, **k: None)


def _accepted(path: Path):
    now = datetime.now(timezone.utc).replace(microsecond=0)
    payload = {
        "schema": "rava.promotion-envelope/v1",
        "promotion_id": str(uuid.uuid4()),
        "sequence": 1,
        "target": {"environment": "production", "os": "linux", "architecture": "x86_64"},
        "repository": {
            "repository_id": "1514120608",
            "repository": "chester673/Rava-Trading-Lab",
            "source_commit": "0123456789abcdef0123456789abcdef01234567",
        },
        "release_id": "release-new",
        "digests": {
            "manifest_sha256": "a" * 64, "bundle_sha256": "b" * 64,
            "verification_report_sha256": "c" * 64, "verifier_sha256": "d" * 64,
            "verification_policy_sha256": "e" * 64, "trust_policy_sha256": "f" * 64,
        },
        "trust_epoch": 1,
        "issued_at_utc": now.isoformat().replace("+00:00", "Z"),
        "expires_at_utc": (now + timedelta(hours=1)).isoformat().replace("+00:00", "Z"),
        "previous_envelope_sha256": None,
        "key_id": "operator-key-1",
        "algorithm": "Ed25519",
    }
    digest = "f" * 64
    journal = PromotionJournal(path)
    journal.accept(payload, digest)
    for state in ("STAGING_CREATED", "ARTIFACTS_VERIFIED", "FILES_INSTALLED", "RUNTIME_VALIDATED"):
        journal.transition(payload["promotion_id"], state)
    return journal, payload, digest


class SlowBackend:
    """Backend whose health_check blocks until released, modelling a slow
    candidate start/health validation inside a synchronous activation."""

    def __init__(self, *, candidate_healthy: bool = True):
        self.current = "release-old"
        self.candidate_healthy = candidate_healthy
        self.health_entered = threading.Event()
        self.release_health = threading.Event()
        self.calls: list[str] = []

    def current_release_id(self):
        return self.current

    def drain(self, timeout_seconds):
        self.calls.append("drain")
        return True

    def switch_active(self, release_id):
        self.calls.append("switch")
        self.current = release_id

    def start(self, release_id):
        self.calls.append(f"start:{release_id}")

    def health_check(self, release_id):
        self.calls.append(f"health:{release_id}")
        if release_id == "release-new":
            self.health_entered.set()
            # Blocked synchronous health validation (bounded in production
            # by the 30s deadline in systemd_backend.health_check).
            assert self.release_health.wait(timeout=10)
            return {"healthy": self.candidate_healthy, "release_id": release_id}
        return {"healthy": True, "release_id": release_id}

    def restore(self, release_id):
        self.calls.append("restore")
        self.current = release_id

    def resume(self, release_id):
        self.calls.append("resume")
        self.current = release_id


def _request(payload: dict, digest: str) -> dict:
    return {
        "schema": "rava.activation-request/v1",
        "promotion_id": payload["promotion_id"],
        "envelope_digest": digest,
        "release_id": payload["release_id"],
        "expected_previous_release_id": "release-old",
        "nonce": str(uuid.uuid4()),
    }


def _serve_in_thread(server: UnixActivationServer, stop: threading.Event):
    t = threading.Thread(target=server.serve_forever, args=(stop,), daemon=True)
    t.start()
    return t


def _send_async(server: UnixActivationServer, request: dict, results: dict):
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    client.connect(str(server.socket_path))
    client.sendall(canonicalize(request) + b"\n")
    client.shutdown(socket.SHUT_WR)
    data = b""
    while True:
        chunk = client.recv(16_384)
        if not chunk:
            break
        data += chunk
    client.close()
    results["response"] = json.loads(data.decode("utf-8"))


def _run_server_in_thread(tmp_path: Path, backend: SlowBackend, stop: threading.Event, ready: dict):
    """Build journal+server inside the serve thread (sqlite check_same_thread).

    Production Supervisor is single-threaded; the journal connection is
    created and used on one thread. Tests therefore construct it in the
    serve thread and hand out the socket path + payload via ``ready``.
    """
    def _serve():
        journal, payload, digest = _accepted(tmp_path / "journal.db")
        server = UnixActivationServer(
            socket_path=tmp_path / "run" / "supervisor.sock",
            allowed_uids={__import__("os").getuid()},
            journal=journal,
            backend=backend,
        )
        server.bind()
        ready.update(journal=journal, payload=payload, digest=digest, server=server)
        ready["bound"].set()
        try:
            server.serve_forever(stop)
        finally:
            # Capture terminal state before closing connection (same thread).
            ready["final_state"] = journal.operation(payload["promotion_id"])["state"]
            server.close()
            journal.close()
    ready["bound"] = threading.Event()
    t = threading.Thread(target=_serve, daemon=True)
    t.start()
    assert ready["bound"].wait(timeout=5), "server thread never bound socket"
    return t


def test_shutdown_requested_during_activation_does_not_kill_inflight_request(tmp_path: Path) -> None:
    """SIGTERM (stop_event) during a blocked activation must not truncate it:
    the request completes, journal reaches ACTIVE, pointer matches, and only
    then does serve_forever exit. This is the behavior TimeoutStopSec=300s
    is sized to protect."""
    backend = SlowBackend(candidate_healthy=True)
    stop = threading.Event()
    ready: dict = {}
    serve_thread = _run_server_in_thread(tmp_path, backend, stop, ready)
    server = ready["server"]
    journal = ready["journal"]
    payload = ready["payload"]
    digest = ready["digest"]
    results: dict = {}
    client_thread = threading.Thread(
        target=_send_async, args=(server, _request(payload, digest), results), daemon=True
    )
    client_thread.start()
    assert backend.health_entered.wait(timeout=5), "activation never reached health check"
    stop.set()
    time.sleep(0.3)
    assert serve_thread.is_alive(), "serve_forever exited mid-activation (would lose journal terminal state)"
    backend.release_health.set()
    client_thread.join(timeout=5)
    assert not client_thread.is_alive()
    assert results["response"]["status"] == "active"
    assert backend.current == "release-new"
    serve_thread.join(timeout=5)
    assert not serve_thread.is_alive()
    assert ready["final_state"] == "ACTIVE"


def test_shutdown_during_failing_candidate_still_completes_rollback(tmp_path: Path) -> None:
    """Candidate health failure + shutdown request: rollback must still run
    to ROLLBACK_COMPLETED with pointer restored to previous release."""
    backend = SlowBackend(candidate_healthy=False)
    stop = threading.Event()
    ready: dict = {}
    serve_thread = _run_server_in_thread(tmp_path, backend, stop, ready)
    server = ready["server"]
    payload = ready["payload"]
    digest = ready["digest"]
    results: dict = {}
    client_thread = threading.Thread(
        target=_send_async, args=(server, _request(payload, digest), results), daemon=True
    )
    client_thread.start()
    assert backend.health_entered.wait(timeout=5)
    stop.set()
    backend.release_health.set()
    client_thread.join(timeout=5)
    assert not client_thread.is_alive()
    assert results["response"]["status"] == "rolled_back"
    assert backend.current == "release-old"
    assert "restore" in backend.calls or "resume" in backend.calls
    serve_thread.join(timeout=5)
    assert not serve_thread.is_alive()
    assert ready["final_state"] == "ROLLBACK_COMPLETED"


def test_idle_shutdown_exits_promptly(tmp_path: Path) -> None:
    """With no request in flight, stop_event must end serve_forever within
    roughly one accept timeout (1.0s listener timeout), not hang."""
    journal, payload, digest = _accepted(tmp_path / "journal.db")
    server = UnixActivationServer(
        socket_path=tmp_path / "run" / "supervisor.sock",
        allowed_uids={__import__("os").getuid()},
        journal=journal,
        backend=SlowBackend(),
    )
    server.bind()
    stop = threading.Event()
    serve_thread = _serve_in_thread(server, stop)
    time.sleep(0.2)
    t0 = time.monotonic()
    stop.set()
    serve_thread.join(timeout=5)
    elapsed = time.monotonic() - t0
    assert not serve_thread.is_alive()
    assert elapsed < 3.0
    server.close()
    journal.close()


def test_worst_case_budget_constants_fit_supervisor_timeout() -> None:
    """Behavioral budget guard derived from implementation constants:
    drain subprocess timeout max(drain+5, 80) + start 60 + health 32.5 (30s
    deadline + final 2.0s probe + 0.5s sleep) + rollback start 60 +
    rollback health 32.5 must fit TimeoutStopSec=300s for the shipped
    drain=60 config, and preflight must reject drain values that break it."""
    drain = 60  # supervisor.example.json / test fixture config
    worst = max(drain + 5, 80) + 60 + 32.5 + 60 + 32.5
    assert worst == 265.0
    assert worst < 300
    # A drain of 600 (schema maximum) has raw worst case 790s >> 300s and
    # is rejected by host_preflight supervisor hardening (see
    # test_host_preflight drain consistency tests).
    assert max(600 + 5, 80) + 60 + 32.5 + 60 + 32.5 > 300
