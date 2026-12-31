from __future__ import annotations

import json
import socket
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from scripts.release.activation_ipc import UnixActivationServer, validate_activation_request  # noqa: E402

@pytest.fixture(autouse=True)
def _stub_privileged_directory_chown_for_unprivileged_test_runner(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import scripts.release.activation_ipc as activation_ipc_module

    # CI runs unprivileged; the dedicated ownership test asserts the exact
    # root:group chown request independently.
    monkeypatch.setattr(activation_ipc_module.os, "chown", lambda *args, **kwargs: None)


from scripts.release.canonical_json import canonicalize  # noqa: E402
from scripts.release.journal import PromotionConflict, PromotionJournal  # noqa: E402


class FakeBackend:
    def __init__(self):
        self.current = "release-old"

    def current_release_id(self):
        return self.current

    def drain(self, timeout_seconds):
        return True

    def switch_active(self, release_id):
        self.current = release_id

    def start(self, release_id):
        self.current = release_id

    def health_check(self, release_id):
        return {"healthy": True, "release_id": release_id}

    def restore(self, release_id):
        self.current = release_id

    def resume(self, release_id):
        self.current = release_id


def _accepted_operation(path: Path):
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
            "manifest_sha256": "a" * 64,
            "bundle_sha256": "b" * 64,
            "verification_report_sha256": "c" * 64,
            "verifier_sha256": "d" * 64,
            "verification_policy_sha256": "e" * 64,
            "trust_policy_sha256": "f" * 64,
        },
        "trust_epoch": 1,
        "issued_at_utc": now.isoformat().replace("+00:00", "Z"),
        "expires_at_utc": (now + timedelta(hours=1)).isoformat().replace("+00:00", "Z"),
        "previous_envelope_sha256": None,
        "key_id": "operator-key",
        "algorithm": "Ed25519",
    }
    digest = "9" * 64
    journal = PromotionJournal(path)
    journal.accept(payload, digest)
    for state in ("STAGING_CREATED", "ARTIFACTS_VERIFIED", "FILES_INSTALLED", "RUNTIME_VALIDATED"):
        journal.transition(payload["promotion_id"], state)
    return journal, payload, digest


def _request(payload: dict, digest: str, nonce: str | None = None) -> dict:
    return {
        "schema": "rava.activation-request/v1",
        "promotion_id": payload["promotion_id"],
        "envelope_digest": digest,
        "release_id": payload["release_id"],
        "expected_previous_release_id": "release-old",
        "nonce": nonce or str(uuid.uuid4()),
    }


def _send(server: UnixActivationServer, request: dict) -> dict:
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        client.connect(str(server.socket_path))
        client.sendall(canonicalize(request) + b"\n")
        client.shutdown(socket.SHUT_WR)
        server.serve_once()
        response = client.recv(16_384)
        return json.loads(response.decode("utf-8"))
    finally:
        client.close()


def test_activation_ipc_requires_peer_credentials_and_activates_once(tmp_path: Path) -> None:
    journal, payload, digest = _accepted_operation(tmp_path / "journal.db")
    backend = FakeBackend()
    server = UnixActivationServer(
        socket_path=tmp_path / "run" / "supervisor.sock",
        allowed_uids={__import__("os").getuid()},
        journal=journal,
        backend=backend,
    )
    server.bind()
    request = _request(payload, digest)
    first = _send(server, request)
    assert first["status"] == "active"
    assert backend.current == "release-new"
    assert journal.operation(payload["promotion_id"])["state"] == "ACTIVE"
    assert journal.verify_event_chain()
    terminal_event = journal.last_event_digest_for_target(journal.target_key(payload))
    second = _send(server, request)
    assert second["status"] == "already_active"
    assert journal.last_event_digest_for_target(journal.target_key(payload)) == terminal_event
    server.close()
    journal.close()


def test_activation_ipc_fails_closed_when_active_journal_and_pointer_disagree(tmp_path: Path) -> None:
    journal, payload, digest = _accepted_operation(tmp_path / "journal.db")
    backend = FakeBackend()
    server = UnixActivationServer(
        socket_path=tmp_path / "run" / "supervisor.sock",
        allowed_uids={__import__("os").getuid()},
        journal=journal,
        backend=backend,
    )
    server.bind()
    request = _request(payload, digest)
    assert _send(server, request)["status"] == "active"
    terminal_event = journal.last_event_digest_for_target(journal.target_key(payload))
    backend.current = "release-old"
    response = _send(server, _request(payload, digest))
    assert response["status"] == "recovery_required"
    assert response["error_code"] == "ACTIVE_POINTER_MISMATCH"
    assert journal.last_event_digest_for_target(journal.target_key(payload)) == terminal_event
    server.close()
    journal.close()


def test_activation_ipc_rejects_unauthorized_peer_and_malformed_request(tmp_path: Path) -> None:
    journal, payload, digest = _accepted_operation(tmp_path / "journal.db")
    server = UnixActivationServer(
        socket_path=tmp_path / "run" / "supervisor.sock",
        allowed_uids={__import__("os").getuid() + 10_000},
        journal=journal,
        backend=FakeBackend(),
    )
    server.bind()
    response = _send(server, _request(payload, digest))
    assert response == {"status": "rejected", "error_code": "UNAUTHORIZED_PEER"}
    server.close()

    server = UnixActivationServer(
        socket_path=tmp_path / "run" / "supervisor.sock",
        allowed_uids={__import__("os").getuid()},
        journal=journal,
        backend=FakeBackend(),
    )
    server.bind()
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    client.connect(str(server.socket_path))
    client.sendall(b'{"schema":"bad"}\n')
    client.shutdown(socket.SHUT_WR)
    server.serve_once()
    response = json.loads(client.recv(16_384).decode("utf-8"))
    client.close()
    assert response["status"] == "rejected"
    server.close()
    journal.close()


def test_activation_request_schema_and_nonce_rebinding_are_rejected(tmp_path: Path) -> None:
    journal, payload, digest = _accepted_operation(tmp_path / "journal.db")
    request = _request(payload, digest)
    assert validate_activation_request(request) == request
    with pytest.raises(ValueError):
        validate_activation_request({**request, "extra": True})
    assert journal.claim_activation_nonce(request["nonce"], payload["promotion_id"], digest) is True
    assert journal.claim_activation_nonce(request["nonce"], payload["promotion_id"], digest) is False
    with pytest.raises(PromotionConflict, match="nonce"):
        journal.claim_activation_nonce(request["nonce"], payload["promotion_id"], "8" * 64)
    journal.close()


def test_activation_ipc_binds_recovery_to_journaled_previous_release(tmp_path: Path) -> None:
    journal, payload, digest = _accepted_operation(tmp_path / "journal.db")
    journal.transition(payload["promotion_id"], "ACTIVATION_REQUESTED", details={
        "expected_previous_release_id": "release-old",
        "candidate_release_id": "release-new",
    })
    journal.transition(payload["promotion_id"], "ACTIVATING")
    backend = FakeBackend()
    backend.current = "release-new"
    server = UnixActivationServer(
        socket_path=tmp_path / "run" / "supervisor.sock",
        allowed_uids={__import__("os").getuid()},
        journal=journal,
        backend=backend,
    )
    server.bind()
    tampered = _request(payload, digest)
    tampered["expected_previous_release_id"] = "release-attacker"
    rejected = _send(server, tampered)
    assert rejected["status"] == "rejected"
    # A rejected recovery expectation must not consume the one-time activation nonce.
    assert journal.connection.execute("SELECT COUNT(*) FROM activation_nonces").fetchone()[0] == 0
    assert journal.operation(payload["promotion_id"])["state"] == "ACTIVATING"
    recovered = _send(server, _request(payload, digest))
    assert recovered["status"] == "active_confirmed"
    assert journal.operation(payload["promotion_id"])["state"] == "ACTIVE"
    server.close()
    journal.close()


def test_activation_ipc_reconciles_interrupted_activation_after_restart(tmp_path: Path) -> None:
    journal, payload, digest = _accepted_operation(tmp_path / "journal.db")
    journal.transition(payload["promotion_id"], "ACTIVATION_REQUESTED", details={
        "expected_previous_release_id": "release-old",
        "candidate_release_id": "release-new",
    })
    journal.transition(payload["promotion_id"], "ACTIVATING")
    backend = FakeBackend()
    backend.current = "release-new"
    server = UnixActivationServer(
        socket_path=tmp_path / "run" / "supervisor.sock",
        allowed_uids={__import__("os").getuid()},
        journal=journal,
        backend=backend,
    )
    server.bind()
    response = _send(server, _request(payload, digest))
    assert response["status"] == "active_confirmed"
    assert journal.operation(payload["promotion_id"])["state"] == "ACTIVE"
    assert journal.verify_event_chain()
    server.close()
    journal.close()


def test_activation_ipc_finishes_rollback_interrupted_after_failure_record(tmp_path: Path) -> None:
    journal, payload, digest = _accepted_operation(tmp_path / "journal.db")
    journal.transition(payload["promotion_id"], "ACTIVATION_REQUESTED", details={
        "expected_previous_release_id": "release-old",
        "candidate_release_id": "release-new",
    })
    journal.transition(payload["promotion_id"], "ACTIVATING")
    journal.transition(payload["promotion_id"], "ACTIVATION_FAILED", failure_code="SIMULATED_CRASH")
    backend = FakeBackend()
    backend.current = "release-old"
    server = UnixActivationServer(
        socket_path=tmp_path / "run" / "supervisor.sock",
        allowed_uids={__import__("os").getuid()},
        journal=journal,
        backend=backend,
    )
    server.bind()
    response = _send(server, _request(payload, digest))
    assert response["status"] == "previous_release_restored"
    assert journal.operation(payload["promotion_id"])["state"] == "ROLLBACK_COMPLETED"
    server.close()
    journal.close()


def test_activation_socket_directory_is_reowned_by_root_before_permissions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import scripts.release.activation_ipc as activation_ipc_module

    journal, _, _ = _accepted_operation(tmp_path / "journal.db")
    calls = []
    def record_chown(path, uid, gid, *args, **kwargs):
        calls.append((Path(path), uid, gid))

    monkeypatch.setattr(activation_ipc_module.os, "chown", record_chown)
    socket_path = tmp_path / "run" / "supervisor.sock"
    server = UnixActivationServer(
        socket_path=socket_path,
        allowed_uids={__import__("os").getuid()},
        socket_gid=__import__("os").getgid(),
        journal=journal,
        backend=FakeBackend(),
    )
    server.bind()
    try:
        assert calls[0] == (socket_path.parent, 0, __import__("os").getgid())
    finally:
        server.close()
        journal.close()


def test_activation_ipc_fails_closed_on_tampered_journal_chain(tmp_path: Path) -> None:
    journal, payload, digest = _accepted_operation(tmp_path / "journal.db")
    journal.connection.execute("DROP TRIGGER promotion_events_no_update")
    journal.connection.execute(
        "UPDATE promotion_events SET event_type='ACTIVE' WHERE event_id=1"
    )
    backend = FakeBackend()
    server = UnixActivationServer(
        socket_path=tmp_path / "run" / "supervisor.sock",
        allowed_uids={__import__("os").getuid()},
        journal=journal,
        backend=backend,
    )
    server.bind()
    response = _send(server, _request(payload, digest))
    assert response == {"status": "recovery_required", "error_code": "JOURNAL_CHAIN_INVALID"}
    assert backend.current == "release-old"
    assert journal.operation(payload["promotion_id"])["state"] == "RUNTIME_VALIDATED"
    server.close()
    journal.close()


def test_activation_ipc_recovers_after_journal_connection_is_closed_and_reopened(tmp_path: Path) -> None:
    journal_path = tmp_path / "journal.db"
    journal, payload, digest = _accepted_operation(journal_path)
    journal.transition(payload["promotion_id"], "ACTIVATION_REQUESTED", details={
        "expected_previous_release_id": "release-old",
        "candidate_release_id": "release-new",
    })
    journal.transition(payload["promotion_id"], "ACTIVATING")
    journal.close()

    # A new SQLite connection models a Supervisor process restart, not merely
    # another request handled by the original in-memory connection.
    reopened_journal = PromotionJournal(journal_path)
    backend = FakeBackend()
    backend.current = "release-new"
    server = UnixActivationServer(
        socket_path=tmp_path / "run" / "supervisor.sock",
        allowed_uids={__import__("os").getuid()},
        journal=reopened_journal,
        backend=backend,
    )
    server.bind()
    try:
        response = _send(server, _request(payload, digest))
        assert response["status"] == "active_confirmed"
        assert backend.current == "release-new"
        assert reopened_journal.operation(payload["promotion_id"])["state"] == "ACTIVE"
        assert reopened_journal.verify_event_chain()
    finally:
        server.close()
        reopened_journal.close()
