"""Authenticated local Unix-domain activation protocol for the Linux Supervisor."""
from __future__ import annotations

import errno
import os
import re
import socket
import stat
import struct
import uuid
from pathlib import Path
from threading import Event
from typing import Any

from scripts.release.canonical_json import canonicalize, parse_json_bytes
from scripts.release.journal import PromotionConflict, PromotionJournal
from scripts.release.recovery import RecoveryRequired, reconcile_failed_activation, reconcile_interrupted_activation
from scripts.release.supervisor import ActivationBackend, activate_runtime

SCHEMA = "rava.activation-request/v1"
MAX_REQUEST_BYTES = 16_384
HEX64 = re.compile(r"^[0-9a-f]{64}$")
SAFE_RELEASE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


def validate_activation_request(value: Any) -> dict[str, Any]:
    expected = {
        "schema", "promotion_id", "envelope_digest", "release_id",
        "expected_previous_release_id", "nonce",
    }
    if not isinstance(value, dict) or set(value) != expected:
        raise ValueError("activation request has missing or unknown fields")
    if value["schema"] != SCHEMA:
        raise ValueError("unsupported activation request schema")
    for field in ("promotion_id", "nonce"):
        try:
            parsed = uuid.UUID(value[field])
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError(f"{field} must be a UUIDv4") from exc
        if parsed.version != 4 or str(parsed) != value[field]:
            raise ValueError(f"{field} must be a canonical lowercase UUIDv4")
    if not isinstance(value["envelope_digest"], str) or not HEX64.fullmatch(value["envelope_digest"]):
        raise ValueError("activation envelope digest is invalid")
    if not isinstance(value["release_id"], str) or not SAFE_RELEASE_ID.fullmatch(value["release_id"]):
        raise ValueError("activation release ID is invalid")
    previous = value["expected_previous_release_id"]
    if previous is not None and (not isinstance(previous, str) or not SAFE_RELEASE_ID.fullmatch(previous)):
        raise ValueError("expected previous release ID is invalid")
    return value


class UnixActivationServer:
    """Single-request-at-a-time server; peer UID/GID is checked before JSON is parsed."""

    def __init__(
        self,
        *,
        socket_path: Path,
        allowed_uids: set[int],
        journal: PromotionJournal,
        backend: ActivationBackend,
        socket_gid: int | None = None,
        drain_timeout_seconds: int = 60,
    ):
        if not allowed_uids or any(type(uid) is not int or uid < 0 for uid in allowed_uids):
            raise ValueError("at least one valid Installer UID must be configured")
        if socket_gid is not None and (type(socket_gid) is not int or socket_gid < 0):
            raise ValueError("socket group ID must be a non-negative integer or null")
        if type(drain_timeout_seconds) is not int or not 1 <= drain_timeout_seconds <= 600:
            raise ValueError("drain timeout must be between 1 and 600 seconds")
        if not hasattr(socket, "SO_PEERCRED"):
            raise RuntimeError("Linux SO_PEERCRED is required for Supervisor IPC")
        self.socket_path = socket_path
        self.allowed_uids = allowed_uids
        self.journal = journal
        self.backend = backend
        self.socket_gid = socket_gid
        self.drain_timeout_seconds = drain_timeout_seconds
        self.listener: socket.socket | None = None

    def bind(self) -> None:
        self.socket_path.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
        if self.socket_path.parent.is_symlink():
            raise ValueError("Supervisor socket directory must not be a symlink")
        # The Supervisor runs as root; never expose a socket beneath an
        # Installer-owned directory where the parent could be replaced.
        os.chown(
            self.socket_path.parent,
            0,
            self.socket_gid if self.socket_gid is not None else -1,
        )
        os.chmod(self.socket_path.parent, 0o750)
        if self.socket_path.is_symlink():
            raise ValueError("Supervisor socket path must not be a symlink")
        if self.socket_path.exists():
            if not stat.S_ISSOCK(self.socket_path.lstat().st_mode):
                raise ValueError("Supervisor socket path is occupied by a non-socket")
            probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                probe.settimeout(0.2)
                probe.connect(str(self.socket_path))
            except OSError as exc:
                if exc.errno not in {errno.ECONNREFUSED, errno.ENOENT}:
                    raise RuntimeError("cannot safely determine whether the existing Supervisor socket is stale") from exc
                self.socket_path.unlink()
            else:
                raise RuntimeError("Supervisor socket is already accepting connections")
            finally:
                probe.close()
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(str(self.socket_path))
        os.chmod(self.socket_path, 0o660)
        if self.socket_gid is not None:
            os.chown(self.socket_path, -1, self.socket_gid)
        listener.listen(8)
        listener.settimeout(1.0)
        self.listener = listener

    def close(self) -> None:
        if self.listener is not None:
            self.listener.close()
            self.listener = None
        try:
            if stat.S_ISSOCK(self.socket_path.lstat().st_mode):
                self.socket_path.unlink()
        except FileNotFoundError:
            pass

    def __enter__(self) -> "UnixActivationServer":
        self.bind()
        return self

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> None:
        self.close()

    @staticmethod
    def _peer_credentials(connection: socket.socket) -> tuple[int, int, int]:
        raw = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        return struct.unpack("3i", raw)

    @staticmethod
    def _read_request(connection: socket.socket) -> dict[str, Any]:
        connection.settimeout(5.0)
        data = bytearray()
        while b"\n" not in data:
            chunk = connection.recv(4096)
            if not chunk:
                break
            data.extend(chunk)
            if len(data) > MAX_REQUEST_BYTES:
                raise ValueError("activation request exceeds size limit")
        if len(data) > MAX_REQUEST_BYTES or b"\n" not in data:
            raise ValueError("activation request must be one bounded newline-terminated JSON document")
        line, remainder = bytes(data).split(b"\n", 1)
        if remainder.strip():
            raise ValueError("multiple activation requests per connection are forbidden")
        return validate_activation_request(parse_json_bytes(line, max_bytes=MAX_REQUEST_BYTES))

    def _check_recovery_expectation(self, promotion_id: str, requested_previous: str | None) -> None:
        requests = [
            event["payload"].get("details", {})
            for event in self.journal.event_history(promotion_id)
            if event["event_type"] == "ACTIVATION_REQUESTED"
        ]
        if len(requests) != 1 or requests[0].get("expected_previous_release_id") != requested_previous:
            raise ValueError("activation recovery request does not match journaled previous-release expectation")

    def _handle(self, request: dict[str, Any]) -> dict[str, Any]:
        if not self.journal.verify_event_chain():
            return {"status": "recovery_required", "error_code": "JOURNAL_CHAIN_INVALID"}
        promotion_id = request["promotion_id"]
        operation = self.journal.operation(promotion_id)
        if operation is None:
            raise ValueError("promotion is not present in the accepted journal")
        if operation["envelope_digest"] != request["envelope_digest"]:
            raise ValueError("activation envelope digest does not match journal")
        if operation["release_id"] != request["release_id"]:
            raise ValueError("activation release ID does not match journal")

        state = operation["state"]
        # Do not append nonce events after a terminal state: the terminal event
        # is part of the externally signed anti-rollback checkpoint.
        if state == "ACTIVE":
            observed = self.backend.current_release_id()
            if observed != operation["release_id"]:
                return {"status": "recovery_required", "promotion_id": promotion_id, "error_code": "ACTIVE_POINTER_MISMATCH"}
            try:
                health = self.backend.health_check(operation["release_id"])
            except Exception:
                health = None
            if not isinstance(health, dict) or health.get("healthy") is not True or health.get("release_id") != operation["release_id"]:
                return {"status": "recovery_required", "promotion_id": promotion_id, "error_code": "ACTIVE_HEALTH_UNCONFIRMED"}
            return {"status": "already_active", "promotion_id": promotion_id, "release_id": operation["release_id"]}
        if state == "ROLLBACK_COMPLETED":
            return {"status": "rolled_back", "promotion_id": promotion_id}
        if state == "RECOVERY_REQUIRED":
            return {"status": "recovery_required", "promotion_id": promotion_id}

        # Validate all state-specific request bindings before mutating the
        # append-only nonce journal. A rejected request must have no side effects.
        if state in {"ACTIVATION_REQUESTED", "ACTIVATING", "ACTIVATION_FAILED"}:
            self._check_recovery_expectation(promotion_id, request["expected_previous_release_id"])
        elif state == "RUNTIME_VALIDATED":
            if self.backend.current_release_id() != request["expected_previous_release_id"]:
                raise ValueError("active release changed since the activation request was prepared")
        else:
            raise ValueError(f"promotion is not ready for activation: {state}")

        self.journal.claim_activation_nonce(
            request["nonce"], promotion_id, request["envelope_digest"]
        )
        if state == "ACTIVATION_REQUESTED":
            self.journal.transition(promotion_id, "ACTIVATING", details={"recovered_request": True})
            try:
                outcome = reconcile_interrupted_activation(self.journal, promotion_id, self.backend)
            except RecoveryRequired:
                return {"status": "recovery_required", "promotion_id": promotion_id}
            return {"status": outcome, "promotion_id": promotion_id}
        if state == "ACTIVATING":
            try:
                outcome = reconcile_interrupted_activation(self.journal, promotion_id, self.backend)
            except RecoveryRequired:
                return {"status": "recovery_required", "promotion_id": promotion_id}
            return {"status": outcome, "promotion_id": promotion_id}
        if state == "ACTIVATION_FAILED":
            try:
                outcome = reconcile_failed_activation(self.journal, promotion_id, self.backend)
            except RecoveryRequired:
                return {"status": "recovery_required", "promotion_id": promotion_id}
            return {"status": outcome, "promotion_id": promotion_id}
        result = activate_runtime(
            self.journal,
            promotion_id,
            self.backend,
            expected_previous_release_id=request["expected_previous_release_id"],
            drain_timeout_seconds=self.drain_timeout_seconds,
        )
        if result.success:
            return {"status": "active", "promotion_id": promotion_id, "release_id": result.active_release_id}
        if result.rolled_back:
            return {"status": "rolled_back", "promotion_id": promotion_id, "release_id": result.active_release_id}
        return {"status": "recovery_required", "promotion_id": promotion_id}

    def serve_once(self) -> bool:
        if self.listener is None:
            raise RuntimeError("Supervisor socket is not bound")
        try:
            connection, _ = self.listener.accept()
        except socket.timeout:
            return False
        with connection:
            try:
                _, uid, gid = self._peer_credentials(connection)
                if uid not in self.allowed_uids:
                    raise PermissionError("peer UID is not authorized")
                request = self._read_request(connection)
                response = self._handle(request)
            except PermissionError:
                response = {"status": "rejected", "error_code": "UNAUTHORIZED_PEER"}
            except (ValueError, PromotionConflict, RecoveryRequired, OSError):
                response = {"status": "rejected", "error_code": "INVALID_OR_UNSAFE_ACTIVATION"}
            except Exception:
                response = {"status": "recovery_required", "error_code": "SUPERVISOR_INTERNAL_ERROR"}
            encoded = canonicalize(response) + b"\n"
            try:
                connection.sendall(encoded)
            except OSError:
                # A disconnected peer can reconnect; the journal remains authoritative.
                pass
        return True

    def serve_forever(self, stop_event: Event) -> None:
        if self.listener is None:
            self.bind()
        while not stop_event.is_set():
            self.serve_once()
