"""Crash-aware, transactional local Promotion Journal v1."""
from __future__ import annotations

import json
import os
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from scripts.release.canonical_json import canonicalize, canonical_sha256, parse_json_bytes, sha256_hex
from scripts.release.promotion import validate_payload

TRANSITIONS = {
    "ACCEPTED": {"STAGING_CREATED", "REJECTED"},
    "STAGING_CREATED": {"ARTIFACTS_VERIFIED", "INSTALLATION_FAILED"},
    "ARTIFACTS_VERIFIED": {"FILES_INSTALLED", "INSTALLATION_FAILED"},
    "FILES_INSTALLED": {"RUNTIME_VALIDATED", "INSTALLATION_FAILED"},
    "RUNTIME_VALIDATED": {"ACTIVATION_REQUESTED", "ACTIVATION_FAILED"},
    "ACTIVATION_REQUESTED": {"ACTIVATING", "ACTIVATION_FAILED"},
    "ACTIVATING": {"ACTIVE", "ACTIVATION_FAILED", "RECOVERY_REQUIRED"},
    "ACTIVATION_FAILED": {"ROLLBACK_COMPLETED", "RECOVERY_REQUIRED"},
    "INSTALLATION_FAILED": {"RECOVERY_REQUIRED"},
    "RECOVERY_REQUIRED": {"RECOVERY_COMPLETED"},
    "REJECTED": set(),
    "ACTIVE": set(),
    "ROLLBACK_COMPLETED": set(),
    "RECOVERY_COMPLETED": set(),
}


class PromotionConflict(ValueError):
    """A promotion ID, sequence or chain link conflicts with journal state."""


class PromotionJournal:
    def __init__(self, path: Path):
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if os.name == "posix":
            os.chmod(path.parent, 0o700)
        self.connection = sqlite3.connect(path, timeout=30, isolation_level=None)
        self.connection.row_factory = sqlite3.Row
        self.connection.execute("PRAGMA foreign_keys=ON")
        self.connection.execute("PRAGMA busy_timeout=30000")
        self.connection.execute("PRAGMA journal_mode=WAL")
        self.connection.execute("PRAGMA synchronous=FULL")
        self._initialize()
        try:
            os.chmod(path, 0o600)
        except OSError:
            self.close()
            raise

    def close(self) -> None:
        self.connection.close()

    def __enter__(self) -> "PromotionJournal":
        return self

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> None:
        self.close()

    def _initialize(self) -> None:
        self.connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS promotion_operations (
                promotion_id TEXT PRIMARY KEY,
                envelope_digest TEXT NOT NULL UNIQUE,
                sequence INTEGER NOT NULL CHECK(sequence > 0),
                target_key TEXT NOT NULL,
                release_id TEXT NOT NULL,
                state TEXT NOT NULL,
                created_at_utc TEXT NOT NULL,
                updated_at_utc TEXT NOT NULL,
                failure_code TEXT
            );
            CREATE TABLE IF NOT EXISTS promotion_events (
                event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                promotion_id TEXT NOT NULL,
                event_type TEXT NOT NULL,
                recorded_at_utc TEXT NOT NULL,
                event_payload BLOB NOT NULL,
                previous_event_digest TEXT,
                event_digest TEXT NOT NULL UNIQUE,
                FOREIGN KEY (promotion_id) REFERENCES promotion_operations(promotion_id)
            );
            CREATE TABLE IF NOT EXISTS promotion_heads (
                target_key TEXT PRIMARY KEY,
                last_sequence INTEGER NOT NULL CHECK(last_sequence > 0),
                last_envelope_digest TEXT NOT NULL,
                active_release_id TEXT,
                updated_at_utc TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS activation_nonces (
                nonce TEXT PRIMARY KEY,
                promotion_id TEXT NOT NULL,
                envelope_digest TEXT NOT NULL,
                claimed_at_utc TEXT NOT NULL,
                FOREIGN KEY (promotion_id) REFERENCES promotion_operations(promotion_id)
            );
            CREATE TRIGGER IF NOT EXISTS activation_nonces_no_update
            BEFORE UPDATE ON activation_nonces BEGIN
                SELECT RAISE(ABORT, 'activation nonces are append-only');
            END;
            CREATE TRIGGER IF NOT EXISTS activation_nonces_no_delete
            BEFORE DELETE ON activation_nonces BEGIN
                SELECT RAISE(ABORT, 'activation nonces are append-only');
            END;
            CREATE TRIGGER IF NOT EXISTS promotion_events_no_update
            BEFORE UPDATE ON promotion_events BEGIN
                SELECT RAISE(ABORT, 'promotion events are append-only');
            END;
            CREATE TRIGGER IF NOT EXISTS promotion_events_no_delete
            BEFORE DELETE ON promotion_events BEGIN
                SELECT RAISE(ABORT, 'promotion events are append-only');
            END;
            """
        )

    @staticmethod
    def _now() -> str:
        return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")

    @staticmethod
    def target_key(payload: dict[str, Any]) -> str:
        """Return the stable journal partition key for a promotion target."""
        return canonical_sha256({
            "repository_id": payload["repository"]["repository_id"],
            "target": payload["target"],
        })

    # Backward-compatible alias for existing internal callers and tests.
    _target_key = target_key

    def _append_event(
        self,
        promotion_id: str,
        event_type: str,
        details: dict[str, Any] | None = None,
    ) -> str:
        previous = self.connection.execute(
            "SELECT event_digest FROM promotion_events ORDER BY event_id DESC LIMIT 1"
        ).fetchone()
        previous_digest = previous["event_digest"] if previous else None
        recorded_at = self._now()
        payload = {
            "promotion_id": promotion_id,
            "event_type": event_type,
            "recorded_at_utc": recorded_at,
            "details": details or {},
            "previous_event_digest": previous_digest,
        }
        encoded = canonicalize(payload)
        digest = canonical_sha256(payload)
        self.connection.execute(
            """INSERT INTO promotion_events
               (promotion_id, event_type, recorded_at_utc, event_payload,
                previous_event_digest, event_digest)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (promotion_id, event_type, recorded_at, encoded, previous_digest, digest),
        )
        return digest

    def accept(self, payload: dict[str, Any], envelope_digest: str) -> str:
        validate_payload(payload)
        if len(envelope_digest) != 64 or any(ch not in "0123456789abcdef" for ch in envelope_digest):
            raise ValueError("envelope_digest must be a lowercase SHA-256 digest")
        promotion_id = payload["promotion_id"]
        sequence = payload["sequence"]
        release_id = payload["release_id"]
        target_key = self.target_key(payload)
        now = self._now()
        db = self.connection
        db.execute("BEGIN IMMEDIATE")
        try:
            existing = db.execute(
                "SELECT envelope_digest FROM promotion_operations WHERE promotion_id=?",
                (promotion_id,),
            ).fetchone()
            if existing is not None:
                if existing["envelope_digest"] == envelope_digest:
                    db.execute("COMMIT")
                    return "idempotent"
                raise PromotionConflict("promotion_id already exists with a different envelope digest")
            duplicate = db.execute(
                "SELECT promotion_id FROM promotion_operations WHERE envelope_digest=?",
                (envelope_digest,),
            ).fetchone()
            if duplicate is not None:
                raise PromotionConflict("envelope digest already belongs to another promotion")
            head = db.execute(
                "SELECT last_sequence, last_envelope_digest FROM promotion_heads WHERE target_key=?",
                (target_key,),
            ).fetchone()
            if head is None:
                if sequence != 1 or payload["previous_envelope_sha256"] is not None:
                    raise PromotionConflict("first promotion must use sequence 1 and a null previous digest")
            else:
                if sequence <= head["last_sequence"]:
                    raise PromotionConflict("promotion sequence is a replay or rollback")
                if sequence != head["last_sequence"] + 1:
                    raise PromotionConflict("promotion sequence gap is forbidden")
                if payload["previous_envelope_sha256"] != head["last_envelope_digest"]:
                    raise PromotionConflict("previous envelope digest does not match journal head")
                previous_operation = db.execute(
                    "SELECT state FROM promotion_operations WHERE target_key=? AND sequence=?",
                    (target_key, head["last_sequence"]),
                ).fetchone()
                if previous_operation is None or previous_operation["state"] not in {"ACTIVE", "ROLLBACK_COMPLETED"}:
                    raise PromotionConflict("previous promotion must be completed before accepting its successor")
            db.execute(
                """INSERT INTO promotion_operations
                   (promotion_id, envelope_digest, sequence, target_key, release_id,
                    state, created_at_utc, updated_at_utc)
                   VALUES (?, ?, ?, ?, ?, 'ACCEPTED', ?, ?)""",
                (promotion_id, envelope_digest, sequence, target_key, release_id, now, now),
            )
            self._append_event(promotion_id, "PROMOTION_ACCEPTED", {
                "envelope_digest": envelope_digest,
                "sequence": sequence,
                "release_id": release_id,
                "target_key": target_key,
            })
            db.execute(
                """INSERT INTO promotion_heads
                   (target_key, last_sequence, last_envelope_digest, active_release_id, updated_at_utc)
                   VALUES (?, ?, ?, NULL, ?)
                   ON CONFLICT(target_key) DO UPDATE SET
                     last_sequence=excluded.last_sequence,
                     last_envelope_digest=excluded.last_envelope_digest,
                     updated_at_utc=excluded.updated_at_utc""",
                (target_key, sequence, envelope_digest, now),
            )
            db.execute("COMMIT")
            return "accepted"
        except Exception:
            db.execute("ROLLBACK")
            raise

    def transition(
        self,
        promotion_id: str,
        new_state: str,
        *,
        failure_code: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        if new_state not in TRANSITIONS:
            raise ValueError("unknown Promotion Journal state")
        db = self.connection
        db.execute("BEGIN IMMEDIATE")
        try:
            row = db.execute(
                "SELECT state, target_key, release_id FROM promotion_operations WHERE promotion_id=?",
                (promotion_id,),
            ).fetchone()
            if row is None:
                raise ValueError("promotion operation does not exist")
            if new_state not in TRANSITIONS[row["state"]]:
                raise PromotionConflict(f"invalid promotion state transition: {row['state']} -> {new_state}")
            now = self._now()
            db.execute(
                """UPDATE promotion_operations
                   SET state=?, updated_at_utc=?, failure_code=?
                   WHERE promotion_id=?""",
                (new_state, now, failure_code, promotion_id),
            )
            event_details = dict(details or {})
            if failure_code is not None:
                event_details["failure_code"] = failure_code
            self._append_event(promotion_id, new_state, event_details)
            if new_state == "ACTIVE":
                db.execute(
                    "UPDATE promotion_heads SET active_release_id=?, updated_at_utc=? WHERE target_key=?",
                    (row["release_id"], now, row["target_key"]),
                )
            db.execute("COMMIT")
        except Exception:
            db.execute("ROLLBACK")
            raise

    def claim_activation_nonce(self, nonce: str, promotion_id: str, envelope_digest: str) -> bool:
        """Return True for a new nonce, False for an exact replay; reject nonce rebinding."""
        try:
            parsed_nonce = uuid.UUID(nonce)
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("activation nonce must be a UUIDv4") from exc
        if parsed_nonce.version != 4 or str(parsed_nonce) != nonce:
            raise ValueError("activation nonce must be a canonical lowercase UUIDv4")
        if not isinstance(envelope_digest, str) or len(envelope_digest) != 64 or any(
            character not in "0123456789abcdef" for character in envelope_digest
        ):
            raise ValueError("activation envelope digest must be lowercase SHA-256")
        db = self.connection
        db.execute("BEGIN IMMEDIATE")
        try:
            existing = db.execute(
                "SELECT promotion_id, envelope_digest FROM activation_nonces WHERE nonce=?",
                (nonce,),
            ).fetchone()
            if existing is not None:
                if existing["promotion_id"] == promotion_id and existing["envelope_digest"] == envelope_digest:
                    db.execute("COMMIT")
                    return False
                raise PromotionConflict("activation nonce was already bound to another request")
            if db.execute(
                "SELECT 1 FROM promotion_operations WHERE promotion_id=? AND envelope_digest=?",
                (promotion_id, envelope_digest),
            ).fetchone() is None:
                raise ValueError("activation nonce does not reference an accepted promotion")
            db.execute(
                "INSERT INTO activation_nonces (nonce, promotion_id, envelope_digest, claimed_at_utc) VALUES (?, ?, ?, ?)",
                (nonce, promotion_id, envelope_digest, self._now()),
            )
            self._append_event(promotion_id, "ACTIVATION_NONCE_CLAIMED", {
                "nonce_sha256": sha256_hex(nonce.encode("ascii")),
                "envelope_digest": envelope_digest,
            })
            db.execute("COMMIT")
            return True
        except Exception:
            db.execute("ROLLBACK")
            raise

    def operation(self, promotion_id: str) -> dict[str, Any] | None:
        row = self.connection.execute(
            "SELECT * FROM promotion_operations WHERE promotion_id=?", (promotion_id,)
        ).fetchone()
        return dict(row) if row is not None else None

    def head(self, target_key: str) -> dict[str, Any] | None:
        row = self.connection.execute(
            "SELECT * FROM promotion_heads WHERE target_key=?", (target_key,)
        ).fetchone()
        return dict(row) if row is not None else None

    def operation_at(self, target_key: str, sequence: int) -> dict[str, Any] | None:
        """Find the durable operation occupying one target-chain sequence."""
        row = self.connection.execute(
            "SELECT * FROM promotion_operations WHERE target_key=? AND sequence=?",
            (target_key, sequence),
        ).fetchone()
        return dict(row) if row is not None else None

    def event_digest_for(self, promotion_id: str, event_type: str) -> str | None:
        row = self.connection.execute(
            """SELECT event_digest FROM promotion_events
               WHERE promotion_id=? AND event_type=? ORDER BY event_id DESC LIMIT 1""",
            (promotion_id, event_type),
        ).fetchone()
        return row["event_digest"] if row is not None else None

    def event_history(self, promotion_id: str) -> list[dict[str, Any]]:
        rows = self.connection.execute(
            "SELECT event_type, event_payload, event_digest FROM promotion_events WHERE promotion_id=? ORDER BY event_id",
            (promotion_id,),
        ).fetchall()
        history: list[dict[str, Any]] = []
        for row in rows:
            payload = json.loads(bytes(row["event_payload"]).decode("utf-8"))
            history.append({"event_type": row["event_type"], "payload": payload, "event_digest": row["event_digest"]})
        return history

    def last_event_digest_for_target(self, target_key: str) -> str | None:
        row = self.connection.execute(
            """SELECT e.event_digest
               FROM promotion_events AS e
               JOIN promotion_operations AS o ON o.promotion_id=e.promotion_id
               WHERE o.target_key=?
               ORDER BY e.event_id DESC LIMIT 1""",
            (target_key,),
        ).fetchone()
        return row["event_digest"] if row is not None else None

    def verify_event_chain(self) -> bool:
        """Verify the hash chain and every mutable SQLite projection it authenticates."""
        previous: str | None = None
        accepted: dict[str, dict[str, Any]] = {}
        projected_states: dict[str, str] = {}
        activation_requests: dict[str, list[dict[str, Any]]] = {}
        rows = self.connection.execute(
            """SELECT promotion_id, event_type, recorded_at_utc, event_payload,
                      previous_event_digest, event_digest
               FROM promotion_events ORDER BY event_id"""
        ).fetchall()
        for row in rows:
            if row["previous_event_digest"] != previous:
                return False
            try:
                raw = bytes(row["event_payload"])
                payload = parse_json_bytes(raw)
            except (TypeError, ValueError, UnicodeDecodeError):
                return False
            if not isinstance(payload, dict) or set(payload) != {
                "promotion_id", "event_type", "recorded_at_utc",
                "details", "previous_event_digest",
            }:
                return False
            if (
                payload["promotion_id"] != row["promotion_id"]
                or payload["event_type"] != row["event_type"]
                or payload["recorded_at_utc"] != row["recorded_at_utc"]
                or not isinstance(payload["promotion_id"], str)
                or not isinstance(payload["event_type"], str)
                or not isinstance(payload["recorded_at_utc"], str)
                or not isinstance(payload["details"], dict)
                or payload["previous_event_digest"] != previous
            ):
                return False
            if canonicalize(payload) != raw:
                return False
            digest = row["event_digest"]
            if not isinstance(digest, str) or canonical_sha256(payload) != digest:
                return False

            promotion_id = payload["promotion_id"]
            event_type = payload["event_type"]
            details = payload["details"]
            if event_type == "PROMOTION_ACCEPTED":
                if promotion_id in accepted or set(details) != {
                    "envelope_digest", "sequence", "release_id", "target_key",
                }:
                    return False
                accepted[promotion_id] = details
                projected_states[promotion_id] = "ACCEPTED"
            elif event_type in TRANSITIONS:
                current_state = projected_states.get(promotion_id)
                if current_state is None or event_type not in TRANSITIONS[current_state]:
                    return False
                projected_states[promotion_id] = event_type
                if event_type == "ACTIVATION_REQUESTED":
                    activation_requests.setdefault(promotion_id, []).append(details)
            elif event_type == "ACTIVATION_NONCE_CLAIMED":
                if promotion_id not in projected_states:
                    return False
            else:
                return False
            previous = digest

        operations = self.connection.execute(
            """SELECT promotion_id, envelope_digest, sequence, target_key,
                      release_id, state
               FROM promotion_operations ORDER BY target_key, sequence"""
        ).fetchall()
        if len(operations) != len(accepted) or set(projected_states) != set(accepted):
            return False

        operations_by_target: dict[str, list[sqlite3.Row]] = {}
        for operation in operations:
            promotion_id = operation["promotion_id"]
            event_details = accepted.get(promotion_id)
            if event_details is None:
                return False
            if (
                event_details["envelope_digest"] != operation["envelope_digest"]
                or event_details["sequence"] != operation["sequence"]
                or event_details["release_id"] != operation["release_id"]
                or event_details["target_key"] != operation["target_key"]
                or projected_states.get(promotion_id) != operation["state"]
            ):
                return False
            operations_by_target.setdefault(operation["target_key"], []).append(operation)

        heads = self.connection.execute(
            """SELECT target_key, last_sequence, last_envelope_digest, active_release_id
               FROM promotion_heads"""
        ).fetchall()
        if len(heads) != len(operations_by_target):
            return False
        heads_by_target = {head["target_key"]: head for head in heads}
        if len(heads_by_target) != len(heads):
            return False
        for target_key, target_operations in operations_by_target.items():
            head = heads_by_target.get(target_key)
            if head is None:
                return False
            latest = max(target_operations, key=lambda item: item["sequence"])
            if (
                head["last_sequence"] != latest["sequence"]
                or head["last_envelope_digest"] != latest["envelope_digest"]
            ):
                return False
            expected_active_release: str | None = None
            for operation in sorted(target_operations, key=lambda item: item["sequence"]):
                state = projected_states[operation["promotion_id"]]
                if state == "ACTIVE":
                    expected_active_release = operation["release_id"]
                elif state == "ROLLBACK_COMPLETED":
                    requests = activation_requests.get(operation["promotion_id"], [])
                    if len(requests) != 1:
                        return False
                    previous_release = requests[0].get("expected_previous_release_id")
                    if not isinstance(previous_release, str) or not previous_release:
                        return False
                    expected_active_release = previous_release
            if head["active_release_id"] != expected_active_release:
                return False
        return True
