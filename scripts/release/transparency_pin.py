"""Durable, monotonic pin storage for authenticated transparency tree heads.

SQLite supplies cross-process writer serialization and transactional commits.
The containing directory must be private to the deployment service account;
this module rejects symlinked path components and symlink/non-regular DB files.
"""
from __future__ import annotations

import os
import re
import sqlite3
import stat
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Sequence

from scripts.release.canonical_json import canonicalize, sha256_hex
from scripts.release.transparency import (
    VerifiedTreeHead,
    verify_consistency_proof,
)

_SCHEMA_VERSION = 2
_APPLICATION_ID = 0x52565031  # "RVP1"
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_TREE_HEAD_DOMAIN = b"RAVA-TRANSPARENCY-TREE-HEAD-V1\x00"


class TransparencyPinError(ValueError):
    """The durable transparency pin is missing, unsafe, or non-monotonic."""


@dataclass(frozen=True)
class TransparencyPin:
    log_id: str
    log_key_sha256: str
    tree_size: int
    root_hash: str
    sth_timestamp_utc: str
    statement_sha256: str


class TransparencyPinStore:
    """SQLite-backed pin store; the database path must be absolute."""

    def __init__(
        self,
        database_path: str | os.PathLike[str],
        *,
        expected_log_id: str,
        expected_log_key_sha256: str,
    ):
        if os.name != "posix" or not hasattr(os, "geteuid"):
            raise TransparencyPinError(
                "durable transparency pin store requires POSIX ownership and permission semantics; Windows needs an ACL-aware adapter"
            )
        path = Path(database_path)
        if not path.is_absolute():
            raise TransparencyPinError("transparency pin database path must be absolute")
        if ".." in path.parts:
            raise TransparencyPinError("parent traversal is forbidden in the transparency pin path")
        if not isinstance(expected_log_id, str) or not expected_log_id or len(expected_log_id) > 128:
            raise TransparencyPinError("expected transparency log ID is invalid")
        if not isinstance(expected_log_key_sha256, str) or not _HEX64.fullmatch(expected_log_key_sha256):
            raise TransparencyPinError("out-of-band transparency log-key fingerprint is invalid")
        self.path = path
        self.expected_log_id = expected_log_id
        self.expected_log_key_sha256 = expected_log_key_sha256
        self._validate_path(allow_missing_file=True)
        self._initialize()

    def _validate_path(self, *, allow_missing_file: bool) -> None:
        # Check every existing component without resolving through symlinks.
        for component in reversed((self.path, *self.path.parents)):
            try:
                info = component.lstat()
            except FileNotFoundError:
                if component == self.path and allow_missing_file:
                    continue
                raise TransparencyPinError("transparency pin path component does not exist")
            except OSError as exc:
                raise TransparencyPinError("cannot inspect transparency pin path") from exc
            if stat.S_ISLNK(info.st_mode):
                raise TransparencyPinError("symlinks are forbidden in the transparency pin path")
            if component == self.path:
                if not stat.S_ISREG(info.st_mode):
                    raise TransparencyPinError("transparency pin database must be a regular file")
                if info.st_mode & 0o022:
                    raise TransparencyPinError("transparency pin database must not be group/world writable")
                if info.st_nlink != 1:
                    raise TransparencyPinError("transparency pin database must not have hard-link aliases")
                if hasattr(os, "geteuid") and info.st_uid != os.geteuid():
                    raise TransparencyPinError("transparency pin database must be owned by the service account")
            elif not stat.S_ISDIR(info.st_mode):
                raise TransparencyPinError("transparency pin parent components must be directories")
            elif component == self.path.parent:
                if info.st_mode & 0o077:
                    raise TransparencyPinError("transparency pin parent directory must be owner-only")
                if hasattr(os, "geteuid") and info.st_uid != os.geteuid():
                    raise TransparencyPinError("transparency pin parent directory must be owned by the service account")
            elif info.st_mode & 0o022:
                # A writable ancestor can let another local user rename the
                # otherwise-private pin directory and replace it. A root-owned
                # sticky directory (for example /tmp) prevents that operation.
                root_owned_sticky = (
                    bool(info.st_mode & stat.S_ISVTX)
                    and info.st_uid == 0
                )
                if not root_owned_sticky:
                    raise TransparencyPinError(
                        "transparency pin ancestor directory must not be group/world writable unless root-owned and sticky"
                    )

    def _connect(self) -> sqlite3.Connection:
        self._validate_path(allow_missing_file=True)
        try:
            connection = sqlite3.connect(self.path, timeout=10.0, isolation_level=None)
            connection.execute("PRAGMA busy_timeout=10000")
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("PRAGMA trusted_schema=OFF")
            return connection
        except (OSError, sqlite3.Error) as exc:
            raise TransparencyPinError("cannot open durable transparency pin database") from exc

    def _initialize(self) -> None:
        connection = self._connect()
        try:
            # Acquire the writer reservation before inspecting or initializing
            # schema state. Reissuing journal_mode=DELETE on every open attempts
            # a journal-mode write and can fail with SQLITE_BUSY while another
            # process holds run_if_current's transaction, despite busy_timeout.
            connection.execute("BEGIN IMMEDIATE")
            application_id = connection.execute("PRAGMA application_id").fetchone()[0]
            if application_id not in (0, _APPLICATION_ID):
                raise TransparencyPinError("database belongs to another application")
            if application_id == 0:
                existing_tables = connection.execute(
                    "SELECT name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'"
                ).fetchall()
                if existing_tables:
                    raise TransparencyPinError("refusing to initialize a non-empty foreign database")
            journal_mode = connection.execute("PRAGMA journal_mode").fetchone()[0]
            if journal_mode.lower() != "delete":
                raise TransparencyPinError("transparency pin database requires SQLite DELETE journal mode")
            application_id = connection.execute("PRAGMA application_id").fetchone()[0]
            if application_id not in (0, _APPLICATION_ID):
                raise TransparencyPinError("database belongs to another application")
            if application_id == 0:
                existing_tables = connection.execute(
                    "SELECT name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'"
                ).fetchall()
                if existing_tables:
                    raise TransparencyPinError("refusing to initialize a non-empty foreign database")
            connection.execute(
                "CREATE TABLE IF NOT EXISTS transparency_pin_meta "
                "(singleton INTEGER PRIMARY KEY CHECK(singleton=1), schema_version INTEGER NOT NULL)"
            )
            connection.execute(
                "CREATE TABLE IF NOT EXISTS transparency_pin "
                "(singleton INTEGER PRIMARY KEY CHECK(singleton=1), log_id TEXT NOT NULL, "
                "log_key_sha256 TEXT NOT NULL, tree_size INTEGER NOT NULL CHECK(tree_size > 0), root_hash TEXT NOT NULL, "
                "sth_timestamp_utc TEXT NOT NULL, statement_sha256 TEXT NOT NULL)"
            )
            meta = connection.execute(
                "SELECT schema_version FROM transparency_pin_meta WHERE singleton=1"
            ).fetchone()
            if meta is None:
                connection.execute(
                    "INSERT INTO transparency_pin_meta(singleton, schema_version) VALUES(1, ?)",
                    (_SCHEMA_VERSION,),
                )
            elif meta[0] != _SCHEMA_VERSION:
                raise TransparencyPinError("unsupported transparency pin database schema")
            connection.execute(f"PRAGMA application_id={_APPLICATION_ID}")
            connection.commit()
        except (sqlite3.Error, OSError) as exc:
            connection.rollback()
            raise TransparencyPinError("cannot initialize transparency pin database") from exc
        finally:
            connection.close()
        self._validate_path(allow_missing_file=False)
        try:
            os.chmod(self.path, 0o600)
        except OSError as exc:
            raise TransparencyPinError("cannot restrict transparency pin database permissions") from exc

    @staticmethod
    def _to_pin(row: tuple[object, ...] | None) -> TransparencyPin | None:
        if row is None:
            return None
        try:
            log_id, log_key_sha256, tree_size, root_hash, timestamp, statement_digest = row
            if (
                not isinstance(log_id, str)
                or not isinstance(log_key_sha256, str)
                or not _HEX64.fullmatch(log_key_sha256)
                or type(tree_size) is not int
                or tree_size < 1
                or not isinstance(root_hash, str)
                or not _HEX64.fullmatch(root_hash)
                or not isinstance(timestamp, str)
                or not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", timestamp)
                or not isinstance(statement_digest, str)
                or not _HEX64.fullmatch(statement_digest)
            ):
                raise ValueError
            datetime.fromisoformat(timestamp[:-1] + "+00:00")
            return TransparencyPin(log_id, log_key_sha256, tree_size, root_hash, timestamp, statement_digest)
        except (TypeError, ValueError) as exc:
            raise TransparencyPinError("stored transparency pin is malformed") from exc

    def read(self) -> TransparencyPin | None:
        connection = self._connect()
        try:
            row = connection.execute(
                "SELECT log_id, log_key_sha256, tree_size, root_hash, sth_timestamp_utc, statement_sha256 "
                "FROM transparency_pin WHERE singleton=1"
            ).fetchone()
            pin = self._to_pin(row)
            if pin is not None and (
                pin.log_id != self.expected_log_id
                or pin.log_key_sha256 != self.expected_log_key_sha256
            ):
                raise TransparencyPinError("stored transparency pin does not match the out-of-band log trust anchor")
            return pin
        except sqlite3.Error as exc:
            raise TransparencyPinError("cannot read durable transparency pin") from exc
        finally:
            connection.close()

    def bootstrap(self, tree_head: VerifiedTreeHead) -> TransparencyPin:
        """Install the first pin only; caller must provision the log key out of band."""
        self._validate_head(tree_head)
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT log_id, log_key_sha256, tree_size, root_hash, sth_timestamp_utc, statement_sha256 "
                "FROM transparency_pin WHERE singleton=1"
            ).fetchone()
            if row is not None:
                raise TransparencyPinError("transparency pin is already initialized")
            connection.execute(
                "INSERT INTO transparency_pin VALUES(1, ?, ?, ?, ?, ?, ?)",
                (tree_head.log_id, tree_head.log_key_sha256, tree_head.tree_size,
                 tree_head.root_hash.hex(), tree_head.sth_timestamp_utc, tree_head.statement_sha256),
            )
            connection.commit()
            return self._pin_from_head(tree_head)
        except (sqlite3.Error, OSError) as exc:
            connection.rollback()
            raise TransparencyPinError("cannot durably bootstrap transparency pin") from exc
        finally:
            connection.close()

    def advance(
        self,
        tree_head: VerifiedTreeHead,
        consistency_proof: Sequence[bytes],
    ) -> TransparencyPin:
        """Advance only to a non-regressing, consistency-proven signed tree head."""
        self._validate_head(tree_head)
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT log_id, log_key_sha256, tree_size, root_hash, sth_timestamp_utc, statement_sha256 "
                "FROM transparency_pin WHERE singleton=1"
            ).fetchone()
            current = self._to_pin(row)
            if current is None:
                raise TransparencyPinError("transparency pin must be bootstrapped out of band first")
            if current.log_id != self.expected_log_id:
                raise TransparencyPinError("stored transparency pin belongs to a different log")
            if tree_head.log_key_sha256 != current.log_key_sha256:
                raise TransparencyPinError("transparency log key changed without an authenticated rotation")
            if tree_head.tree_size < current.tree_size:
                raise TransparencyPinError("transparency tree size rollback detected")
            if tree_head.tree_size > current.tree_size and tree_head.sth_timestamp_utc < current.sth_timestamp_utc:
                raise TransparencyPinError("transparency tree-head timestamp rollback detected")
            if tree_head.tree_size == current.tree_size:
                if tree_head.root_hash.hex() != current.root_hash:
                    raise TransparencyPinError("transparency log equivocation at a pinned tree size")
                if not isinstance(consistency_proof, (tuple, list)) or len(consistency_proof) != 0:
                    raise TransparencyPinError("equal-size tree heads require an empty consistency proof")
                connection.commit()
                return current
            if not verify_consistency_proof(
                old_tree_size=current.tree_size,
                new_tree_size=tree_head.tree_size,
                old_root=bytes.fromhex(current.root_hash),
                new_root=tree_head.root_hash,
                proof=consistency_proof,
            ):
                raise TransparencyPinError("transparency tree-head consistency proof is invalid")
            connection.execute(
                "UPDATE transparency_pin SET log_id=?, log_key_sha256=?, tree_size=?, root_hash=?, "
                "sth_timestamp_utc=?, statement_sha256=? WHERE singleton=1",
                (tree_head.log_id, tree_head.log_key_sha256, tree_head.tree_size,
                 tree_head.root_hash.hex(), tree_head.sth_timestamp_utc, tree_head.statement_sha256),
            )
            connection.commit()
            return self._pin_from_head(tree_head)
        except (sqlite3.Error, OSError) as exc:
            connection.rollback()
            raise TransparencyPinError("cannot durably advance transparency pin") from exc
        finally:
            connection.close()

    def run_if_current(self, expected_pin: TransparencyPin, operation):
        """Run a short local gate while holding the cross-process pin write lock.

        The callback must not call back into this store. This prevents another
        process from advancing the pin between the current-pin check and the
        associated Journal operation. It is not a distributed transaction with
        the Journal; callers must keep the callback short and idempotent.
        """
        if not isinstance(expected_pin, TransparencyPin) or not callable(operation):
            raise TransparencyPinError("a known pin and callable operation are required")
        connection = self._connect()
        callback_active = False
        try:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT log_id, log_key_sha256, tree_size, root_hash, sth_timestamp_utc, statement_sha256 "
                "FROM transparency_pin WHERE singleton=1"
            ).fetchone()
            current = self._to_pin(row)
            if current != expected_pin:
                raise TransparencyPinError(
                    "transparency pin changed before the protected operation"
                )
            callback_active = True
            result = operation()
            callback_active = False
            connection.commit()
            return result
        except sqlite3.Error as exc:
            connection.rollback()
            if callback_active:
                raise
            raise TransparencyPinError(
                "cannot complete operation under the transparency pin lock"
            ) from exc
        except BaseException:
            connection.rollback()
            raise
        finally:
            connection.close()

    def _validate_head(self, tree_head: VerifiedTreeHead) -> None:
        if not isinstance(tree_head, VerifiedTreeHead):
            raise TransparencyPinError("tree head must be authenticated by verify_signed_tree_head")
        if tree_head.log_id != self.expected_log_id:
            raise TransparencyPinError("tree head belongs to a different transparency log")
        if tree_head.log_key_sha256 != self.expected_log_key_sha256:
            raise TransparencyPinError("tree-head log-key fingerprint does not match the out-of-band pin")
        if not isinstance(tree_head.log_key_sha256, str) or not _HEX64.fullmatch(tree_head.log_key_sha256):
            raise TransparencyPinError("authenticated tree head has an invalid log-key fingerprint")
        if type(tree_head.tree_size) is not int or tree_head.tree_size < 1:
            raise TransparencyPinError("authenticated tree head has an invalid tree size")
        if not isinstance(tree_head.root_hash, bytes) or len(tree_head.root_hash) != 32:
            raise TransparencyPinError("authenticated tree head has an invalid root hash")
        if not isinstance(tree_head.sth_timestamp_utc, str) or not re.fullmatch(
            r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", tree_head.sth_timestamp_utc
        ):
            raise TransparencyPinError("authenticated tree head has an invalid timestamp")
        try:
            datetime.fromisoformat(tree_head.sth_timestamp_utc[:-1] + "+00:00")
        except ValueError as exc:
            raise TransparencyPinError("authenticated tree head has an invalid timestamp") from exc
        if not isinstance(tree_head.statement_sha256, str) or not _HEX64.fullmatch(
            tree_head.statement_sha256
        ):
            raise TransparencyPinError("authenticated tree head has an invalid statement digest")
        document = {
            "schema": "rava.transparency-tree-head/v1",
            "log_id": tree_head.log_id,
            "tree_size": tree_head.tree_size,
            "root_hash": tree_head.root_hash.hex(),
            "sth_timestamp_utc": tree_head.sth_timestamp_utc,
        }
        expected_statement_digest = sha256_hex(_TREE_HEAD_DOMAIN + canonicalize(document))
        if tree_head.statement_sha256 != expected_statement_digest:
            raise TransparencyPinError("authenticated tree-head evidence was modified after verification")

    @staticmethod
    def _pin_from_head(tree_head: VerifiedTreeHead) -> TransparencyPin:
        return TransparencyPin(
            tree_head.log_id,
            tree_head.log_key_sha256,
            tree_head.tree_size,
            tree_head.root_hash.hex(),
            tree_head.sth_timestamp_utc,
            tree_head.statement_sha256,
        )
