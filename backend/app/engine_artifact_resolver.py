"""Read-only resolver for raw Git objects in one configured local bare mirror."""
from __future__ import annotations

import os
import re
import selectors
import shutil
import stat
import subprocess
import time
from pathlib import Path
from typing import Any

SPEC_ROOT = Path(__file__).resolve().parents[2] / "strategy-spec"
if str(SPEC_ROOT) not in os.sys.path:
    os.sys.path.insert(0, str(SPEC_ROOT))

from git_object_verification import (
    parse_git_commit_tree_oid,
    parse_git_tree_entries,
    verify_git_commit_tree,
)
from reproducibility_verification import EngineArtifactEvidence


_COMMIT_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
_MAX_OBJECTS = 100_000
_MAX_TOTAL_BYTES = 128 * 1024 * 1024
_MAX_REPOSITORY_ENTRIES = 200_000
_COMMAND_TIMEOUT_SECONDS = 20


class EngineArtifactResolverError(ValueError):
    """Raised when the configured local Git object store cannot be trusted or read."""


class LocalBareGitArtifactResolver:
    """Resolve a commit from a configured bare repository without checkout or execution.

    The repository path and identity are operator-supplied configuration, never
    manifest fields. The manifest contributes only a strictly validated commit OID.
    Only the requested commit and its reachable tree/blob closure are read
    through Git's object plumbing. Every returned raw object is independently
    hash-verified before evidence is returned.
    """

    def __init__(
        self,
        bare_repository: str | os.PathLike[str],
        *,
        repository_identity: str,
        git_executable: str | os.PathLike[str] | None = None,
    ) -> None:
        if not isinstance(bare_repository, (str, os.PathLike)):
            raise TypeError("bare_repository must be a filesystem path")
        path = os.fspath(bare_repository)
        if not isinstance(path, str) or not path or "\x00" in path:
            raise ValueError("bare_repository must be a non-empty path")
        if not isinstance(repository_identity, str) or not repository_identity.strip():
            raise ValueError("repository_identity must be a non-empty trusted identifier")
        executable = os.fspath(git_executable) if git_executable is not None else shutil.which("git")
        if not isinstance(executable, str) or not executable:
            raise EngineArtifactResolverError("trusted Git executable is unavailable")
        self._repository_path = Path(path)
        self._repository_identity = repository_identity
        self._git_executable = executable

    def _validate_repository_layout(self) -> None:
        root = self._repository_path
        if root.is_symlink() or not root.is_dir():
            raise EngineArtifactResolverError("configured bare repository must be a real directory")
        objects = root / "objects"
        head_file = root / "HEAD"
        config_file = root / "config"
        if head_file.is_symlink() or not head_file.is_file():
            raise EngineArtifactResolverError("configured repository has an unsafe or missing HEAD file")
        if config_file.is_symlink():
            raise EngineArtifactResolverError("symlinked Git configuration is unsupported")
        if objects.is_symlink() or not objects.is_dir():
            raise EngineArtifactResolverError("configured repository is not a safe bare Git object store")
        for forbidden in (
            objects / "info" / "alternates",
            objects / "info" / "http-alternates",
            root / "shallow",
            root / "info" / "grafts",
        ):
            if os.path.lexists(forbidden):
                raise EngineArtifactResolverError("alternates, shallow repositories, and grafts are unsupported")
        replace_refs = root / "refs" / "replace"
        if os.path.lexists(replace_refs):
            raise EngineArtifactResolverError("Git replacement refs are unsupported")

        # Inspect only Git metadata and pack storage globally. Loose-object
        # prefixes are checked individually immediately before each requested
        # OID is read, so unrelated historical objects are not enumerated.
        visited = 0
        for protected in (objects / "info", objects / "pack"):
            if not os.path.lexists(protected):
                continue
            if protected.is_symlink() or not protected.is_dir():
                raise EngineArtifactResolverError("Git object metadata directories must be real directories")
            for candidate in protected.iterdir():
                visited += 1
                if visited > _MAX_REPOSITORY_ENTRIES:
                    raise EngineArtifactResolverError("Git object metadata exceeds entry limits")
                if candidate.is_symlink():
                    raise EngineArtifactResolverError("symlinks inside Git object metadata are unsupported")
                if not candidate.is_file():
                    raise EngineArtifactResolverError("unsafe entry in Git object metadata directory")
                if candidate.name.endswith(".promisor"):
                    raise EngineArtifactResolverError("partial/promisor Git object stores are unsupported")

    def _validate_loose_object_path(self, oid: str) -> None:
        objects = self._repository_path / "objects"
        prefix = objects / oid[:2]
        if prefix.is_symlink():
            raise EngineArtifactResolverError("symlinked loose Git object directory is unsupported")
        if os.path.lexists(prefix) and not prefix.is_dir():
            raise EngineArtifactResolverError("loose Git object prefix is not a directory")
        loose_object = prefix / oid[2:]
        if loose_object.is_symlink():
            raise EngineArtifactResolverError("symlinked loose Git object is unsupported")
        if os.path.lexists(loose_object) and not loose_object.is_file():
            raise EngineArtifactResolverError("loose Git object path is not a regular file")

    def _read_git_batch_objects(
        self, *, source_commit: str, oid_length: int, object_format: str
    ) -> dict[str, tuple[str, bytes]]:
        """Read only the requested commit's reachable tree/blob closure.

        A single interactive cat-file process avoids per-object process startup.
        Every response is bounded and then independently hash-verified by the
        raw-object verifier. Parent commits and unrelated/unreachable objects
        are deliberately not read.
        """
        environment = {
            "PATH": os.path.dirname(os.path.abspath(self._git_executable)),
            "HOME": os.devnull,
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_NO_REPLACE_OBJECTS": "1",
            "GIT_OPTIONAL_LOCKS": "0",
            "LC_ALL": "C",
        }
        command = [
            self._git_executable, "--no-replace-objects",
            f"--git-dir={self._repository_path}",
            "-c", "core.fsmonitor=false", "-c", "core.pager=cat",
            "cat-file", "--batch",
        ]
        process = None
        try:
            process = subprocess.Popen(
                command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL, env=environment,
            )
            if process.stdin is None or process.stdout is None:
                raise EngineArtifactResolverError("Git object reader did not expose its pipes")
            descriptor = process.stdout.fileno()
            os.set_blocking(descriptor, False)
            deadline = time.monotonic() + _COMMAND_TIMEOUT_SECONDS
            wire_limit = _MAX_TOTAL_BYTES + (_MAX_OBJECTS * 128)
            wire_bytes = 0
            buffer = bytearray()
            eof = False

            with selectors.DefaultSelector() as selector:
                selector.register(descriptor, selectors.EVENT_READ)

                def read_more() -> None:
                    nonlocal wire_bytes, eof
                    if eof:
                        return
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise EngineArtifactResolverError("local Git object read timed out")
                    if not selector.select(remaining):
                        raise EngineArtifactResolverError("local Git object read timed out")
                    try:
                        chunk = os.read(descriptor, 64 * 1024)
                    except BlockingIOError:
                        return
                    if not chunk:
                        selector.unregister(descriptor)
                        eof = True
                        return
                    wire_bytes += len(chunk)
                    if wire_bytes > wire_limit:
                        raise EngineArtifactResolverError("Git object output exceeds read limit")
                    buffer.extend(chunk)

                def read_line() -> bytes:
                    while True:
                        newline = buffer.find(b"\n")
                        if newline >= 0:
                            if newline > 128:
                                raise EngineArtifactResolverError("Git batch response header exceeds limit")
                            line = bytes(buffer[:newline])
                            del buffer[:newline + 1]
                            return line
                        if len(buffer) > 128:
                            raise EngineArtifactResolverError("Git batch response header exceeds limit")
                        if eof:
                            raise EngineArtifactResolverError("truncated Git batch response header")
                        read_more()

                def read_exact(size: int) -> bytes:
                    result = bytearray()
                    while len(result) < size:
                        if buffer:
                            take = min(size - len(result), len(buffer))
                            result.extend(buffer[:take])
                            del buffer[:take]
                        elif eof:
                            raise EngineArtifactResolverError("truncated Git object content")
                        else:
                            read_more()
                    return bytes(result)

                objects: dict[str, tuple[str, bytes]] = {}
                expected_types: dict[str, str] = {}
                pending: list[tuple[str, str]] = [(source_commit, "commit")]
                total_object_bytes = 0

                while pending:
                    oid, expected_type = pending.pop()
                    previous_type = expected_types.get(oid)
                    if previous_type is not None and previous_type != expected_type:
                        raise EngineArtifactResolverError("Git object is referenced with conflicting types")
                    expected_types[oid] = expected_type
                    if oid in objects:
                        continue
                    if len(objects) >= _MAX_OBJECTS:
                        raise EngineArtifactResolverError("Git object closure exceeds object-count limits")
                    self._validate_loose_object_path(oid)

                    try:
                        process.stdin.write(oid.encode("ascii") + b"\n")
                        process.stdin.flush()
                    except (BrokenPipeError, OSError) as exc:
                        raise EngineArtifactResolverError("Git object reader closed its request pipe") from exc

                    header = read_line()
                    fields = header.split(b" ")
                    if len(fields) == 2 and fields[1] == b"missing":
                        raise EngineArtifactResolverError("reachable Git object is missing")
                    if len(fields) != 3:
                        raise EngineArtifactResolverError("malformed Git batch response header")
                    try:
                        returned_oid = fields[0].decode("ascii")
                        object_type = fields[1].decode("ascii")
                        size_text = fields[2].decode("ascii")
                        if returned_oid != oid or len(returned_oid) != oid_length:
                            raise ValueError("Git returned an unexpected object identifier")
                        if not re.fullmatch(r"[0-9a-f]+", returned_oid):
                            raise ValueError("invalid object identifier")
                        if object_type not in {"commit", "tree", "blob", "tag"}:
                            raise ValueError("unsupported object type")
                        if object_type != expected_type:
                            raise ValueError("reachable Git object has the wrong type")
                        if not re.fullmatch(r"(?:0|[1-9][0-9]*)", size_text):
                            raise ValueError("invalid object size")
                        size = int(size_text)
                    except (UnicodeDecodeError, ValueError) as exc:
                        raise EngineArtifactResolverError("malformed or mismatched Git batch response header") from exc

                    total_object_bytes += size
                    if size > _MAX_TOTAL_BYTES or total_object_bytes > _MAX_TOTAL_BYTES:
                        raise EngineArtifactResolverError("Git object closure exceeds byte limits")
                    object_data = read_exact(size)
                    if read_exact(1) != b"\n":
                        raise EngineArtifactResolverError("malformed Git batch object delimiter")
                    objects[oid] = (object_type, object_data)

                    try:
                        if object_type == "commit":
                            tree_oid = parse_git_commit_tree_oid(object_data, object_format)
                            pending.append((tree_oid, "tree"))
                        elif object_type == "tree":
                            for mode, _name, child_oid in parse_git_tree_entries(object_data, object_format):
                                if mode == "160000":
                                    raise EngineArtifactResolverError("unresolved Git submodule")
                                child_type = "tree" if mode == "40000" else "blob"
                                pending.append((child_oid, child_type))
                    except ValueError as exc:
                        if isinstance(exc, EngineArtifactResolverError):
                            raise
                        raise EngineArtifactResolverError("malformed reachable Git object references") from exc

                # Closing stdin must terminate cat-file cleanly. Reject any
                # unsolicited bytes emitted after the final requested object.
                process.stdin.close()
                while not eof:
                    read_more()
                if buffer:
                    raise EngineArtifactResolverError("unexpected trailing Git batch output")

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise EngineArtifactResolverError("local Git object read timed out")
            try:
                return_code = process.wait(timeout=remaining)
            except subprocess.TimeoutExpired as exc:
                raise EngineArtifactResolverError("local Git object read timed out") from exc
            if return_code != 0:
                raise EngineArtifactResolverError("local Git object store rejected the read request")
            return objects
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise EngineArtifactResolverError("local Git object read failed or timed out") from exc
        finally:
            if process is not None:
                if process.poll() is None:
                    process.kill()
                    process.wait()
                if process.stdin is not None and not process.stdin.closed:
                    process.stdin.close()
                if process.stdout is not None:
                    process.stdout.close()

    def resolve_engine_artifact(self, source_commit: str) -> EngineArtifactEvidence:
        """Return independently verifiable raw object evidence for a commit OID."""
        if not isinstance(source_commit, str) or not _COMMIT_RE.fullmatch(source_commit):
            raise EngineArtifactResolverError("invalid Git commit identifier")
        self._validate_repository_layout()

        oid_length = len(source_commit)
        object_format = "sha1" if oid_length == 40 else "sha256"
        objects = self._read_git_batch_objects(
            source_commit=source_commit, oid_length=oid_length, object_format=object_format
        )
        if source_commit not in objects or objects[source_commit][0] != "commit":
            raise EngineArtifactResolverError("requested Git commit object is missing")

        try:
            verified = verify_git_commit_tree(
                object_format=object_format,
                expected_commit_oid=source_commit,
                git_objects=objects,
            )
        except Exception as exc:
            raise EngineArtifactResolverError("raw Git commit/tree verification failed") from exc

        return EngineArtifactEvidence(
            source_commit=source_commit,
            tree_files=dict(verified.tree_files),
            repository_identity=self._repository_identity,
            object_format=object_format,
            git_objects=objects,
        )
