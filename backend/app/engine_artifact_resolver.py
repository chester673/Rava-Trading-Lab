"""Read-only resolver for raw Git objects in one configured local bare mirror."""
from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
from pathlib import Path
from typing import Any

SPEC_ROOT = Path(__file__).resolve().parents[2] / "strategy-spec"
if str(SPEC_ROOT) not in os.sys.path:
    os.sys.path.insert(0, str(SPEC_ROOT))

from git_object_verification import verify_git_commit_tree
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
    All objects are read through Git's object plumbing and independently verified
    by the raw-object verifier before evidence is returned.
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

        visited = 0
        for current, directories, files in os.walk(objects, followlinks=False):
            for name in directories + files:
                visited += 1
                if visited > _MAX_REPOSITORY_ENTRIES:
                    raise EngineArtifactResolverError("Git object store directory exceeds entry limits")
                candidate = Path(current) / name
                if candidate.is_symlink():
                    raise EngineArtifactResolverError("symlinks inside the Git object store are unsupported")
                if name.endswith(".promisor"):
                    raise EngineArtifactResolverError("partial/promisor Git object stores are unsupported")

    def _git(self, arguments: list[str], *, input_bytes: bytes | None = None) -> bytes:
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
            self._git_executable,
            "--no-replace-objects",
            f"--git-dir={self._repository_path}",
            "-c", "core.fsmonitor=false",
            "-c", "core.pager=cat",
            *arguments,
        ]
        try:
            completed = subprocess.run(
                command,
                input=input_bytes,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=environment,
                timeout=_COMMAND_TIMEOUT_SECONDS,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise EngineArtifactResolverError("local Git object read failed or timed out") from exc
        if completed.returncode != 0:
            raise EngineArtifactResolverError("local Git object store rejected the read request")
        return completed.stdout

    def resolve_engine_artifact(self, source_commit: str) -> EngineArtifactEvidence:
        """Return independently verifiable raw object evidence for a commit OID."""
        if not isinstance(source_commit, str) or not _COMMIT_RE.fullmatch(source_commit):
            raise EngineArtifactResolverError("invalid Git commit identifier")
        self._validate_repository_layout()

        inventory = self._git([
            "cat-file",
            "--batch-all-objects",
            "--batch-check=%(objectname) %(objecttype) %(objectsize)",
        ])
        records: list[tuple[str, str, int]] = []
        total_size = 0
        oid_length = len(source_commit)
        for line in inventory.splitlines():
            try:
                oid_bytes, type_bytes, size_bytes = line.split(b" ")
                oid = oid_bytes.decode("ascii")
                object_type = type_bytes.decode("ascii")
                size_text = size_bytes.decode("ascii")
                if not re.fullmatch(r"[0-9a-f]+", oid) or len(oid) != oid_length:
                    raise ValueError("invalid object identifier")
                if object_type not in {"commit", "tree", "blob", "tag"}:
                    raise ValueError("unsupported object type")
                if not re.fullmatch(r"(?:0|[1-9][0-9]*)", size_text):
                    raise ValueError("invalid object size")
                size = int(size_text)
            except (UnicodeDecodeError, ValueError) as exc:
                raise EngineArtifactResolverError("malformed Git object inventory") from exc
            total_size += size
            if size > _MAX_TOTAL_BYTES or total_size > _MAX_TOTAL_BYTES:
                raise EngineArtifactResolverError("Git object store exceeds byte limits")
            records.append((oid, object_type, size))
            if len(records) > _MAX_OBJECTS:
                raise EngineArtifactResolverError("Git object store exceeds object-count limits")

        if not records or not any(oid == source_commit and kind == "commit" for oid, kind, _ in records):
            raise EngineArtifactResolverError("requested Git commit object is missing")

        request = b"".join(oid.encode("ascii") + b"\n" for oid, _, _ in records)
        raw_output = self._git(["cat-file", "--batch", "--no-lazy-fetch"], input_bytes=request)
        objects: dict[str, tuple[str, bytes]] = {}
        offset = 0
        for expected_oid, expected_type, expected_size in records:
            line_end = raw_output.find(b"\n", offset)
            if line_end < 0:
                raise EngineArtifactResolverError("truncated Git batch response header")
            header = raw_output[offset:line_end].split(b" ")
            offset = line_end + 1
            if len(header) != 3:
                raise EngineArtifactResolverError("malformed Git batch response header")
            try:
                oid = header[0].decode("ascii")
                object_type = header[1].decode("ascii")
                size = int(header[2].decode("ascii"))
            except (UnicodeDecodeError, ValueError) as exc:
                raise EngineArtifactResolverError("malformed Git batch response header") from exc
            if (oid, object_type, size) != (expected_oid, expected_type, expected_size):
                raise EngineArtifactResolverError("Git object inventory changed during retrieval")
            end = offset + size
            if end >= len(raw_output) or raw_output[end:end + 1] != b"\n":
                raise EngineArtifactResolverError("truncated Git object content")
            objects[oid] = (object_type, raw_output[offset:end])
            offset = end + 1
        if offset != len(raw_output):
            raise EngineArtifactResolverError("unexpected trailing bytes in Git batch response")

        object_format = "sha1" if oid_length == 40 else "sha256"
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
