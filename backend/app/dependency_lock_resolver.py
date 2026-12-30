"""Read-only, content-addressed dependency-lock artifact resolver."""
from __future__ import annotations

import hashlib
import os
import re
import stat
from pathlib import Path


_REFERENCE_RE = re.compile(
    r"artifact://dependency-lock/sha256/([0-9a-f]{64})\\Z"
)
_MAX_LOCK_BYTES = 16 * 1024 * 1024


class DependencyLockArtifactError(ValueError):
    """Raised when a dependency-lock reference or artifact is unsafe or invalid."""


class ContentAddressedDependencyLockResolver:
    """Resolve lock bytes from a configured local SHA-256 content store.

    Store layout: <trusted-root>/sha256/<lowercase-sha256-hex>
    The reference never supplies a filesystem path. Directory and file opens
    use no-follow flags, and the final object must be a regular file.
    """

    def __init__(self, store_root: str | os.PathLike[str]) -> None:
        if not isinstance(store_root, (str, os.PathLike)):
            raise TypeError("store_root must be a filesystem path")
        root = os.fspath(store_root)
        if not isinstance(root, str) or not root or "\x00" in root:
            raise ValueError("store_root must be a non-empty path")
        self._store_root = Path(root)

    @staticmethod
    def _parse_reference(reference: str) -> str:
        if not isinstance(reference, str) or len(reference) > 128:
            raise DependencyLockArtifactError("invalid dependency-lock reference")
        match = _REFERENCE_RE.fullmatch(reference)
        if match is None:
            raise DependencyLockArtifactError("unsupported dependency-lock reference")
        return match.group(1)

    def resolve_dependency_lock(self, reference: str) -> bytes | None:
        """Return verified lock bytes, or None when the content-addressed object is absent."""
        digest = self._parse_reference(reference)
        required_flags = ("O_NOFOLLOW", "O_DIRECTORY")
        if any(not hasattr(os, flag) for flag in required_flags):
            raise DependencyLockArtifactError("platform lacks safe no-follow directory opens")

        directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        file_flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0)
        root_fd = None
        digest_dir_fd = None
        artifact_fd = None
        try:
            root_fd = os.open(self._store_root, directory_flags)
            if not stat.S_ISDIR(os.fstat(root_fd).st_mode):
                raise DependencyLockArtifactError("configured artifact store is not a directory")
            digest_dir_fd = os.open("sha256", directory_flags, dir_fd=root_fd)
            artifact_fd = os.open(digest, file_flags, dir_fd=digest_dir_fd)
            metadata = os.fstat(artifact_fd)
            if not stat.S_ISREG(metadata.st_mode):
                raise DependencyLockArtifactError("dependency-lock artifact is not a regular file")
            if metadata.st_size < 0 or metadata.st_size > _MAX_LOCK_BYTES:
                raise DependencyLockArtifactError("dependency-lock artifact exceeds size limit")

            chunks: list[bytes] = []
            total = 0
            while True:
                chunk = os.read(artifact_fd, min(1024 * 1024, _MAX_LOCK_BYTES + 1 - total))
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
                if total > _MAX_LOCK_BYTES:
                    raise DependencyLockArtifactError("dependency-lock artifact exceeds size limit")
            content = b"".join(chunks)
            if hashlib.sha256(content).hexdigest() != digest:
                raise DependencyLockArtifactError("dependency-lock content does not match its reference")
            return content
        except FileNotFoundError:
            return None
        finally:
            for descriptor in (artifact_fd, digest_dir_fd, root_fd):
                if descriptor is not None:
                    os.close(descriptor)
