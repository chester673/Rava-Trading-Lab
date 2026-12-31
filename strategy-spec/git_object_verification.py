"""Independent verification of raw Git commit/tree/blob objects.

This module verifies content-addressed Git objects without checking out or
executing repository code. It intentionally does not establish publisher
authenticity; callers must apply a separate repository trust policy.
"""
from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Literal

GitObjectFormat = Literal["sha1", "sha256"]
_MAX_OBJECTS = 100_000
_MAX_TOTAL_BYTES = 128 * 1024 * 1024
_HEX = re.compile(r"^[0-9a-f]+$")
_LFS_PREFIX = b"version https://git-lfs.github.com/spec/v1\n"


class GitObjectVerificationError(ValueError):
    """Raised when supplied Git object evidence is incomplete or invalid."""


@dataclass(frozen=True)
class VerifiedGitTree:
    commit_oid: str
    root_tree_oid: str
    tree_files: Mapping[str, bytes]
    tree_modes: Mapping[str, str]


def _hash_object(object_format: GitObjectFormat, object_type: str, data: bytes) -> str:
    if object_type not in {"commit", "tree", "blob", "tag"}:
        raise GitObjectVerificationError("unsupported Git object type")
    if not isinstance(data, bytes):
        raise GitObjectVerificationError("Git object content must be bytes")
    payload = object_type.encode("ascii") + b" " + str(len(data)).encode("ascii") + b"\0" + data
    algorithm = hashlib.sha1 if object_format == "sha1" else hashlib.sha256
    return algorithm(payload).hexdigest()


def _parse_commit(data: bytes, oid_length: int) -> str:
    # Git commit headers are LF-delimited; the first tree header is authoritative.
    header = data.split(b"\n\n", 1)[0]
    tree_lines = [line[5:] for line in header.split(b"\n") if line.startswith(b"tree ")]
    if len(tree_lines) != 1:
        raise GitObjectVerificationError("commit must contain exactly one tree header")
    try:
        tree_oid = tree_lines[0].decode("ascii")
    except UnicodeDecodeError as exc:
        raise GitObjectVerificationError("invalid tree object identifier") from exc
    if len(tree_oid) != oid_length * 2 or not _HEX.fullmatch(tree_oid):
        raise GitObjectVerificationError("invalid tree object identifier")
    return tree_oid


def _parse_tree(data: bytes, oid_length: int) -> list[tuple[str, str, str]]:
    entries: list[tuple[str, str, str]] = []
    offset = 0
    seen: set[str] = set()
    while offset < len(data):
        space = data.find(b" ", offset)
        nul = data.find(b"\0", space + 1) if space >= 0 else -1
        if space < 0 or nul < 0 or nul + 1 + oid_length > len(data):
            raise GitObjectVerificationError("malformed Git tree object")
        mode_bytes = data[offset:space]
        name_bytes = data[space + 1:nul]
        oid_bytes = data[nul + 1:nul + 1 + oid_length]
        offset = nul + 1 + oid_length
        try:
            mode = mode_bytes.decode("ascii")
            name = name_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise GitObjectVerificationError("invalid Git tree entry encoding") from exc
        if not name or name in {".", ".."} or "/" in name or "\\" in name:
            raise GitObjectVerificationError("unsafe Git tree path")
        if name in seen:
            raise GitObjectVerificationError("duplicate Git tree entry")
        seen.add(name)
        if mode not in {"100644", "100755", "120000", "40000", "160000"}:
            raise GitObjectVerificationError("unsupported Git tree entry mode")
        entries.append((mode, name, oid_bytes.hex()))
    return entries



def parse_git_commit_tree_oid(data: bytes, object_format: GitObjectFormat) -> str:
    """Return the root tree OID from a raw commit payload."""
    if not isinstance(data, bytes) or object_format not in {"sha1", "sha256"}:
        raise GitObjectVerificationError("invalid Git commit parser input")
    return _parse_commit(data, 20 if object_format == "sha1" else 32)


def parse_git_tree_entries(
    data: bytes, object_format: GitObjectFormat
) -> tuple[tuple[str, str, str], ...]:
    """Return validated (mode, name, OID) entries from a raw Git tree payload."""
    if not isinstance(data, bytes) or object_format not in {"sha1", "sha256"}:
        raise GitObjectVerificationError("invalid Git tree parser input")
    return tuple(_parse_tree(data, 20 if object_format == "sha1" else 32))

def verify_git_commit_tree(
    *,
    object_format: GitObjectFormat,
    expected_commit_oid: str,
    git_objects: Mapping[str, tuple[str, bytes]],
) -> VerifiedGitTree:
    """Verify commit, every reachable tree and blob; reject unresolved gitlinks."""
    if object_format not in {"sha1", "sha256"}:
        raise GitObjectVerificationError("unsupported Git object format")
    oid_length = 20 if object_format == "sha1" else 32
    if (
        not isinstance(expected_commit_oid, str)
        or len(expected_commit_oid) != oid_length * 2
        or not _HEX.fullmatch(expected_commit_oid)
    ):
        raise GitObjectVerificationError("invalid expected commit identifier")
    if not isinstance(git_objects, Mapping):
        raise GitObjectVerificationError("Git object collection is unavailable")
    if len(git_objects) > _MAX_OBJECTS:
        raise GitObjectVerificationError("Git object collection exceeds limits")

    # Snapshot the mapping before verification so later caller mutation cannot
    # change the evidence being checked.
    objects: dict[str, tuple[str, bytes]] = {}
    total_bytes = 0
    for oid, item in git_objects.items():
        if not isinstance(oid, str) or len(oid) != oid_length * 2 or not _HEX.fullmatch(oid):
            raise GitObjectVerificationError("invalid Git object key")
        if not isinstance(item, tuple) or len(item) != 2:
            raise GitObjectVerificationError("malformed Git object record")
        object_type, data = item
        if not isinstance(object_type, str) or not isinstance(data, bytes):
            raise GitObjectVerificationError("malformed Git object record")
        total_bytes += len(data)
        if total_bytes > _MAX_TOTAL_BYTES:
            raise GitObjectVerificationError("Git object collection exceeds limits")
        if _hash_object(object_format, object_type, data) != oid:
            raise GitObjectVerificationError("Git object identifier mismatch")
        objects[oid] = (object_type, bytes(data))

    commit_record = objects.get(expected_commit_oid)
    if commit_record is None or commit_record[0] != "commit":
        raise GitObjectVerificationError("expected commit object is missing")
    root_tree_oid = _parse_commit(commit_record[1], oid_length)
    files: dict[str, bytes] = {}
    modes: dict[str, str] = {}
    def walk(tree_oid: str, prefix: str, active: frozenset[str]) -> None:
        if tree_oid in active:
            raise GitObjectVerificationError("cyclic Git tree object")
        if len(active) >= 256:
            raise GitObjectVerificationError("Git tree nesting exceeds limits")
        record = objects.get(tree_oid)
        if record is None or record[0] != "tree":
            raise GitObjectVerificationError("referenced Git tree object is missing")
        next_active = active | {tree_oid}
        for mode, name, child_oid in _parse_tree(record[1], oid_length):
            path = f"{prefix}/{name}" if prefix else name
            if mode == "160000":
                raise GitObjectVerificationError("unresolved Git submodule")
            if mode == "40000":
                walk(child_oid, path, next_active)
                continue
            blob = objects.get(child_oid)
            if blob is None or blob[0] != "blob":
                raise GitObjectVerificationError("Git blob object is missing")
            if mode == "120000" and not blob[1]:
                raise GitObjectVerificationError("empty symlink target")
            if blob[1].startswith(_LFS_PREFIX):
                raise GitObjectVerificationError("unresolved Git LFS object")
            files[path] = blob[1]
            modes[path] = mode

    walk(root_tree_oid, "", frozenset())
    return VerifiedGitTree(
        commit_oid=expected_commit_oid,
        root_tree_oid=root_tree_oid,
        tree_files=MappingProxyType(files),
        tree_modes=MappingProxyType(modes),
    )
