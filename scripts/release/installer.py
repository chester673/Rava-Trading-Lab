"""Safe, manifest-bound extraction and atomic release-directory installation."""
from __future__ import annotations

import hashlib
import os
import re
import shutil
import stat
import tarfile
from pathlib import Path, PurePosixPath
from typing import Any

from scripts.release.manifest import _validate_path, verify_manifest

MAX_ARCHIVE_MEMBERS = 100_000
MAX_ARCHIVE_SIZE = 2 * 1024 * 1024 * 1024
MAX_FILE_SIZE = 512 * 1024 * 1024
MAX_TOTAL_SIZE = 2 * 1024 * 1024 * 1024
RELEASE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


def _expected_directories(files: list[dict[str, Any]]) -> set[str]:
    directories: set[str] = set()
    for item in files:
        parent = PurePosixPath(item["path"]).parent
        while str(parent) != ".":
            directories.add(str(parent))
            parent = parent.parent
    return directories


def _fsync_directory(path: Path) -> None:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    descriptor = os.open(path, flags)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def safe_extract_release(
    archive_path: Path,
    staging_path: Path,
    manifest: dict[str, Any],
) -> str:
    """Extract only manifest-listed regular files into a newly created staging directory."""
    content = manifest.get("content") if isinstance(manifest, dict) else None
    files = content.get("files") if isinstance(content, dict) else None
    if not isinstance(files, list) or not files:
        raise ValueError("manifest has no usable file inventory")
    expected: dict[str, dict[str, Any]] = {}
    for item in files:
        if not isinstance(item, dict) or not isinstance(item.get("path"), str):
            raise ValueError("manifest contains a malformed file record")
        name = _validate_path(item["path"])
        if name in expected:
            raise ValueError(f"duplicate manifest path: {name}")
        if type(item.get("size")) is not int or item["size"] < 0 or item["size"] > MAX_FILE_SIZE:
            raise ValueError(f"manifest file size exceeds installer limits: {name}")
        if item.get("type") != "regular" or item.get("mode") not in {0o644, 0o755}:
            raise ValueError(f"manifest file type or mode is not allowed: {name}")
        expected[name] = item
    expected_total = sum(item["size"] for item in expected.values())
    if expected_total > MAX_TOTAL_SIZE:
        raise ValueError("manifest total size exceeds installer limit")
    expected_dirs = _expected_directories(files)
    if staging_path.exists() or staging_path.is_symlink():
        raise ValueError("staging destination must not already exist")
    # The staging parent chain must consist of real directories only.
    # mkdir(parents=True) would otherwise silently follow a symlinked
    # parent and extract the release outside the configured staging root.
    ancestor = staging_path.parent
    while not ancestor.exists():
        if ancestor.is_symlink():
            raise ValueError("staging parent must not be a symlink")
        if ancestor.parent == ancestor:
            break
        ancestor = ancestor.parent
    if ancestor.is_symlink() or not ancestor.is_dir():
        raise ValueError("staging parent must be a real directory")
    if archive_path.stat().st_size > MAX_ARCHIVE_SIZE:
        raise ValueError("compressed archive exceeds installer size limit")
    # Create any missing staging components one at a time, re-checking
    # lstat semantics per component so a symlink planted in the
    # check/create window is rejected instead of followed.
    missing: list[Path] = []
    cursor = staging_path
    while not cursor.exists():
        missing.append(cursor)
        cursor = cursor.parent
    for component in reversed(missing):
        if component.is_symlink() or component.exists():
            raise ValueError("staging parent must be a real directory")
        component.mkdir(mode=0o700)
        if component.is_symlink() or not component.is_dir():
            raise ValueError("staging parent must be a real directory")

    seen_files: set[str] = set()
    seen_dirs: set[str] = set()
    total_size = 0
    try:
        with tarfile.open(archive_path, mode="r:*") as archive:
            member_count = 0
            for member in archive:
                member_count += 1
                if member_count > MAX_ARCHIVE_MEMBERS:
                    raise ValueError("archive contains too many members")
                raw_name = member.name[:-1] if member.isdir() and member.name.endswith("/") else member.name
                name = _validate_path(raw_name)
                if member.isdir():
                    if name not in expected_dirs or name in seen_dirs:
                        raise ValueError(f"unexpected or duplicate archive directory: {name}")
                    seen_dirs.add(name)
                    continue
                if not member.isreg():
                    raise ValueError(f"archive contains a non-regular entry: {name}")
                if name not in expected:
                    raise ValueError(f"archive contains a file absent from manifest: {name}")
                if name in seen_files:
                    raise ValueError(f"archive contains a duplicate file: {name}")
                item = expected[name]
                if member.size != item["size"] or member.size > MAX_FILE_SIZE:
                    raise ValueError(f"archive file size differs from manifest: {name}")
                total_size += member.size
                if total_size > MAX_TOTAL_SIZE:
                    raise ValueError("archive expanded size exceeds installer limit")
                destination = staging_path.joinpath(*PurePosixPath(name).parts)
                # Create parent components one at a time and re-check each
                # with lstat semantics: mkdir(parents=True) before the
                # symlink check would follow a planted link out of staging.
                current = staging_path
                for part in PurePosixPath(name).parts[:-1]:
                    current = current / part
                    if current.is_symlink():
                        raise ValueError(f"unsafe staging parent path: {name}")
                    if not current.exists():
                        current.mkdir(mode=0o700)
                    if current.is_symlink() or not current.is_dir():
                        raise ValueError(f"unsafe staging parent path: {name}")
                mode = item["mode"]
                flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
                descriptor = os.open(destination, flags, mode)
                digest = hashlib.sha256()
                written = 0
                source = archive.extractfile(member)
                if source is None:
                    os.close(descriptor)
                    raise ValueError(f"cannot read archive member: {name}")
                with source, os.fdopen(descriptor, "wb") as output:
                    while True:
                        chunk = source.read(1024 * 1024)
                        if not chunk:
                            break
                        written += len(chunk)
                        if written > item["size"]:
                            raise ValueError(f"archive member exceeds declared size: {name}")
                        digest.update(chunk)
                        output.write(chunk)
                    output.flush()
                    os.fsync(output.fileno())
                if written != item["size"] or digest.hexdigest() != item["sha256"]:
                    raise ValueError(f"archive file digest differs from manifest: {name}")
                os.chmod(destination, mode, follow_symlinks=False)
                seen_files.add(name)
        if seen_files != set(expected):
            missing = sorted(set(expected) - seen_files)
            raise ValueError(f"archive is missing manifest files: {missing}")
        actual_digest = verify_manifest(staging_path, manifest)
        # Keep the staging container writable so its verified child can be atomically renamed.
        directories = [path for path in staging_path.rglob("*") if path.is_dir()]
        for directory in sorted(directories, key=lambda path: len(path.parts), reverse=True):
            os.chmod(directory, 0o555, follow_symlinks=False)
            _fsync_directory(directory)
        return actual_digest
    except BaseException:
        shutil.rmtree(staging_path, ignore_errors=True)
        raise


def install_release(staging_path: Path, releases_root: Path, release_id: str) -> Path:
    if not isinstance(release_id, str) or not RELEASE_ID.fullmatch(release_id):
        raise ValueError("release_id is not a safe immutable directory name")
    if not staging_path.is_dir() or staging_path.is_symlink():
        raise ValueError("staging path must be a real directory")
    # Reject a symlinked releases root before mkdir can follow it.
    if releases_root.is_symlink():
        raise ValueError("release root must not be a symlink")
    releases_root.mkdir(parents=True, exist_ok=True)
    if releases_root.is_symlink():
        raise ValueError("release root must not be a symlink")
    destination = releases_root / release_id
    if destination.exists() or destination.is_symlink():
        raise FileExistsError("immutable release destination already exists")
    if os.stat(staging_path).st_dev != os.stat(releases_root).st_dev:
        raise ValueError("staging and release directories must be on the same filesystem")
    try:
        os.rename(staging_path, destination)
    except FileExistsError:
        raise
    except OSError as exc:
        # A destination planted in the check/rename window (non-empty dir
        # or symlink-to-dir) surfaces as OSError from rename; normalize it
        # to the same fail-closed FileExistsError instead of leaking a
        # raw errno or, worse, replacing an empty attacker directory.
        if destination.exists() or destination.is_symlink():
            raise FileExistsError("immutable release destination already exists") from exc
        raise
    _fsync_directory(releases_root)
    return destination
