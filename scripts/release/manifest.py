"""Build and verify deterministic Rava Release Manifest v1 documents."""
from __future__ import annotations

import argparse
import hashlib
import os
import re
import tempfile
import stat
import sys
import unicodedata
from pathlib import Path, PurePosixPath
from typing import Any

from scripts.release.canonical_json import canonicalize, parse_json_bytes, sha256_hex

SCHEMA = "rava.release-manifest/v1"
HEX64 = re.compile(r"^[0-9a-f]{64}$")
COMMIT = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
RESERVED_WINDOWS = {
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}


def _validate_path(raw: str) -> str:
    if not isinstance(raw, str) or not raw or "\\" in raw:
        raise ValueError("manifest path must be a non-empty POSIX relative path")
    # Bound depth/length so pathological nesting fails closed here instead
    # of surfacing as RecursionError or ENAMETOOLONG deep inside the walk.
    if len(raw) > 1024 or raw.count("/") >= 32:
        raise ValueError(f"manifest path exceeds supported depth or length: {raw!r}")
    path = PurePosixPath(raw)
    if path.is_absolute() or raw.startswith("/") or any(part in {"", ".", ".."} for part in raw.split("/")):
        raise ValueError(f"unsafe manifest path: {raw!r}")
    if str(path) != raw or unicodedata.normalize("NFC", raw) != raw:
        raise ValueError(f"manifest path is not canonical NFC POSIX: {raw!r}")
    for part in path.parts:
        if part.endswith((" ", ".")) or ":" in part or any(
            unicodedata.category(ch) in {"Cc", "Cf", "Cs", "Co", "Cn"} for ch in part
        ):
            raise ValueError(f"manifest path contains a forbidden component: {raw!r}")
        stem = part.split(".", 1)[0].upper()
        if stem in RESERVED_WINDOWS:
            raise ValueError(f"manifest path uses a reserved platform name: {raw!r}")
    return raw


def _inventory(root: Path) -> list[dict[str, Any]]:
    # The release root itself must be a real directory, never a symlink:
    # resolve() would silently follow a planted link and verify a tree
    # outside the configured release root.
    try:
        root_info = root.lstat()
    except OSError as exc:
        raise ValueError(f"cannot inspect release root: {root}") from exc
    if not stat.S_ISDIR(root_info.st_mode):
        raise ValueError("release root must be a directory")
    root = root.resolve(strict=True)
    records: list[dict[str, Any]] = []
    folded: dict[str, str] = {}

    def walk(directory: Path) -> None:
        try:
            entries = sorted(os.scandir(directory), key=lambda item: os.fsencode(item.name))
        except OSError as exc:
            raise ValueError(f"cannot enumerate release directory: {directory}") from exc
        for entry in entries:
            path = Path(entry.path)
            relative = path.relative_to(root).as_posix()
            _validate_path(relative)
            folded_key = unicodedata.normalize("NFC", relative).casefold()
            previous = folded.get(folded_key)
            if previous is not None:
                raise ValueError(f"case-insensitive or Unicode path collision: {previous!r}, {relative!r}")
            folded[folded_key] = relative
            try:
                info = entry.stat(follow_symlinks=False)
            except OSError as exc:
                raise ValueError(f"cannot inspect release entry: {relative}") from exc
            if stat.S_ISDIR(info.st_mode):
                walk(path)
                continue
            if not stat.S_ISREG(info.st_mode):
                raise ValueError(f"release contains a non-regular file: {relative}")
            if info.st_nlink != 1:
                raise ValueError(f"release contains a hard-linked file: {relative}")
            mode = 0o755 if info.st_mode & 0o111 else 0o644
            digest_state = hashlib.sha256()
            # Open by descriptor without following a final-component symlink
            # and bind the hashed bytes to the exact inode inspected above.
            # A swap between lstat and open therefore fails closed instead
            # of hashing content outside the release root (TOCTOU).
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
            try:
                descriptor = os.open(path, flags)
            except OSError as exc:
                raise ValueError(f"cannot open release file safely: {relative}") from exc
            try:
                opened = os.fstat(descriptor)
                if (
                    not stat.S_ISREG(opened.st_mode)
                    or opened.st_nlink != 1
                    or (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino)
                ):
                    raise ValueError(f"release file changed during inspection: {relative}")
                with os.fdopen(descriptor, "rb") as stream:
                    descriptor = -1
                    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                        digest_state.update(chunk)
            except ValueError:
                raise
            except OSError as exc:
                raise ValueError(f"cannot read release file safely: {relative}") from exc
            finally:
                if descriptor >= 0:
                    os.close(descriptor)
            records.append({
                "path": relative,
                "type": "regular",
                "size": info.st_size,
                "sha256": digest_state.hexdigest(),
                "mode": mode,
                "role": "runtime",
            })

    walk(root)
    records.sort(key=lambda item: item["path"].encode("utf-8"))
    return records


def _digest_field(value: Any, name: str) -> str:
    if not isinstance(value, str) or not HEX64.fullmatch(value):
        raise ValueError(f"{name} must be a lowercase SHA-256 digest")
    return value


def build_manifest(
    root: Path,
    *,
    release_id: str,
    repository: str,
    repository_id: str,
    source_commit: str,
    target_os: str,
    architecture: str,
    python_version: str,
    source_archive_sha256: str,
    runtime_lock_sha256: str,
    attestation_bundle_sha256: str,
) -> dict[str, Any]:
    if not release_id or not isinstance(release_id, str):
        raise ValueError("release_id must be non-empty")
    if repository != "chester673/Rava-Trading-Lab" or repository_id != "1514120608":
        raise ValueError("release repository identity is not the approved Rava repository")
    if not isinstance(source_commit, str) or not COMMIT.fullmatch(source_commit):
        raise ValueError("source_commit must be a full lowercase Git object ID")
    for name, value in (("target_os", target_os), ("architecture", architecture), ("python_version", python_version)):
        if not isinstance(value, str) or not value or value.strip() != value:
            raise ValueError(f"{name} must be a non-empty canonical string")
    provenance = {
        "source_archive_sha256": _digest_field(source_archive_sha256, "source_archive_sha256"),
        "runtime_lock_sha256": _digest_field(runtime_lock_sha256, "runtime_lock_sha256"),
        "attestation_bundle_sha256": _digest_field(attestation_bundle_sha256, "attestation_bundle_sha256"),
    }
    files = _inventory(root)
    if not files:
        raise ValueError("release package must contain at least one regular file")
    return {
        "schema": SCHEMA,
        "release": {
            "release_id": release_id,
            "repository": repository,
            "repository_id": repository_id,
            "source_commit": source_commit,
            "target": {
                "os": target_os,
                "architecture": architecture,
                "python": python_version,
            },
        },
        "provenance": provenance,
        "content": {
            "file_count": len(files),
            "total_size": sum(item["size"] for item in files),
            "files": files,
        },
        "manifest_version": 1,
    }


def verify_manifest(root: Path, manifest: dict[str, Any]) -> str:
    if not isinstance(manifest, dict) or manifest.get("schema") != SCHEMA:
        raise ValueError("unsupported release manifest schema")
    if set(manifest) != {"schema", "release", "provenance", "content", "manifest_version"}:
        raise ValueError("manifest contains missing or unrecognized top-level fields")
    if manifest.get("manifest_version") != 1:
        raise ValueError("unsupported manifest version")
    release = manifest.get("release")
    if not isinstance(release, dict) or set(release) != {
        "release_id", "repository", "repository_id", "source_commit", "target"
    }:
        raise ValueError("manifest release identity is incomplete or has unknown fields")
    if release.get("repository") != "chester673/Rava-Trading-Lab" or release.get("repository_id") != "1514120608":
        raise ValueError("manifest repository identity mismatch")
    if not isinstance(release.get("source_commit"), str) or not COMMIT.fullmatch(release["source_commit"]):
        raise ValueError("manifest source commit is invalid")
    target = release.get("target")
    if not isinstance(target, dict) or set(target) != {"os", "architecture", "python"}:
        raise ValueError("manifest target is incomplete or has unknown fields")
    if any(not isinstance(v, str) or not v for v in target.values()):
        raise ValueError("manifest target values must be non-empty strings")
    provenance = manifest.get("provenance")
    if not isinstance(provenance, dict) or set(provenance) != {
        "source_archive_sha256", "runtime_lock_sha256", "attestation_bundle_sha256"
    }:
        raise ValueError("manifest provenance is incomplete or has unknown fields")
    for key, value in provenance.items():
        _digest_field(value, key)
    content = manifest.get("content")
    if not isinstance(content, dict) or set(content) != {"file_count", "total_size", "files"}:
        raise ValueError("manifest content section is malformed")
    files = content.get("files")
    if not isinstance(files, list):
        raise ValueError("manifest file inventory must be an array")
    expected_keys = {"path", "type", "size", "sha256", "mode", "role"}
    seen: set[str] = set()
    folded: set[str] = set()
    for item in files:
        if not isinstance(item, dict) or set(item) != expected_keys:
            raise ValueError("manifest file record is malformed")
        path = _validate_path(item.get("path"))
        if path in seen:
            raise ValueError(f"duplicate manifest path: {path}")
        folded_path = unicodedata.normalize("NFC", path).casefold()
        if folded_path in folded:
            raise ValueError(f"case-insensitive or Unicode manifest path collision: {path}")
        seen.add(path)
        folded.add(folded_path)
        if item.get("type") != "regular" or item.get("role") != "runtime":
            raise ValueError(f"unsupported manifest file type or role: {path}")
        if type(item.get("size")) is not int or item["size"] < 0:
            raise ValueError(f"invalid file size: {path}")
        _digest_field(item.get("sha256"), f"{path}.sha256")
        if item.get("mode") not in {0o644, 0o755}:
            raise ValueError(f"unsupported file mode: {path}")
    if files != sorted(files, key=lambda item: item["path"].encode("utf-8")):
        raise ValueError("manifest files are not sorted by UTF-8 path bytes")
    if (
        type(content.get("file_count")) is not int
        or type(content.get("total_size")) is not int
        or content["file_count"] != len(files)
        or content["total_size"] != sum(item["size"] for item in files)
    ):
        raise ValueError("manifest file_count or total_size mismatch")
    actual = _inventory(root)
    if actual != files:
        raise ValueError("release file set or file metadata differs from manifest")
    return sha256_hex(canonicalize(manifest))


def write_manifest(path: Path, manifest: dict[str, Any]) -> str:
    encoded = canonicalize(manifest)
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        raise
    return sha256_hex(encoded)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--release-id", required=True)
    parser.add_argument("--repository", default="chester673/Rava-Trading-Lab")
    parser.add_argument("--repository-id", default="1514120608")
    parser.add_argument("--source-commit", required=True)
    parser.add_argument("--os", dest="target_os", required=True)
    parser.add_argument("--architecture", required=True)
    parser.add_argument("--python", dest="python_version", required=True)
    parser.add_argument("--source-archive-sha256", required=True)
    parser.add_argument("--runtime-lock-sha256", required=True)
    parser.add_argument("--attestation-bundle-sha256", required=True)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        if args.output.resolve().is_relative_to(args.root.resolve()):
            raise ValueError("manifest output must be outside the release package root")
        manifest = build_manifest(
            args.root,
            release_id=args.release_id,
            repository=args.repository,
            repository_id=args.repository_id,
            source_commit=args.source_commit,
            target_os=args.target_os,
            architecture=args.architecture,
            python_version=args.python_version,
            source_archive_sha256=args.source_archive_sha256,
            runtime_lock_sha256=args.runtime_lock_sha256,
            attestation_bundle_sha256=args.attestation_bundle_sha256,
        )
        digest = write_manifest(args.output, manifest)
        verify_manifest(args.root, parse_json_bytes(args.output.read_bytes()))
    except (OSError, ValueError, TypeError) as exc:
        print(f"release manifest failed: {exc}", file=sys.stderr)
        return 1
    print(f"release manifest verified: sha256:{digest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
