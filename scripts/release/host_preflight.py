"""Read-only Linux host readiness checks for the Rava systemd deployment."""
from __future__ import annotations

import argparse
import grp
import json
import os
import platform
import pwd
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable

from scripts.release.supervisor_service import validate_config

REPORT_SCHEMA = "rava.host-preflight/v1"
BACKEND_UNIT = "rava-backend.service"
SUPERVISOR_UNIT = "rava-supervisor.service"


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise ValueError(f"non-finite JSON number is forbidden: {value}")


def _load_config(path: Path) -> dict[str, Any]:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    descriptor = os.open(path, flags)
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > 65_536:
            raise ValueError("configuration must be a regular file no larger than 64 KiB")
        with os.fdopen(descriptor, "rb") as stream:
            descriptor = -1
            raw = stream.read(65_537)
        if len(raw) > 65_536:
            raise ValueError("configuration exceeds the 64 KiB limit")
    finally:
        if descriptor >= 0:
            os.close(descriptor)
    value = json.loads(
        raw.decode("utf-8", errors="strict"),
        object_pairs_hook=_unique_pairs,
        parse_constant=_reject_constant,
    )
    return validate_config(value)


def _resolve_account(kind: str, value: str | int):
    if kind == "user":
        return pwd.getpwnam(value) if isinstance(value, str) else pwd.getpwuid(value)
    if kind == "group":
        return grp.getgrnam(value) if isinstance(value, str) else grp.getgrgid(value)
    raise ValueError("unsupported account kind")


def _host_path(path: str | Path, root: Path) -> Path:
    candidate = Path(path)
    if not candidate.is_absolute() or any(part in (".", "..") for part in candidate.parts):
        raise ValueError("host paths must be absolute and contain no traversal components")
    if root == Path("/"):
        return candidate
    mapped = (root / str(candidate).lstrip("/")).absolute()
    try:
        mapped.relative_to(root)
    except ValueError as exc:
        raise ValueError("configured path escapes the fixture root") from exc
    return mapped


def _check(checks: list[dict[str, Any]], check_id: str, status: str, message: str, **evidence: Any) -> None:
    item: dict[str, Any] = {"id": check_id, "status": status, "message": message}
    if evidence:
        item["evidence"] = evidence
    checks.append(item)


def _inspect_path(path: Path, *, expect: str) -> tuple[bool, str, os.stat_result | None]:
    """Inspect every component with lstat; never follow a symlink."""
    try:
        absolute = path.absolute()
        current = Path(absolute.anchor)
        for part in absolute.parts[1:]:
            current = current / part
            metadata = current.lstat()
            if stat.S_ISLNK(metadata.st_mode):
                return False, f"symlink component is forbidden: {current}", None
        metadata = absolute.lstat()
    except FileNotFoundError:
        return False, f"path does not exist: {path}", None
    except OSError as exc:
        return False, f"cannot inspect path {path}: {exc}", None

    if expect == "directory" and not stat.S_ISDIR(metadata.st_mode):
        return False, f"path is not a directory: {path}", metadata
    if expect == "file" and not stat.S_ISREG(metadata.st_mode):
        return False, f"path is not a regular file: {path}", metadata
    if expect == "socket" and not stat.S_ISSOCK(metadata.st_mode):
        return False, f"path is not a Unix socket: {path}", metadata
    return True, "path exists with the expected type and no symlink components", metadata


def _parse_unit(path: Path) -> dict[str, dict[str, list[str]]]:
    sections: dict[str, dict[str, list[str]]] = {}
    section: str | None = None
    if path.stat().st_size > 262_144:
        raise ValueError(f"systemd unit file exceeds 256 KiB: {path}")
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1]
            sections.setdefault(section, {})
            continue
        if section is None or "=" not in line:
            raise ValueError(f"invalid systemd unit syntax in {path}")
        key, value = line.split("=", 1)
        sections[section].setdefault(key, []).append(value)
    return sections


def _values(unit: dict[str, dict[str, list[str]]], section: str, key: str) -> list[str]:
    return unit.get(section, {}).get(key, [])


def _unapproved_directives(
    unit: dict[str, dict[str, list[str]]],
    allowed: dict[str, set[str]],
) -> list[str]:
    findings = []
    for section, directives in unit.items():
        if section not in allowed:
            findings.append(f"unapproved systemd section [{section}]")
            continue
        for key in directives:
            if key not in allowed[section]:
                findings.append(f"unapproved systemd directive [{section}] {key}")
    return findings


def _run_read_only(
    runner: Callable[..., Any],
    args: list[str],
) -> subprocess.CompletedProcess:
    executable = Path(args[0]).name if args else ""
    allowed = (
        executable == "systemctl" and len(args) == 3 and args[1] == "is-enabled"
    ) or (
        executable == "systemctl" and args[1:] == ["--version"]
    ) or (
        executable == "systemd-analyze" and len(args) >= 3 and args[1] == "verify"
    )
    if not allowed:
        raise ValueError("preflight attempted a command outside the read-only allow-list")
    return runner(args, capture_output=True, text=True, timeout=15, check=False, shell=False)


def run_preflight(
    config_path: Path,
    *,
    root: Path = Path("/"),
    command_runner: Callable[..., Any] | None = None,
    account_resolver: Callable[[str, str | int], Any] | None = None,
) -> dict[str, Any]:
    """Return a read-only readiness report. A fixture root remaps absolute host paths."""
    root = Path(root).absolute()
    runner = command_runner or subprocess.run
    resolver = account_resolver or _resolve_account
    checks: list[dict[str, Any]] = []

    if platform.system() == "Linux":
        _check(checks, "host.platform", "PASS", "host platform is Linux")
    else:
        _check(checks, "host.platform", "FAIL", "Rava systemd deployment requires Linux")

    if sys.version_info >= (3, 12):
        _check(checks, "host.python", "PASS", "Python version is supported", version=platform.python_version())
    else:
        _check(checks, "host.python", "FAIL", "Python 3.12 or newer is required", version=platform.python_version())

    config_ok, config_message, _ = _inspect_path(Path(config_path), expect="file")
    if not config_ok:
        _check(checks, "config.schema", "FAIL", f"Supervisor configuration path is unsafe: {config_message}")
        return _report(checks)
    try:
        config = _load_config(Path(config_path))
    except (OSError, ValueError, TypeError, json.JSONDecodeError, RecursionError) as exc:
        _check(checks, "config.schema", "FAIL", f"Supervisor configuration is invalid: {exc}")
        return _report(checks)
    _check(checks, "config.schema", "PASS", "Supervisor configuration passed strict schema validation")
    if config["unit_name"] == BACKEND_UNIT:
        _check(checks, "config.unit_name", "PASS", "configured backend unit matches the protected backend service")
    else:
        _check(checks, "config.unit_name", "FAIL", f"configured unit_name must be {BACKEND_UNIT}")

    if root == Path("/"):
        try:
            config_meta = Path(config_path).lstat()
            if stat.S_ISLNK(config_meta.st_mode) or not stat.S_ISREG(config_meta.st_mode):
                raise ValueError("configuration is not a regular non-symlink file")
            if config_meta.st_uid != 0 or config_meta.st_mode & 0o022:
                raise ValueError("configuration must be root-owned and not group/world writable")
            _check(checks, "config.permissions", "PASS", "configuration ownership and mode are safe")
        except (OSError, ValueError) as exc:
            _check(checks, "config.permissions", "FAIL", str(exc))
    else:
        _check(checks, "config.permissions", "WARN", "fixture root: host ownership is represented by fixture metadata and is not certified")

    path_specs = (
        ("socket_parent", str(Path(config["socket_path"]).parent), "directory"),
        ("journal_parent", str(Path(config["journal_path"]).parent), "directory"),
        ("active_root", config["active_root"], "directory"),
        ("releases_root", config["releases_root"], "directory"),
        ("manifest_store_root", config["manifest_store_root"], "directory"),
        ("identity_env", config["identity_env_path"], "file"),
    )
    for name, configured_path, expected in path_specs:
        try:
            mapped = _host_path(configured_path, root)
        except ValueError as exc:
            _check(checks, f"path.{name}", "FAIL", str(exc), configured_path=configured_path)
            continue
        ok, message, metadata = _inspect_path(mapped, expect=expected)
        if ok and metadata is not None and expected == "directory":
            mode = stat.S_IMODE(metadata.st_mode)
            expected_gid = (config["socket_gid"] if config["socket_gid"] is not None else 0) if name == "socket_parent" else 0
            if mode & 0o022:
                ok = False
                message = f"directory must not be group/world writable (found mode {mode:04o})"
            elif metadata.st_uid != 0:
                ok = False
                message = f"directory must be root-owned (found UID {metadata.st_uid})"
            elif name == "socket_parent" and metadata.st_gid != expected_gid:
                ok = False
                message = f"socket directory must have configured GID {expected_gid} (found {metadata.st_gid})"
            elif name == "socket_parent" and mode != 0o750:
                ok = False
                message = f"socket directory must have mode 0750 (found {mode:04o})"
        if not ok and name == "socket_parent" and "does not exist" in message:
            _check(checks, f"path.{name}", "WARN", "systemd RuntimeDirectory may create this path when Supervisor starts", path=str(mapped))
            continue
        _check(
            checks,
            f"path.{name}",
            "PASS" if ok else "FAIL",
            message,
            path=str(mapped),
            mode=oct(stat.S_IMODE(metadata.st_mode)) if metadata else None,
        )

    try:
        journal_path = _host_path(config["journal_path"], root)
        ok, message, metadata = _inspect_path(journal_path, expect="file")
        if not ok and "does not exist" in message:
            _check(checks, "path.journal_file", "WARN", "Supervisor will create the promotion journal on first start", path=str(journal_path))
        elif ok and metadata is not None and (
            metadata.st_uid != 0 or metadata.st_gid != 0 or stat.S_IMODE(metadata.st_mode) != 0o600
        ):
            _check(checks, "path.journal_file", "FAIL", "journal database must be root:root mode 0600", path=str(journal_path))
        else:
            _check(checks, "path.journal_file", "PASS" if ok else "FAIL", message, path=str(journal_path))
    except ValueError as exc:
        _check(checks, "path.journal_file", "FAIL", str(exc))

    try:
        socket_path = _host_path(config["socket_path"], root)
        ok, message, metadata = _inspect_path(socket_path, expect="socket")
        if not ok and "does not exist" in message:
            _check(checks, "path.socket", "WARN", "Supervisor will create the IPC socket on first start", path=str(socket_path))
        elif ok and metadata is not None and (
            metadata.st_uid != 0
            or metadata.st_gid != (config["socket_gid"] if config["socket_gid"] is not None else 0)
            or stat.S_IMODE(metadata.st_mode) != 0o660
        ):
            _check(checks, "path.socket", "FAIL", "existing IPC socket must be root-owned, socket-group-owned and mode 0660", path=str(socket_path))
        elif ok:
            _check(checks, "path.socket", "WARN", "IPC socket already exists; preflight did not connect to or remove it", path=str(socket_path))
        else:
            _check(checks, "path.socket", "FAIL", message, path=str(socket_path))
    except ValueError as exc:
        _check(checks, "path.socket", "FAIL", str(exc))

    try:
        separated_paths = {
            "socket_parent": _host_path(str(Path(config["socket_path"]).parent), root),
            "journal_parent": _host_path(str(Path(config["journal_path"]).parent), root),
            "active_root": _host_path(config["active_root"], root),
            "releases_root": _host_path(config["releases_root"], root),
            "manifest_store_root": _host_path(config["manifest_store_root"], root),
            "identity_dir": _host_path(str(Path(config["identity_env_path"]).parent), root),
            "backend_data": _host_path("/var/lib/rava/data", root),
        }
        names = list(separated_paths)
        overlaps = []
        for index, left_name in enumerate(names):
            for right_name in names[index + 1:]:
                left = separated_paths[left_name]
                right = separated_paths[right_name]
                if left == right or left.is_relative_to(right) or right.is_relative_to(left):
                    overlaps.append(f"{left_name} overlaps {right_name}")
        _check(checks, "path.separation", "FAIL" if overlaps else "PASS",
               "; ".join(overlaps) if overlaps else "privilege-boundary paths are distinct and non-overlapping")
    except ValueError as exc:
        _check(checks, "path.separation", "FAIL", str(exc))

    try:
        identity_path = _host_path(config["identity_env_path"], root)
    except ValueError as exc:
        _check(checks, "identity.directory", "FAIL", str(exc))
        _check(checks, "identity.file", "FAIL", str(exc))
        return _report(checks)
    identity_dir = identity_path.parent
    for check_id, path, expected_gid, expected_mode, expect in (
        ("identity.directory", identity_dir, config["identity_gid"], 0o750, "directory"),
        ("identity.file", identity_path, config["identity_gid"], 0o640, "file"),
    ):
        ok, message, metadata = _inspect_path(path, expect=expect)
        if ok and metadata is not None:
            mode = stat.S_IMODE(metadata.st_mode)
            if metadata.st_uid != 0 or metadata.st_gid != expected_gid or mode != expected_mode:
                ok = False
                message = (
                    f"expected root:{expected_gid} mode {expected_mode:04o}; "
                    f"found {metadata.st_uid}:{metadata.st_gid} mode {mode:04o}"
                )
        _check(checks, check_id, "PASS" if ok else "FAIL", message, path=str(path))

    runtime_user = None
    runtime_group = None
    try:
        runtime_user = resolver("user", "rava-runtime")
        runtime_group = resolver("group", "rava-runtime")
        if runtime_user is None or runtime_group is None:
            raise KeyError("rava-runtime account or group is missing")
        if runtime_user.pw_gid != runtime_group.gr_gid or runtime_group.gr_gid != config["identity_gid"]:
            raise ValueError("rava-runtime primary GID must equal identity_gid")
        _check(checks, "account.runtime", "PASS", "rava-runtime account and group match configured identity GID")
    except (KeyError, LookupError, OSError, AttributeError, ValueError) as exc:
        _check(checks, "account.runtime", "FAIL", f"runtime account/group validation failed: {exc}")

    try:
        backend_env = _host_path("/etc/rava/backend.env", root)
        env_ok, env_message, env_meta = _inspect_path(backend_env, expect="file")
        if not env_ok and "does not exist" in env_message:
            _check(checks, "path.backend_env", "WARN", "optional backend environment file is absent", path=str(backend_env))
        elif not env_ok:
            _check(checks, "path.backend_env", "FAIL", env_message, path=str(backend_env))
        elif runtime_group is None or env_meta is None:
            _check(checks, "path.backend_env", "FAIL", "runtime group must resolve before validating backend environment file", path=str(backend_env))
        elif env_meta.st_uid != 0 or env_meta.st_gid != runtime_group.gr_gid or stat.S_IMODE(env_meta.st_mode) != 0o640:
            _check(checks, "path.backend_env", "FAIL", f"backend environment file must be root:{runtime_group.gr_gid} mode 0640; found {env_meta.st_uid}:{env_meta.st_gid} mode {stat.S_IMODE(env_meta.st_mode):04o}", path=str(backend_env))
        else:
            _check(checks, "path.backend_env", "PASS", "backend environment file ownership and mode are safe", path=str(backend_env))
        if not env_ok and "does not exist" in env_message:
            _check(checks, "path.backend_env_content", "WARN", "optional backend environment file is absent")
        elif env_ok:
            try:
                if backend_env.stat().st_size > 65_536:
                    raise ValueError("backend environment file exceeds 64 KiB")
                env_lines = backend_env.read_text(encoding="utf-8").splitlines()
                overrides = []
                for line in env_lines:
                    stripped = line.strip()
                    if not stripped or stripped.startswith(("#", ";")):
                        continue
                    key = stripped.split("=", 1)[0].strip()
                    if key.startswith("export "):
                        key = key[7:].strip()
                    if key == "RAVA_DB_PATH":
                        overrides.append(key)
                if overrides:
                    _check(checks, "path.backend_env_content", "FAIL",
                           "backend.env must not override the protected RAVA_DB_PATH setting")
                else:
                    _check(checks, "path.backend_env_content", "PASS",
                           "backend.env does not override the protected database path")
            except (OSError, UnicodeError, ValueError) as exc:
                _check(checks, "path.backend_env_content", "FAIL", f"cannot safely inspect backend.env: {exc}")
        else:
            _check(checks, "path.backend_env_content", "FAIL", env_message)
    except ValueError as exc:
        _check(checks, "path.backend_env", "FAIL", str(exc))
        _check(checks, "path.backend_env_content", "FAIL", str(exc))

    try:
        backend_data = _host_path("/var/lib/rava/data", root)
        data_ok, data_message, data_meta = _inspect_path(backend_data, expect="directory")
        if not data_ok:
            _check(checks, "path.backend_data", "FAIL", data_message, path=str(backend_data))
        elif runtime_user is None or runtime_group is None or data_meta is None:
            _check(checks, "path.backend_data", "FAIL", "runtime account/group must resolve before validating backend data ownership", path=str(backend_data))
        else:
            data_mode = stat.S_IMODE(data_meta.st_mode)
            if (
                data_meta.st_uid != runtime_user.pw_uid
                or data_meta.st_gid != runtime_group.gr_gid
                or data_mode not in (0o700, 0o750)
            ):
                _check(
                    checks,
                    "path.backend_data",
                    "FAIL",
                    f"backend data directory must be owned by rava-runtime:{runtime_group.gr_gid} with mode 0700 or 0750; found {data_meta.st_uid}:{data_meta.st_gid} mode {data_mode:04o}",
                    path=str(backend_data),
                )
            else:
                _check(checks, "path.backend_data", "PASS", "backend data directory is private to rava-runtime", path=str(backend_data))
    except ValueError as exc:
        _check(checks, "path.backend_data", "FAIL", str(exc))

    try:
        installer_group = resolver("group", "rava-installer")
        installer_user = resolver("user", "rava-installer")
        if installer_group is None or installer_user is None:
            raise KeyError("rava-installer account or group is missing")
        if installer_group.gr_gid != config["socket_gid"]:
            raise ValueError("rava-installer group GID must equal socket_gid")
        if installer_user.pw_uid not in config["allowed_installer_uids"]:
            raise ValueError("allowed_installer_uids must include the rava-installer UID")
        if installer_user.pw_gid != installer_group.gr_gid and installer_user.pw_name not in installer_group.gr_mem:
            raise ValueError("rava-installer must belong to the configured socket group")
        control_user = resolver("user", "rava-control")
        control_group = resolver("group", "rava-control")
        if control_user is None or control_group is None:
            raise KeyError("rava-control account or group is missing")
        for uid in config["allowed_installer_uids"]:
            allowed_user = resolver("user", uid)
            if allowed_user is None:
                raise KeyError(f"installer UID {uid} does not exist")
            if allowed_user.pw_gid != installer_group.gr_gid and allowed_user.pw_name not in installer_group.gr_mem:
                raise ValueError(f"allowed installer UID {uid} is not a member of the socket group")
        _check(checks, "account.installer", "PASS", "installer/control accounts, groups and configured IDs resolve")
    except (KeyError, LookupError, OSError, AttributeError, ValueError) as exc:
        _check(checks, "account.installer", "FAIL", f"installer identity validation failed: {exc}")

    unit_paths = {
        "backend": _host_path("/etc/systemd/system/rava-backend.service", root),
        "supervisor": _host_path("/etc/systemd/system/rava-supervisor.service", root),
    }
    if root == Path("/"):
        parent_paths = {Path(config_path).parent, Path("/run")}
        parent_paths.update(path.parent for path in unit_paths.values())
        for configured_path in (
            config["journal_path"],
            config["active_root"],
            config["releases_root"],
            config["manifest_store_root"],
            config["identity_env_path"],
            "/var/lib/rava/data",
        ):
            parent_paths.add(_host_path(configured_path, root).parent)
        ancestor_paths = set(parent_paths)
        for target in tuple(parent_paths):
            ancestor_paths.update(target.parents)
        parent_failures = []
        for parent in sorted(ancestor_paths, key=str):
            if parent == Path("/"):
                continue
            ok, message, metadata = _inspect_path(parent, expect="directory")
            if not ok:
                parent_failures.append(f"{parent}: {message}")
            elif metadata is not None and (metadata.st_uid != 0 or metadata.st_mode & 0o022):
                parent_failures.append(f"{parent}: ancestors must be root-owned and not group/world writable")
        _check(checks, "path.parent_chain", "FAIL" if parent_failures else "PASS",
               "; ".join(parent_failures) if parent_failures else "all critical path parents are root-owned and protected")
    else:
        _check(checks, "path.parent_chain", "WARN", "fixture root: host parent ownership cannot be certified")

    dropin_roots = (
        "/etc/systemd/system",
        "/run/systemd/system",
        "/usr/local/lib/systemd/system",
        "/usr/lib/systemd/system",
        "/lib/systemd/system",
        "/etc/systemd/system.control",
        "/run/systemd/system.control",
    )
    dropin_findings: list[str] = []
    for base in dropin_roots:
        try:
            base_path = _host_path(base, root)
        except ValueError as exc:
            dropin_findings.append(str(exc))
            continue
        if base == "/lib/systemd/system":
            lib_root = _host_path("/lib", root)
            try:
                if stat.S_ISLNK(lib_root.lstat().st_mode):
                    continue
            except FileNotFoundError:
                continue
        if not base_path.exists():
            continue
        base_ok, base_message, _ = _inspect_path(base_path, expect="directory")
        if not base_ok:
            dropin_findings.append(f"unsafe systemd unit search path {base}: {base_message}")
            continue
        for unit_name in (BACKEND_UNIT, SUPERVISOR_UNIT):
            dropin_dir = base_path / f"{unit_name}.d"
            try:
                dropin_meta = dropin_dir.lstat()
            except FileNotFoundError:
                continue
            except OSError as exc:
                dropin_findings.append(f"cannot inspect {dropin_dir}: {exc}")
                continue
            if not stat.S_ISDIR(dropin_meta.st_mode):
                dropin_findings.append(f"systemd drop-in path is not a real directory: {dropin_dir}")
                continue
            try:
                entries = list(dropin_dir.iterdir())
            except OSError as exc:
                dropin_findings.append(f"cannot read systemd drop-in directory {dropin_dir}: {exc}")
                continue
            for entry in entries:
                if entry.name.endswith(".conf"):
                    dropin_findings.append(f"unreviewed systemd drop-in exists: {entry}")
    _check(checks, "unit.dropins", "FAIL" if dropin_findings else "PASS",
           "; ".join(dropin_findings) if dropin_findings else "no systemd drop-in overrides were found")

    units: dict[str, dict[str, dict[str, list[str]]]] = {}
    for key, path in unit_paths.items():
        try:
            ok, message, _ = _inspect_path(path, expect="file")
            if not ok:
                raise ValueError(message)
            units[key] = _parse_unit(path)
            metadata = path.lstat()
            if metadata.st_uid != 0 or metadata.st_mode & 0o022:
                raise ValueError("unit file must be root-owned and not group/world writable")
            _check(checks, f"unit.{key}.syntax", "PASS", "unit file is root-owned, non-writable by group/others and structurally valid")
        except (OSError, UnicodeError, ValueError) as exc:
            _check(checks, f"unit.{key}.syntax", "FAIL", f"unit file validation failed: {exc}")

    if "backend" in units and "supervisor" in units:
        backend = units["backend"]
        supervisor = units["supervisor"]
        env_files = _values(backend, "Service", "EnvironmentFile")
        allowed_env_files = {"-/etc/rava/backend.env", config["identity_env_path"]}
        if (
            env_files
            and env_files[-1] == config["identity_env_path"]
            and env_files.count(config["identity_env_path"]) == 1
            and all(item in allowed_env_files for item in env_files)
        ):
            _check(checks, "unit.identity_binding", "PASS", "trusted runtime identity EnvironmentFile is loaded last")
        else:
            _check(checks, "unit.identity_binding", "FAIL", "trusted identity_env_path must be the final and only required backend EnvironmentFile")
        
        backend_binding_bad = []
        if _values(backend, "Service", "WorkingDirectory") != ["/var/lib/rava/active/current"]:
            backend_binding_bad.append("backend WorkingDirectory must be /var/lib/rava/active/current")
        if _values(backend, "Service", "ExecStart") != ["/usr/local/lib/rava/run_active_backend.py"]:
            backend_binding_bad.append("backend ExecStart must use the trusted active-release launcher")
        if _values(backend, "Service", "Environment") != ["RAVA_DB_PATH=/var/lib/rava/data/rava.sqlite3"]:
            backend_binding_bad.append("backend RAVA_DB_PATH must remain under the private data directory")
        _check(checks, "unit.backend_binding", "FAIL" if backend_binding_bad else "PASS",
               "; ".join(backend_binding_bad) if backend_binding_bad else "backend launcher, working directory and database path are bound to the approved layout")

        expected_config_path = Path(config_path).absolute()
        if root != Path("/"):
            try:
                expected_config_path = Path("/") / expected_config_path.relative_to(root).as_posix()
            except ValueError:
                expected_config_path = Path("/__invalid_config_path__")
        expected_supervisor_exec = (
            f"/usr/bin/python3 -m scripts.release.supervisor_service --config {expected_config_path}"
        )
        supervisor_binding_bad = []
        if _values(supervisor, "Service", "WorkingDirectory") != ["/usr/local/lib/rava"]:
            supervisor_binding_bad.append("Supervisor WorkingDirectory must be /usr/local/lib/rava")
        if _values(supervisor, "Service", "ExecStart") != [expected_supervisor_exec]:
            supervisor_binding_bad.append("Supervisor ExecStart must load the exact preflighted config path")
        _check(checks, "unit.supervisor_binding", "FAIL" if supervisor_binding_bad else "PASS",
               "; ".join(supervisor_binding_bad) if supervisor_binding_bad else "Supervisor launcher is bound to the preflighted configuration path")

        backend_allowed = {
            "Unit": {"Description", "After", "Wants"},
            "Service": {
                "Type", "User", "Group", "WorkingDirectory", "EnvironmentFile", "Environment", "ExecStart",
                "Restart", "RestartSec", "KillSignal", "TimeoutStopSec", "UMask", "NoNewPrivileges",
                "PrivateTmp", "ProtectSystem", "ProtectHome", "ProtectKernelTunables", "ProtectKernelModules",
                "ProtectControlGroups", "LockPersonality", "ProtectClock", "ProtectHostname", "ProtectProc",
                "ProcSubset", "RestrictSUIDSGID", "RestrictRealtime", "RestrictAddressFamilies",
                "SystemCallArchitectures", "SystemCallFilter", "ReadOnlyPaths", "ReadWritePaths",
                "CapabilityBoundingSet", "PrivateDevices", "ProtectKernelLogs",
                "RestrictNamespaces", "IPAddressDeny", "IPAddressAllow",
            },
        }
        backend_bad = _unapproved_directives(backend, backend_allowed)
        backend_required = {
            "Type": "simple",
            "User": "rava-runtime",
            "Group": "rava-runtime",
            "WorkingDirectory": "/var/lib/rava/active/current",
            "ExecStart": "/usr/local/lib/rava/run_active_backend.py",
            "Restart": "on-failure",
            "RestartSec": "3",
            "KillSignal": "SIGTERM",
            "TimeoutStopSec": "75s",
            "UMask": "0027",
            "NoNewPrivileges": "true",
            "PrivateTmp": "true",
            "ProtectSystem": "strict",
            "ProtectHome": "true",
            "ProtectKernelTunables": "true",
            "ProtectKernelModules": "true",
            "ProtectControlGroups": "true",
            "LockPersonality": "true",
            "ProtectClock": "true",
            "ProtectHostname": "true",
            "ProtectProc": "invisible",
            "ProcSubset": "pid",
            "RestrictSUIDSGID": "true",
            "RestrictRealtime": "true",
            "RestrictAddressFamilies": "AF_UNIX AF_INET AF_INET6",
            "SystemCallArchitectures": "native",
            "SystemCallFilter": "@system-service",
            "CapabilityBoundingSet": "",
            "PrivateDevices": "true",
            "ProtectKernelLogs": "true",
            "RestrictNamespaces": "true",
            "IPAddressDeny": "any",
            "IPAddressAllow": "localhost",
        }
        backend_bad.extend(
            f"{key}={value}" for key, value in backend_required.items()
            if _values(backend, "Service", key) != [value]
        )
        backend_writable = [item for value in _values(backend, "Service", "ReadWritePaths") for item in value.split()]
        if backend_writable != ["/var/lib/rava/data"]:
            backend_bad.append("backend ReadWritePaths must be limited to /var/lib/rava/data")
        backend_read_only = {item for value in _values(backend, "Service", "ReadOnlyPaths") for item in value.split()}
        required_read_only = {
            config["active_root"],
            config["releases_root"],
            config["manifest_store_root"],
            str(Path(config["releases_root"]).parent / "runtime"),
        }
        if not required_read_only.issubset(backend_read_only):
            backend_bad.append("backend ReadOnlyPaths must cover active, releases, manifests and runtime roots")
        if "network.target" not in _values(backend, "Unit", "After"):
            backend_bad.append("backend unit must start after network.target")

        if "[Install]" in backend:
            backend_bad.append("backend unit must not define [Install]")
        _check(checks, "unit.backend_hardening", "PASS" if not backend_bad else "FAIL",
               "backend unit hardening matches policy" if not backend_bad else "; ".join(backend_bad))

        supervisor_allowed = {
            "Unit": {"Description", "After", "Before"},
            "Service": {
                "Type", "User", "Group", "WorkingDirectory", "ExecStart", "Restart", "RestartSec",
                "KillSignal", "TimeoutStopSec", "UMask", "RuntimeDirectory", "RuntimeDirectoryMode",
                "NoNewPrivileges", "PrivateTmp", "ProtectSystem", "ProtectHome", "ProtectKernelTunables",
                "ProtectKernelModules", "ProtectControlGroups", "LockPersonality", "ProtectClock",
                "ProtectHostname", "ProtectProc", "ProcSubset", "RestrictSUIDSGID", "RestrictRealtime",
                "RestrictAddressFamilies", "SystemCallArchitectures", "SystemCallFilter", "ReadWritePaths",
                "CapabilityBoundingSet", "AmbientCapabilities", "PrivateDevices", "ProtectKernelLogs",
                "RestrictNamespaces", "IPAddressDeny", "IPAddressAllow",
            },
            "Install": {"WantedBy"},
        }
        supervisor_bad = _unapproved_directives(supervisor, supervisor_allowed)
        supervisor_required = {
            "Type": "simple",
            "User": "root",
            "Group": "root",
            "WorkingDirectory": "/usr/local/lib/rava",
            "Restart": "on-failure",
            "RestartSec": "2",
            "KillSignal": "SIGTERM",
            "TimeoutStopSec": "300s",
            "UMask": "0077",
            "NoNewPrivileges": "true",
            "PrivateTmp": "true",
            "ProtectSystem": "strict",
            "ProtectHome": "true",
            "ProtectKernelTunables": "true",
            "ProtectKernelModules": "true",
            "ProtectControlGroups": "true",
            "LockPersonality": "true",
            "ProtectClock": "true",
            "ProtectHostname": "true",
            "ProtectProc": "invisible",
            "ProcSubset": "pid",
            "RestrictSUIDSGID": "true",
            "RestrictRealtime": "true",
            "RestrictAddressFamilies": "AF_UNIX AF_INET AF_INET6",
            "SystemCallArchitectures": "native",
            "SystemCallFilter": "@system-service",
            "RuntimeDirectory": "rava",
            "RuntimeDirectoryMode": "0750",
            "CapabilityBoundingSet": "CAP_CHOWN",
            "AmbientCapabilities": "CAP_CHOWN",
            "PrivateDevices": "true",
            "ProtectKernelLogs": "true",
            "RestrictNamespaces": "true",
            "IPAddressDeny": "any",
            "IPAddressAllow": "localhost",
        }
        supervisor_bad.extend(
            f"{key}={value}" for key, value in supervisor_required.items()
            if _values(supervisor, "Service", key) != [value]
        )
        supervisor_writable = {item for value in _values(supervisor, "Service", "ReadWritePaths") for item in value.split()}
        required_supervisor_writable = {
            config["active_root"],
            str(Path(config["journal_path"]).parent),
            str(Path(config["identity_env_path"]).parent),
            str(Path(config["socket_path"]).parent),
        }
        if supervisor_writable != required_supervisor_writable:
            supervisor_bad.append("Supervisor ReadWritePaths must exactly match the configured activation/state directories")
        if "rava-backend.service" not in _values(supervisor, "Unit", "Before"):
            supervisor_bad.append("Supervisor must start before the backend unit")
        if "local-fs.target" not in _values(supervisor, "Unit", "After"):
            supervisor_bad.append("Supervisor must start after local-fs.target")

        supervisor_wanted_by = [item for value in _values(supervisor, "Install", "WantedBy") for item in value.split()]
        if supervisor_wanted_by != ["multi-user.target"]:
            supervisor_bad.append("Supervisor WantedBy must be exactly multi-user.target")
        # Shutdown-budget consistency: the Supervisor handles activation
        # synchronously, so SIGTERM cannot interrupt an in-flight request.
        # Worst case: effective drain + candidate start (60s) + candidate
        # health (32.5s) + rollback start (60s) + rollback health (32.5s).
        # The drain subprocess timeout is max(drain+5, 80): the 80s floor
        # covers the backend TimeoutStopSec=75s stop job plus margin, so a
        # 65-75s backend stop no longer spuriously times out into
        # resume(previous) while the stop job is still in flight. Reject
        # configs whose worst case exceeds the 300s Supervisor budget.
        drain_seconds = config.get("drain_timeout_seconds")
        if type(drain_seconds) is int:
            raw_worst_case = max(drain_seconds + 5, 80) + 60 + 32.5 + 60 + 32.5
            if raw_worst_case > 300:
                supervisor_bad.append(
                    f"configured drain_timeout_seconds={drain_seconds} has a raw subprocess "
                    f"worst case {raw_worst_case:.1f}s above Supervisor TimeoutStopSec=300s; "
                    "reduce drain_timeout_seconds or raise TimeoutStopSec with a reviewed budget"
                )
        _check(checks, "unit.supervisor_hardening", "PASS" if not supervisor_bad else "FAIL",
               "Supervisor unit hardening matches policy" if not supervisor_bad else "; ".join(supervisor_bad))

    systemctl = shutil.which("systemctl")
    if systemctl is None:
        _check(checks, "systemd.version", "FAIL", "systemctl is unavailable; systemd cannot be verified")
    else:
        try:
            version_result = _run_read_only(runner, [systemctl, "--version"])
            first_line = (getattr(version_result, "stdout", "") or "").splitlines()
            if getattr(version_result, "returncode", 1) == 0 and first_line and first_line[0].startswith("systemd "):
                _check(checks, "systemd.version", "PASS", "systemd version was detected", version=first_line[0])
            else:
                _check(checks, "systemd.version", "FAIL", "systemctl --version did not return a valid systemd version")
        except (OSError, subprocess.SubprocessError, ValueError) as exc:
            _check(checks, "systemd.version", "FAIL", f"systemd version inspection failed: {exc}")

    for key, unit_name in (("backend", BACKEND_UNIT), ("supervisor", SUPERVISOR_UNIT)):
        executable = systemctl
        if executable is None:
            _check(checks, f"systemd.{key}_enabled", "WARN", "systemctl is unavailable; boot enablement could not be inspected")
            continue
        try:
            result = _run_read_only(runner, [executable, "is-enabled", unit_name])
            state_lines = (getattr(result, "stdout", "") or "").strip().lower().splitlines()
            state = state_lines[0].strip() if state_lines else ""
            returncode = getattr(result, "returncode", 1)
            enabled_states = {"enabled", "enabled-runtime", "linked", "linked-runtime", "alias"}
            disabled_states = {"disabled", "static"}
            blocked_states = {"masked", "masked-runtime", "not-found", "bad", "indirect", "generated", "transient"}
            if state in blocked_states:
                _check(checks, f"systemd.{key}_enabled", "FAIL",
                       f"systemd unit is not activatable: {state}", state=state)
                continue
            if state in enabled_states or (not state and returncode == 0):
                enabled = True
            elif state in disabled_states:
                enabled = False
            else:
                _check(checks, f"systemd.{key}_enabled", "FAIL",
                       f"systemctl could not establish a trusted unit state: {state or returncode}", state=state)
                continue
            if key == "backend" and enabled:
                _check(checks, "systemd.backend_enabled", "FAIL", "backend unit is enabled for boot; only Supervisor may be enabled", state=state)
            elif key == "backend":
                _check(checks, "systemd.backend_enabled", "PASS", "backend unit is not enabled for unconditional boot", state=state)
            elif enabled:
                _check(checks, "systemd.supervisor_enabled", "PASS", "Supervisor unit is enabled for boot", state=state)
            else:
                _check(checks, "systemd.supervisor_enabled", "WARN", "Supervisor is not enabled; preflight will not enable it", state=state)
        except (OSError, subprocess.SubprocessError, ValueError) as exc:
            _check(checks, f"systemd.{key}_enabled", "FAIL", f"could not inspect unit enablement: {exc}")

    analyze = shutil.which("systemd-analyze")
    if analyze is None:
        _check(checks, "systemd.unit_verify", "WARN", "systemd-analyze is unavailable; unit verification was skipped")
    elif "backend" in units and "supervisor" in units:
        try:
            result = _run_read_only(
                runner,
                [analyze, "verify", str(unit_paths["supervisor"]), str(unit_paths["backend"])],
            )
            if getattr(result, "returncode", 1) == 0:
                _check(checks, "systemd.unit_verify", "PASS", "systemd-analyze verify accepted both unit files")
            else:
                _check(checks, "systemd.unit_verify", "FAIL", "systemd-analyze verify reported unit errors",
                       stderr=getattr(result, "stderr", "")[-2000:])
        except (OSError, subprocess.SubprocessError, ValueError) as exc:
            _check(checks, "systemd.unit_verify", "FAIL", f"systemd-analyze verification failed: {exc}")
    else:
        _check(checks, "systemd.unit_verify", "WARN", "unit files are missing; systemd-analyze verification was skipped")

    return _report(checks)


def _report(checks: list[dict[str, Any]]) -> dict[str, Any]:
    counts = {status.lower(): sum(1 for item in checks if item["status"] == status)
              for status in ("PASS", "WARN", "FAIL")}
    return {"schema": REPORT_SCHEMA, "summary": counts, "checks": checks}


def _render_text(report: dict[str, Any]) -> str:
    summary = report["summary"]
    lines = [f"Rava Host Preflight: PASS={summary['pass']} WARN={summary['warn']} FAIL={summary['fail']}"]
    for item in report["checks"]:
        lines.append(f"[{item['status']}] {item['id']}: {item['message']}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Read-only Rava Linux host preflight")
    parser.add_argument("--config", type=Path, default=Path("/etc/rava/supervisor.json"))
    parser.add_argument("--root", type=Path, default=Path("/"))
    parser.add_argument("--json", action="store_true", dest="json_output")
    args = parser.parse_args(argv)
    config_path = args.config
    if args.root != Path("/") and config_path == Path("/etc/rava/supervisor.json"):
        config_path = _host_path(str(config_path), args.root)
    report = run_preflight(config_path, root=args.root)
    print(json.dumps(report, indent=2, sort_keys=True) if args.json_output else _render_text(report))
    return 1 if report["summary"]["fail"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
