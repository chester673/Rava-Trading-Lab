from __future__ import annotations

import json
import os
import subprocess
import shutil
import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from scripts.release.host_preflight import run_preflight  # noqa: E402


def _config() -> dict:
    return {
        "schema": "rava.supervisor-config/v1",
        "socket_path": "/run/rava/supervisor.sock",
        "allowed_installer_uids": [1001],
        "socket_gid": 1002,
        "journal_path": "/var/lib/rava/state/promotion-journal.db",
        "active_root": "/var/lib/rava/active",
        "releases_root": "/var/lib/rava/releases",
        "manifest_store_root": "/var/lib/rava/manifests",
        "identity_env_path": "/var/lib/rava/runtime-identity/runtime.env",
        "identity_gid": 1003,
        "unit_name": "rava-backend.service",
        "health_url": "http://127.0.0.1:8000/health",
        "drain_timeout_seconds": 60,
    }


def _write_config(root: Path) -> Path:
    config_path = root / "etc/rava/supervisor.json"
    config_path.parent.mkdir(parents=True)
    config_path.write_text(json.dumps(_config()), encoding="utf-8")
    return config_path


def _command_runner(args, **kwargs):
    return subprocess.CompletedProcess(args, 1, stdout="", stderr="fixture: disabled")


def test_preflight_reports_symlink_ancestor_as_failure_without_following_it(tmp_path: Path) -> None:
    root = tmp_path / "host"
    root.mkdir()
    config_path = _write_config(root)
    outside = tmp_path / "outside"
    outside.mkdir()
    (root / "var/lib/rava").mkdir(parents=True)
    (root / "var/lib/rava/active").symlink_to(outside, target_is_directory=True)

    report = run_preflight(
        config_path,
        root=root,
        command_runner=_command_runner,
        account_resolver=lambda kind, value: None,
    )

    active_check = next(check for check in report["checks"] if check["id"] == "path.active_root")
    assert active_check["status"] == "FAIL"
    assert report["summary"]["fail"] >= 1


def test_preflight_returns_structured_failure_for_invalid_supervisor_config(tmp_path: Path) -> None:
    root = tmp_path / "host"
    root.mkdir()
    config_path = _write_config(root)
    invalid = _config()
    invalid["allowed_installer_uids"] = [1001, 1001]
    config_path.write_text(json.dumps(invalid), encoding="utf-8")

    report = run_preflight(
        config_path,
        root=root,
        command_runner=_command_runner,
        account_resolver=lambda kind, value: None,
    )

    config_check = next(check for check in report["checks"] if check["id"] == "config.schema")
    assert config_check["status"] == "FAIL"
    assert report["summary"]["fail"] >= 1

def test_preflight_rejects_group_or_world_writable_state_directory(tmp_path: Path) -> None:
    root = tmp_path / "host"
    root.mkdir()
    config_path = _write_config(root)
    active = root / "var/lib/rava/active"
    active.mkdir(parents=True)
    active.chmod(0o777)

    report = run_preflight(
        config_path,
        root=root,
        command_runner=_command_runner,
        account_resolver=lambda kind, value: None,
    )

    active_check = next(check for check in report["checks"] if check["id"] == "path.active_root")
    assert active_check["status"] == "FAIL"
    assert "writable" in active_check["message"].lower()

def _write_units(root: Path, config: dict, *, backend_read_write: str = "/var/lib/rava/data") -> None:
    unit_dir = root / "etc/systemd/system"
    unit_dir.mkdir(parents=True)
    (unit_dir / "rava-backend.service").write_text(
        "[Unit]\nDescription=Backend\nAfter=network.target\nWants=network.target\n\n"
        "[Service]\nType=simple\nUser=rava-runtime\nGroup=rava-runtime\n"
        "WorkingDirectory=/var/lib/rava/active/current\n"
        "EnvironmentFile=-/etc/rava/backend.env\n"
        f"EnvironmentFile={config['identity_env_path']}\n"
        "Environment=RAVA_DB_PATH=/var/lib/rava/data/rava.sqlite3\n"
        "ExecStart=/usr/local/lib/rava/run_active_backend.py\n"
        "Restart=on-failure\nRestartSec=3\nKillSignal=SIGTERM\nTimeoutStopSec=75s\nUMask=0027\n"
        "NoNewPrivileges=true\nPrivateTmp=true\nProtectSystem=strict\nProtectHome=true\n"
        "ProtectKernelTunables=true\nProtectKernelModules=true\nProtectControlGroups=true\n"
        "LockPersonality=true\nProtectClock=true\nProtectHostname=true\nProtectProc=invisible\n"
        "ProcSubset=pid\nRestrictSUIDSGID=true\nRestrictRealtime=true\n"
        "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6\nSystemCallArchitectures=native\n"
        "SystemCallFilter=@system-service\n"
        "CapabilityBoundingSet=\nPrivateDevices=true\nProtectKernelLogs=true\n"
        "RestrictNamespaces=true\nIPAddressDeny=any\nIPAddressAllow=localhost\n"
        "ReadOnlyPaths=/var/lib/rava/releases /var/lib/rava/active /var/lib/rava/manifests /var/lib/rava/runtime\n"
        f"ReadWritePaths={backend_read_write}\n",
        encoding="utf-8",
    )
    (unit_dir / "rava-supervisor.service").write_text(
        "[Unit]\nDescription=Supervisor\nBefore=rava-backend.service\nAfter=local-fs.target\n\n"
        "[Service]\nType=simple\nUser=root\nGroup=root\n"
        "WorkingDirectory=/usr/local/lib/rava\n"
        "ExecStart=/usr/bin/python3 -m scripts.release.supervisor_service --config /etc/rava/supervisor.json\n"
        "Restart=on-failure\nRestartSec=2\nKillSignal=SIGTERM\nTimeoutStopSec=300s\nUMask=0077\n"
        "RuntimeDirectory=rava\nRuntimeDirectoryMode=0750\n"
        "NoNewPrivileges=true\nPrivateTmp=true\nProtectSystem=strict\nProtectHome=true\n"
        "ProtectKernelTunables=true\nProtectKernelModules=true\nProtectControlGroups=true\n"
        "LockPersonality=true\nProtectClock=true\nProtectHostname=true\nProtectProc=invisible\n"
        "ProcSubset=pid\nRestrictSUIDSGID=true\nRestrictRealtime=true\n"
        "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6\nSystemCallArchitectures=native\n"
        "SystemCallFilter=@system-service\n"
        "CapabilityBoundingSet=CAP_CHOWN\nAmbientCapabilities=CAP_CHOWN\nPrivateDevices=true\n"
        "ProtectKernelLogs=true\nRestrictNamespaces=true\nIPAddressDeny=any\nIPAddressAllow=localhost\n"
        "ReadWritePaths=/var/lib/rava/active /var/lib/rava/state /var/lib/rava/runtime-identity /run/rava\n\n"
        "[Install]\nWantedBy=multi-user.target\n",
        encoding="utf-8",
    )

def test_preflight_rejects_backend_writable_paths_outside_persistent_data(tmp_path: Path) -> None:
    root = tmp_path / "host"
    root.mkdir()
    config = _config()
    config_path = _write_config(root)
    _write_units(root, config, backend_read_write="/var/lib/rava/data /etc")
    
    report = run_preflight(
        config_path,
        root=root,
        command_runner=_command_runner,
        account_resolver=lambda kind, value: None,
    )

    hardening = next(check for check in report["checks"] if check["id"] == "unit.backend_hardening")
    assert hardening["status"] == "FAIL"
    assert "limited to" in hardening["message"].lower()

def test_preflight_reports_traversal_path_as_failure_without_crashing(tmp_path: Path) -> None:
    root = tmp_path / "host"
    root.mkdir()
    config = _config()
    config["identity_env_path"] = "/var/lib/rava/../etc/runtime.env"
    config_path = root / "etc/rava/supervisor.json"
    config_path.parent.mkdir(parents=True)
    config_path.write_text(json.dumps(config), encoding="utf-8")

    report = run_preflight(
        config_path,
        root=root,
        command_runner=_command_runner,
        account_resolver=lambda kind, value: None,
    )

    identity_check = next(check for check in report["checks"] if check["id"] == "path.identity_env")
    assert identity_check["status"] == "FAIL"
    assert report["schema"] == "rava.host-preflight/v1"

def test_preflight_treats_static_backend_unit_as_not_boot_enabled(tmp_path: Path) -> None:
    root = tmp_path / "host"
    root.mkdir()
    config = _config()
    config_path = _write_config(root)
    _write_units(root, config)

    def runner(args, **kwargs):
        if args[1:] == ["--version"]:
            return subprocess.CompletedProcess(args, 0, stdout="systemd 255\n", stderr="")
        if args[1:] == ["is-enabled", "rava-backend.service"]:
            return subprocess.CompletedProcess(args, 0, stdout="static\n", stderr="")
        if args[1:] == ["is-enabled", "rava-supervisor.service"]:
            return subprocess.CompletedProcess(args, 1, stdout="disabled\n", stderr="")
        if args[1] == "verify":
            return subprocess.CompletedProcess(args, 0, stdout="", stderr="")
        raise AssertionError(f"unexpected preflight command: {args}")

    report = run_preflight(
        config_path,
        root=root,
        command_runner=runner,
        account_resolver=lambda kind, value: None,
    )

    backend_enabled = next(check for check in report["checks"] if check["id"] == "systemd.backend_enabled")
    assert backend_enabled["status"] == "PASS"
    assert "not enabled" in backend_enabled["message"].lower()

def test_preflight_executes_only_read_only_systemd_commands(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import scripts.release.host_preflight as preflight_module

    root = tmp_path / "host"
    root.mkdir()
    config = _config()
    config_path = _write_config(root)
    _write_units(root, config)
    monkeypatch.setattr(preflight_module.shutil, "which", lambda name: f"/usr/bin/{name}")
    calls = []

    def runner(args, **kwargs):
        calls.append((args, kwargs))
        if args[1:] == ["--version"]:
            return subprocess.CompletedProcess(args, 0, stdout="systemd 255\n", stderr="")
        if args[1:] == ["is-enabled", "rava-backend.service"]:
            return subprocess.CompletedProcess(args, 1, stdout="disabled\n", stderr="")
        if args[1:] == ["is-enabled", "rava-supervisor.service"]:
            return subprocess.CompletedProcess(args, 0, stdout="enabled\n", stderr="")
        if args[1] == "verify":
            return subprocess.CompletedProcess(args, 0, stdout="", stderr="")
        raise AssertionError(f"unexpected command: {args}")

    run_preflight(
        config_path,
        root=root,
        command_runner=runner,
        account_resolver=lambda kind, value: None,
    )

    assert [call[0][1:] for call in calls] == [
        ["--version"],
        ["is-enabled", "rava-backend.service"],
        ["is-enabled", "rava-supervisor.service"],
        ["verify", str(root / "etc/systemd/system/rava-supervisor.service"),
         str(root / "etc/systemd/system/rava-backend.service")],
    ]
    assert all(call[1]["shell"] is False and call[1]["timeout"] == 15 for call in calls)

def test_preflight_cli_emits_json_and_nonzero_exit_for_failures(tmp_path: Path, capsys) -> None:
    import scripts.release.host_preflight as preflight_module

    config_path = tmp_path / "supervisor.json"
    invalid = _config()
    invalid["allowed_installer_uids"] = [1001, 1001]
    config_path.write_text(json.dumps(invalid), encoding="utf-8")

    exit_code = preflight_module.main(["--config", str(config_path), "--json"])

    output = json.loads(capsys.readouterr().out)
    assert exit_code == 1
    assert output["schema"] == "rava.host-preflight/v1"
    assert output["summary"]["fail"] >= 1

def test_preflight_rejects_symlinked_journal_database(tmp_path: Path) -> None:
    root = tmp_path / "host"
    root.mkdir()
    config_path = _write_config(root)
    journal_parent = root / "var/lib/rava/state"
    journal_parent.mkdir(parents=True)
    outside = tmp_path / "outside-journal.db"
    outside.write_text("not a database", encoding="utf-8")
    (journal_parent / "promotion-journal.db").symlink_to(outside)

    report = run_preflight(
        config_path,
        root=root,
        command_runner=_command_runner,
        account_resolver=lambda kind, value: None,
    )

    journal_check = next(check for check in report["checks"] if check["id"] == "path.journal_file")
    assert journal_check["status"] == "FAIL"


def test_preflight_rejects_overlapping_privilege_boundary_paths(tmp_path: Path) -> None:
    root = tmp_path / "host"
    root.mkdir()
    config = _config()
    config["releases_root"] = config["active_root"]
    config_path = root / "etc/rava/supervisor.json"
    config_path.parent.mkdir(parents=True)
    config_path.write_text(json.dumps(config), encoding="utf-8")

    report = run_preflight(
        config_path,
        root=root,
        command_runner=_command_runner,
        account_resolver=lambda kind, value: None,
    )

    separation = next(check for check in report["checks"] if check["id"] == "path.separation")
    assert separation["status"] == "FAIL"


def test_preflight_rejects_unreviewed_systemd_drop_ins(tmp_path: Path) -> None:
    root = tmp_path / "host"
    root.mkdir()
    config = _config()
    config_path = _write_config(root)
    _write_units(root, config)
    dropin_dir = root / "etc/systemd/system/rava-backend.service.d"
    dropin_dir.mkdir(parents=True)
    (dropin_dir / "override.conf").write_text("[Service]\nUser=root\n", encoding="utf-8")

    report = run_preflight(
        config_path,
        root=root,
        command_runner=_command_runner,
        account_resolver=lambda kind, value: None,
    )

    dropins = next(check for check in report["checks"] if check["id"] == "unit.dropins")
    assert dropins["status"] == "FAIL"


def test_preflight_does_not_treat_systemctl_errors_as_disabled_units(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import scripts.release.host_preflight as preflight_module

    root = tmp_path / "host"
    root.mkdir()
    config = _config()
    config_path = _write_config(root)
    _write_units(root, config)
    monkeypatch.setattr(preflight_module.shutil, "which", lambda name: f"/usr/bin/{name}")

    def runner(args, **kwargs):
        if args[1:] == ["--version"]:
            return subprocess.CompletedProcess(args, 0, stdout="systemd 255\n", stderr="")
        if args[1:] == ["is-enabled", "rava-backend.service"]:
            return subprocess.CompletedProcess(args, 1, stdout="", stderr="Failed to connect to bus")
        if args[1:] == ["is-enabled", "rava-supervisor.service"]:
            return subprocess.CompletedProcess(args, 1, stdout="disabled\n", stderr="")
        if args[1] == "verify":
            return subprocess.CompletedProcess(args, 0, stdout="", stderr="")
        raise AssertionError(f"unexpected command: {args}")

    report = run_preflight(
        config_path,
        root=root,
        command_runner=runner,
        account_resolver=lambda kind, value: None,
    )

    backend_enabled = next(check for check in report["checks"] if check["id"] == "systemd.backend_enabled")
    assert backend_enabled["status"] == "FAIL"

def test_preflight_rejects_unsafe_backend_data_directory(tmp_path: Path) -> None:
    root = tmp_path / "host"
    root.mkdir()
    config = _config()
    config["identity_gid"] = os.getgid()
    config_path = root / "etc/rava/supervisor.json"
    config_path.parent.mkdir(parents=True)
    config_path.write_text(json.dumps(config), encoding="utf-8")
    data_dir = root / "var/lib/rava/data"
    data_dir.mkdir(parents=True)
    data_dir.chmod(0o777)
    runtime_user = SimpleNamespace(pw_uid=os.getuid(), pw_gid=os.getgid(), pw_name="rava-runtime")
    runtime_group = SimpleNamespace(gr_gid=os.getgid())

    def resolver(kind, value):
        if kind == "user" and value == "rava-runtime":
            return runtime_user
        if kind == "group" and value == "rava-runtime":
            return runtime_group
        return None

    report = run_preflight(
        config_path,
        root=root,
        command_runner=_command_runner,
        account_resolver=resolver,
    )

    data_check = next(check for check in report["checks"] if check["id"] == "path.backend_data")
    assert data_check["status"] == "FAIL"
    assert "mode" in data_check["message"].lower()


def test_preflight_rejects_indirect_backend_enablement(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import scripts.release.host_preflight as preflight_module

    root = tmp_path / "host"
    root.mkdir()
    config = _config()
    config_path = _write_config(root)
    _write_units(root, config)
    monkeypatch.setattr(preflight_module.shutil, "which", lambda name: f"/usr/bin/{name}")

    def runner(args, **kwargs):
        if args[1:] == ["--version"]:
            return subprocess.CompletedProcess(args, 0, stdout="systemd 255\n", stderr="")
        if args[1:] == ["is-enabled", "rava-backend.service"]:
            return subprocess.CompletedProcess(args, 0, stdout="indirect\n", stderr="")
        if args[1:] == ["is-enabled", "rava-supervisor.service"]:
            return subprocess.CompletedProcess(args, 1, stdout="disabled\n", stderr="")
        if args[1] == "verify":
            return subprocess.CompletedProcess(args, 0, stdout="", stderr="")
        raise AssertionError(f"unexpected command: {args}")

    report = run_preflight(
        config_path,
        root=root,
        command_runner=runner,
        account_resolver=lambda kind, value: None,
    )

    backend_enabled = next(check for check in report["checks"] if check["id"] == "systemd.backend_enabled")
    assert backend_enabled["status"] == "FAIL"

def test_preflight_rejects_configured_backend_and_supervisor_unit_mismatch(tmp_path: Path) -> None:
    root = tmp_path / "host"
    root.mkdir()
    config = _config()
    config["unit_name"] = "rava-other.service"
    config_path = root / "etc/rava/supervisor.json"
    config_path.parent.mkdir(parents=True)
    config_path.write_text(json.dumps(config), encoding="utf-8")
    _write_units(root, config)
    supervisor_unit = root / "etc/systemd/system/rava-supervisor.service"
    supervisor_unit.write_text(
        supervisor_unit.read_text(encoding="utf-8").replace(
            "--config /etc/rava/supervisor.json", "--config /etc/rava/other.json"
        ),
        encoding="utf-8",
    )

    report = run_preflight(
        config_path,
        root=root,
        command_runner=_command_runner,
        account_resolver=lambda kind, value: None,
    )

    config_binding = next(check for check in report["checks"] if check["id"] == "config.unit_name")
    supervisor_binding = next(check for check in report["checks"] if check["id"] == "unit.supervisor_binding")
    assert config_binding["status"] == "FAIL"
    assert supervisor_binding["status"] == "FAIL"

def test_preflight_requires_runtime_identity_environment_file_last(tmp_path: Path) -> None:
    root = tmp_path / "host"
    root.mkdir()
    config = _config()
    config_path = _write_config(root)
    _write_units(root, config)
    backend_unit = root / "etc/systemd/system/rava-backend.service"
    backend_unit.write_text(
        backend_unit.read_text(encoding="utf-8") + "EnvironmentFile=/etc/rava/override.env\n",
        encoding="utf-8",
    )

    report = run_preflight(
        config_path,
        root=root,
        command_runner=_command_runner,
        account_resolver=lambda kind, value: None,
    )

    binding = next(check for check in report["checks"] if check["id"] == "unit.identity_binding")
    assert binding["status"] == "FAIL"

def test_preflight_rejects_backend_launcher_or_working_directory_override(tmp_path: Path) -> None:
    root = tmp_path / "host"
    root.mkdir()
    config = _config()
    config_path = _write_config(root)
    _write_units(root, config)
    backend_unit = root / "etc/systemd/system/rava-backend.service"
    backend_unit.write_text(
        backend_unit.read_text(encoding="utf-8").replace(
            "ExecStart=/usr/local/lib/rava/run_active_backend.py",
            "ExecStart=/bin/sh -c id",
        ),
        encoding="utf-8",
    )

    report = run_preflight(
        config_path,
        root=root,
        command_runner=_command_runner,
        account_resolver=lambda kind, value: None,
    )

    binding = next(check for check in report["checks"] if check["id"] == "unit.backend_binding")
    assert binding["status"] == "FAIL"

def test_preflight_rejects_database_path_override_in_backend_env(tmp_path: Path) -> None:
    root = tmp_path / "host"
    root.mkdir()
    config = _config()
    config_path = _write_config(root)
    _write_units(root, config)
    backend_env = root / "etc/rava/backend.env"
    backend_env.parent.mkdir(parents=True, exist_ok=True)
    backend_env.write_text("RAVA_DB_PATH=/etc/passwd\n", encoding="utf-8")
    backend_env.chmod(0o640)

    report = run_preflight(
        config_path,
        root=root,
        command_runner=_command_runner,
        account_resolver=lambda kind, value: None,
    )

    env_content = next(check for check in report["checks"] if check["id"] == "path.backend_env_content")
    assert env_content["status"] == "FAIL"
    assert "RAVA_DB_PATH" in env_content["message"]

def test_preflight_checks_backend_and_supervisor_unit_ordering(tmp_path: Path) -> None:
    root = tmp_path / "host"
    root.mkdir()
    config = _config()
    config_path = _write_config(root)
    _write_units(root, config)
    backend_unit = root / "etc/systemd/system/rava-backend.service"
    supervisor_unit = root / "etc/systemd/system/rava-supervisor.service"
    backend_unit.write_text(
        backend_unit.read_text(encoding="utf-8").replace("After=network.target", "After=local-fs.target"),
        encoding="utf-8",
    )
    supervisor_unit.write_text(
        supervisor_unit.read_text(encoding="utf-8").replace("After=local-fs.target", "After=network.target"),
        encoding="utf-8",
    )

    report = run_preflight(
        config_path,
        root=root,
        command_runner=_command_runner,
        account_resolver=lambda kind, value: None,
    )

    backend_hardening = next(check for check in report["checks"] if check["id"] == "unit.backend_hardening")
    supervisor_hardening = next(check for check in report["checks"] if check["id"] == "unit.supervisor_hardening")
    assert backend_hardening["status"] == "FAIL"
    assert supervisor_hardening["status"] == "FAIL"

def test_preflight_rejects_unapproved_service_execution_directives(tmp_path: Path) -> None:
    root = tmp_path / "host"
    root.mkdir()
    config = _config()
    config_path = _write_config(root)
    _write_units(root, config)
    backend_unit = root / "etc/systemd/system/rava-backend.service"
    supervisor_unit = root / "etc/systemd/system/rava-supervisor.service"
    backend_unit.write_text(
        backend_unit.read_text(encoding="utf-8").replace(
            "ExecStart=/usr/local/lib/rava/run_active_backend.py\n",
            "ExecStart=/usr/local/lib/rava/run_active_backend.py\nExecStartPre=/bin/sh -c id\n",
        ),
        encoding="utf-8",
    )
    supervisor_unit.write_text(
        supervisor_unit.read_text(encoding="utf-8").replace(
            "ExecStart=/usr/bin/python3 -m scripts.release.supervisor_service --config /etc/rava/supervisor.json\n",
            "ExecStart=/usr/bin/python3 -m scripts.release.supervisor_service --config /etc/rava/supervisor.json\nExecStartPre=/bin/sh -c id\n",
        ),
        encoding="utf-8",
    )

    report = run_preflight(
        config_path,
        root=root,
        command_runner=_command_runner,
        account_resolver=lambda kind, value: None,
    )

    backend_hardening = next(check for check in report["checks"] if check["id"] == "unit.backend_hardening")
    supervisor_hardening = next(check for check in report["checks"] if check["id"] == "unit.supervisor_hardening")
    assert backend_hardening["status"] == "FAIL"
    assert supervisor_hardening["status"] == "FAIL"

def test_preflight_requires_supervisor_enabled_only_for_multi_user_target(tmp_path: Path) -> None:
    root = tmp_path / "host"
    root.mkdir()
    config = _config()
    config_path = _write_config(root)
    _write_units(root, config)
    supervisor_unit = root / "etc/systemd/system/rava-supervisor.service"
    supervisor_unit.write_text(
        supervisor_unit.read_text(encoding="utf-8").replace(
            "WantedBy=multi-user.target", "WantedBy=multi-user.target\nWantedBy=graphical.target"
        ),
        encoding="utf-8",
    )

    report = run_preflight(
        config_path,
        root=root,
        command_runner=_command_runner,
        account_resolver=lambda kind, value: None,
    )

    supervisor_hardening = next(check for check in report["checks"] if check["id"] == "unit.supervisor_hardening")
    assert supervisor_hardening["status"] == "FAIL"

def test_shipped_systemd_units_match_the_preflight_contract(tmp_path: Path) -> None:
    repository = Path(__file__).resolve().parents[2]
    root = tmp_path / "host"
    config_path = root / "etc/rava/supervisor.json"
    unit_dir = root / "etc/systemd/system"
    config_path.parent.mkdir(parents=True)
    unit_dir.mkdir(parents=True)
    shutil.copyfile(repository / "deploy/systemd/supervisor.example.json", config_path)
    shutil.copyfile(repository / "deploy/systemd/rava-backend.service", unit_dir / "rava-backend.service")
    shutil.copyfile(repository / "deploy/systemd/rava-supervisor.service", unit_dir / "rava-supervisor.service")

    report = run_preflight(
        config_path,
        root=root,
        command_runner=_command_runner,
        account_resolver=lambda kind, value: None,
    )

    for check_id in (
        "config.unit_name",
        "unit.backend_hardening",
        "unit.backend_binding",
        "unit.identity_binding",
        "unit.supervisor_hardening",
        "unit.supervisor_binding",
        "unit.dropins",
    ):
        check = next(item for item in report["checks"] if item["id"] == check_id)
        assert check["status"] == "PASS", f"{check_id}: {check['message']}"



def test_preflight_rejects_unknown_runtime_directory_group_directive(tmp_path: Path) -> None:
    # RuntimeDirectoryGroup is not a valid systemd.exec(5) directive on
    # supported systemd versions (verified with systemd-analyze on 255);
    # the socket group is enforced by the Supervisor itself via chown.
    root = tmp_path / "host"
    root.mkdir()
    config = _config()
    config_path = _write_config(root)
    _write_units(root, config)
    supervisor_unit = root / "etc/systemd/system/rava-supervisor.service"
    supervisor_unit.write_text(
        supervisor_unit.read_text(encoding="utf-8").replace(
            "RuntimeDirectoryMode=0750\n",
            "RuntimeDirectoryMode=0750\nRuntimeDirectoryGroup=rava-installer\n",
        ),
        encoding="utf-8",
    )

    report = run_preflight(
        config_path,
        root=root,
        command_runner=_command_runner,
        account_resolver=lambda kind, value: None,
    )

    hardening = next(check for check in report["checks"] if check["id"] == "unit.supervisor_hardening")
    assert hardening["status"] == "FAIL"


def test_preflight_rejects_drain_timeout_that_exceeds_supervisor_stop_budget(tmp_path: Path) -> None:
    # drain=600 (schema maximum) has raw subprocess worst case
    # 605 + 60 + 32.5 + 60 + 32.5 = 790s, far above TimeoutStopSec=300s.
    # Preflight must FAIL supervisor hardening instead of relying on the
    # implicit backend stop-job bound (75s) which a unit change could weaken.
    root = tmp_path / "host"
    root.mkdir()
    config = _config()
    config["drain_timeout_seconds"] = 600
    config_path = root / "etc/rava/supervisor.json"
    config_path.parent.mkdir(parents=True)
    config_path.write_text(json.dumps(config), encoding="utf-8")
    _write_units(root, config)

    report = run_preflight(
        config_path,
        root=root,
        command_runner=_command_runner,
        account_resolver=lambda kind, value: None,
    )

    hardening = next(check for check in report["checks"] if check["id"] == "unit.supervisor_hardening")
    assert hardening["status"] == "FAIL"
    assert "drain_timeout_seconds" in hardening["message"]


def test_preflight_accepts_shipped_drain_within_supervisor_stop_budget(tmp_path: Path) -> None:
    # Shipped drain=60: raw worst case max(65,80)+60+32.5+60+32.5=265s < 300s.
    root = tmp_path / "host"
    root.mkdir()
    config = _config()
    assert config["drain_timeout_seconds"] == 60
    config_path = _write_config(root)
    _write_units(root, config)

    report = run_preflight(
        config_path,
        root=root,
        command_runner=_command_runner,
        account_resolver=lambda kind, value: None,
    )

    hardening = next(check for check in report["checks"] if check["id"] == "unit.supervisor_hardening")
    assert hardening["status"] == "PASS", hardening["message"]
