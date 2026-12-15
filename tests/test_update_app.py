import json
import subprocess
from pathlib import Path

import pytest

import scripts.update_app as ua


def _patch_main_runtime(
    monkeypatch,
    calls,
    venv_bin="X",
    cron_marker=None,
    compose_services=None,
    project_name="utbildningsintyg-test",
):
    # Låt testet styra miljön utan att läsa värdens .env-filer.
    monkeypatch.setattr(ua, "_load_project_environment", lambda _root: None)
    monkeypatch.setenv("DEV_MODE", "false")
    if compose_services is None:
        compose_services = (
            "app",
            "expiry_reminder",
            "postgres",
        )

    def fake_run(cmd, check=True, **kwargs):
        calls.append((list(cmd), kwargs.get("cwd")))
        if list(cmd)[-3:] == ["config", "--format", "json"]:
            services = {service_name: {} for service_name in compose_services}
            config = {"name": project_name, "services": services}
            return subprocess.CompletedProcess(cmd, 0, json.dumps(config), "")
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(ua, "_run", fake_run)
    monkeypatch.setattr(ua, "_build_venv_command", lambda root, a, b: [venv_bin])
    monkeypatch.setattr(ua, "_find_requirements", lambda root: [])
    monkeypatch.setenv("ENABLE_OS_UPGRADE", "false")
    if cron_marker is None:
        monkeypatch.setattr(ua, "_ensure_expiry_reminder_cron", lambda root: None)
    else:
        monkeypatch.setattr(
            ua,
            "_ensure_expiry_reminder_cron",
            lambda root: calls.append(([cron_marker], root)),
        )

    def fake_popen(cmd, **kwargs):
        calls.append((list(cmd), kwargs.get("cwd")))
        return type(
            "P", (), {"terminate": lambda self: None, "wait": lambda self: None}
        )()

    monkeypatch.setattr(subprocess, "Popen", fake_popen)
    monkeypatch.setattr(ua.time, "sleep", lambda *_: None)


def _index_of_command(calls, expected_command):
    for index, (command, _) in enumerate(calls):
        if command == expected_command:
            return index
    raise AssertionError(f"Kommandot hittades inte: {expected_command}")


def _find_command_prefix(calls, prefix):
    for command, _ in calls:
        if command[: len(prefix)] == prefix:
            return command
    raise AssertionError(f"Kommandoprefix hittades inte: {prefix}")


def test_find_requirements_skips_virtualenv(tmp_path):
    # root has one requirements and one inside venv which should be ignored
    r1 = tmp_path / "requirements.txt"
    r1.write_text("flask\n")
    venv_req = tmp_path / "venv" / "requirements.txt"
    venv_req.parent.mkdir()
    venv_req.write_text("ignored\n")

    found = ua._find_requirements(tmp_path)
    assert found == [r1]


def test_build_venv_command_prefers_unix_layout_on_posix(tmp_path):
    root = tmp_path
    for v in ("venv", ".venv"):
        (root / v / "bin").mkdir(parents=True, exist_ok=True)
        (root / v / "bin" / "pip").write_text("")
        (root / v / "bin" / "pytest").write_text("")
        # add windows layout too to keep test intent aligned with name
        (root / v / "Scripts").mkdir(parents=True, exist_ok=True)
        (root / v / "Scripts" / "pip.exe").write_text("")
        (root / v / "Scripts" / "pytest.exe").write_text("")

    pip_cmd = ua._build_venv_command(root, "pip", "pip.exe")
    assert Path(pip_cmd[0]).name == "pip" or Path(pip_cmd[0]).name == "pip.exe"


def test_build_pytest_environment_overrides_conflicting_env(monkeypatch, tmp_path):
    monkeypatch.setenv("DATABASE_URL", "postgresql://user:pass@postgres:5432/testdb")
    monkeypatch.setenv("DEV_MODE", "false")
    monkeypatch.delenv("DISABLE_EMAILS", raising=False)

    env = ua._build_pytest_environment(tmp_path)

    assert env["DATABASE_URL"] == "sqlite:///:memory:"
    assert env["DEV_MODE"] == "false"
    assert env["DISABLE_EMAILS"] == "true"
    assert env["secret_key"] == "test-secret-key"
    assert Path(env["LOG_FILE"]).parent == tmp_path / ".pytest_tmp" / "logs"
    assert (tmp_path / ".pytest_tmp" / "logs").is_dir()


def test_main_sequence_uses_production_compose(monkeypatch):
    calls = []
    _patch_main_runtime(monkeypatch, calls, venv_bin="Y")

    ua.main()

    prod_ps_idx = _index_of_command(
        calls, ["docker", "compose", "-f", "docker-compose.yml", "ps", "--all"]
    )

    assert prod_ps_idx == 0


def test_main_sequence_runs_expected_commands(monkeypatch):
    calls = []
    _patch_main_runtime(monkeypatch, calls, venv_bin="Y")

    ua.main()

    assert calls[0][0][:5] == ["docker", "compose", "-f", "docker-compose.yml", "ps"]
    assert calls[1][0] == ["git", "pull", "--ff-only"]
    assert any(c[0] and c[0][0] == "Y" for c in calls)


def test_main_stops_before_upgrades_when_git_pull_fails(monkeypatch):
    calls = []
    _patch_main_runtime(monkeypatch, calls)

    def fail_pull(cmd, **kwargs):
        calls.append(list(cmd))
        if cmd[0] == "git":
            raise subprocess.CalledProcessError(128, cmd)

    monkeypatch.setattr(ua, "_run", fail_pull)
    monkeypatch.setattr(
        ua, "_run_os_upgrade_if_enabled", lambda: pytest.fail("OS-uppdatering")
    )

    with pytest.raises(SystemExit, match="git status -sb"):
        ua.main()

    assert calls == [
        ua._compose_command("ps", "--all"),
        ["git", "pull", "--ff-only"],
    ]


def test_main_continues_without_apt_when_sudo_needs_password(
    monkeypatch, capsys
):
    calls = []
    _patch_main_runtime(monkeypatch, calls)
    monkeypatch.setenv("ENABLE_OS_UPGRADE", "true")
    monkeypatch.setattr(ua.os, "geteuid", lambda: 1000, raising=False)
    monkeypatch.setattr(ua.shutil, "which", lambda cmd: f"/usr/bin/{cmd}")
    fake_run = ua._run

    def require_password(cmd, **kwargs):
        if cmd == ["/usr/bin/sudo", "-n", "-v"]:
            raise subprocess.CalledProcessError(1, cmd)
        return fake_run(cmd, **kwargs)

    monkeypatch.setattr(ua, "_run", require_password)

    ua.main()

    assert "Hoppar över OS-uppdateringen" in capsys.readouterr().err
    assert not any("apt-get" in " ".join(cmd) for cmd, _ in calls)
    _index_of_command(calls, ua._compose_command("up", "-d", "app", "postgres"))


@pytest.mark.parametrize(
    "uid,failed_step,exit_code",
    [(0, "upgrade", 100), (1000, "upgrade", 100), (1000, "update", 1)],
)
def test_os_upgrade_propagates_command_errors(
    monkeypatch, uid, failed_step, exit_code
):
    monkeypatch.setenv("ENABLE_OS_UPGRADE", "true")
    monkeypatch.setattr(ua.os, "geteuid", lambda: uid, raising=False)
    monkeypatch.setattr(ua.shutil, "which", lambda cmd: f"/usr/bin/{cmd}")
    commands = []

    def fail_apt(cmd):
        commands.append(cmd)
        if failed_step in cmd:
            raise subprocess.CalledProcessError(exit_code, cmd)
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(ua, "_run", fail_apt)

    with pytest.raises(subprocess.CalledProcessError) as error:
        ua._run_os_upgrade_if_enabled()

    assert error.value.returncode == exit_code
    prefix = ["/usr/bin/sudo", "-n"] if uid else []
    apt = [*prefix, "env", "DEBIAN_FRONTEND=noninteractive", "apt-get"]
    expected = [[*prefix, "-v"]] if uid else []
    expected.append([*apt, "update"])
    if failed_step == "upgrade":
        expected.append([
            *apt, "upgrade", "-y",
            "-o", "Dpkg::Options::=--force-confdef",
            "-o", "Dpkg::Options::=--force-confold",
        ])
    assert commands == expected


def test_disabled_os_upgrade_overrides_legacy_flag(monkeypatch):
    monkeypatch.setenv("ENABLE_OS_UPGRADE", "false")
    monkeypatch.setenv("CHECK_OS_UPDATES", "true")
    monkeypatch.setattr(ua, "_command_exists", lambda cmd: pytest.fail(cmd))

    ua._run_os_upgrade_if_enabled()


def test_main_runs_pytest_with_deterministic_test_env(monkeypatch):
    calls = []

    def fake_run(cmd, check=True, **kwargs):
        calls.append(
            {
                "cmd": list(cmd),
                "cwd": kwargs.get("cwd"),
                "env": kwargs.get("env"),
            }
        )
        if list(cmd) == [
            "docker",
            "compose",
            "-f",
            "docker-compose.yml",
            "config",
            "--format",
            "json",
        ]:
            services = {
                "app": {},
                "expiry_reminder": {},
                "postgres": {},
            }
            return subprocess.CompletedProcess(
                cmd,
                0,
                json.dumps({"name": "utbildningsintyg-test", "services": services}),
                "",
            )
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(ua, "_run", fake_run)
    monkeypatch.setattr(ua, "_build_venv_command", lambda root, a, b: ["Y"])
    monkeypatch.setattr(ua, "_find_requirements", lambda root: [])
    monkeypatch.setattr(ua, "_run_os_upgrade_if_enabled", lambda: None)
    monkeypatch.setattr(ua, "_ensure_expiry_reminder_cron", lambda root: None)
    monkeypatch.setattr(
        subprocess,
        "Popen",
        lambda *args, **kwargs: type(
            "P", (), {"terminate": lambda self: None, "wait": lambda self: None}
        )(),
    )
    monkeypatch.setattr(ua.time, "sleep", lambda *_: None)
    monkeypatch.setenv("DATABASE_URL", "postgresql://user:pass@postgres:5432/testdb")
    monkeypatch.setenv("DEV_MODE", "false")

    ua.main()

    pytest_call = next(call for call in calls if call["cmd"] == ["Y", "-n", "auto", "-q"])

    assert pytest_call["env"] is not None
    assert pytest_call["env"]["DATABASE_URL"] == "sqlite:///:memory:"
    assert pytest_call["env"]["DEV_MODE"] == "false"
    assert pytest_call["env"]["DISABLE_EMAILS"] == "true"


def test_main_runs_compose_up_without_scale_flags(monkeypatch):
    calls = []
    _patch_main_runtime(monkeypatch, calls, venv_bin="Y")

    ua.main()

    up_command = _find_command_prefix(
        calls, ["docker", "compose", "-f", "docker-compose.yml", "up", "-d"]
    )
    assert all("--remove-orphans" not in cmd for cmd, _ in calls)
    assert "--scale" not in up_command


@pytest.mark.parametrize(
    "dev_mode,debug",
    [(None, False), ("false", False), ("1", False), ("TRUE", True), ("true", True)],
)
def test_main_keeps_debug_stack_separate(monkeypatch, dev_mode, debug):
    calls = []
    services = ("app", "dev_http") if debug else ("app", "postgres")
    _patch_main_runtime(
        monkeypatch, calls, compose_services=services, cron_marker="cron-ensure"
    )
    if dev_mode is None:
        monkeypatch.delenv("DEV_MODE", raising=False)
    else:
        monkeypatch.setenv("DEV_MODE", dev_mode)

    ua.main()

    commands = [command for command, _ in calls]
    prefix = ["docker", "compose", "-f"]
    if debug:
        prefix.extend([
            "docker-compose.debug.yml", "--project-name", "jk-utbildnings-intyg-debug"
        ])
    else:
        prefix.append("docker-compose.yml")
    for command in commands:
        if command[:2] == ["docker", "compose"]:
            assert command[:len(prefix)] == prefix
    assert [*prefix, "stop"] in commands
    assert [*prefix, "up", "-d", *services] in commands
    assert (["cron-ensure"] in commands) is not debug


def test_main_prunes_only_its_compose_project_after_startup(monkeypatch):
    calls = []
    _patch_main_runtime(monkeypatch, calls, project_name="custom-jk-prod")

    ua.main()

    up_idx = _index_of_command(
        calls, ua._compose_command("up", "-d", "app", "postgres")
    )
    stats_idx = _index_of_command(calls, ["docker", "stats", "--all"])
    project_root = calls[up_idx][1]
    assert [(cmd, cwd) for cmd, cwd in calls if "prune" in cmd] == [
        (
            [
                "docker", "container", "prune", "--force", "--filter",
                "label=com.docker.compose.project=custom-jk-prod",
            ],
            project_root,
        )
    ]
    assert up_idx < stats_idx < len(calls) - 1
    assert "prune" in calls[-1][0]


@pytest.mark.parametrize("project_name", [None, "", " "])
def test_main_skips_stop_and_prune_without_project_name(monkeypatch, project_name):
    calls = []
    _patch_main_runtime(monkeypatch, calls, project_name=project_name)

    with pytest.raises(RuntimeError, match="namnet på Docker Compose-projektet"):
        ua.main()

    assert not any("stop" in cmd or "prune" in cmd for cmd, _ in calls)


def test_build_compose_up_command_excludes_expiry_reminder():
    services = {name: {} for name in ("app", "expiry_reminder", "postgres")}
    command = ua._build_compose_up_command({"services": services}, {})

    assert command == [
        "docker",
        "compose",
        "-f",
        "docker-compose.yml",
        "up",
        "-d",
        "app",
        "postgres",
    ]


def test_compose_up_ignores_dev_services_in_production():
    services = {name: {} for name in (
        "app", "postgres", "postgres_backup", "expiry_reminder", "dev_http", "vscode",
    )}
    command = ua._build_compose_up_command({"services": services}, {})
    expected = ["app", "postgres", "postgres_backup"]
    assert command == ua._compose_command("up", "-d", *expected)


def test_build_expiry_reminder_cron_line_uses_env_schedule(monkeypatch):
    monkeypatch.setenv("CERTIFICATE_EXPIRY_REMINDER_CRON_SCHEDULE", "15 */6 * * *")

    cron_line = ua._build_expiry_reminder_cron_line(Path("/srv/jk-utbildnings-intyg"))

    assert cron_line.startswith(
        "15 */6 * * * cd /srv/jk-utbildnings-intyg && docker compose "
    )


def test_ensure_expiry_reminder_cron_adds_entry_when_missing(monkeypatch):
    installed_crontabs = []
    project_root = Path("/srv/jk utbildningsintyg")

    def fake_run(cmd, check=False, **kwargs):
        if list(cmd) == ["crontab", "-l"]:
            return subprocess.CompletedProcess(cmd, 1, "", "no crontab for user")
        if list(cmd) == ["crontab", "-"]:
            installed_crontabs.append(kwargs["input"])
            return subprocess.CompletedProcess(cmd, 0, "", "")
        raise AssertionError(f"Oväntat kommando: {cmd}")

    monkeypatch.setattr(ua.os, "name", "posix")
    monkeypatch.setattr(ua, "_command_exists", lambda command: command == "crontab")
    monkeypatch.setattr(ua.subprocess, "run", fake_run)

    ua._ensure_expiry_reminder_cron(project_root)

    assert len(installed_crontabs) == 1
    assert (
        "0 7 1 * * cd '/srv/jk utbildningsintyg' && docker compose "
        "-f docker-compose.yml run --rm expiry_reminder"
    ) in installed_crontabs[0]
    assert installed_crontabs[0].count(ua.EXPIRY_REMINDER_CRON_MARKER) == 1


def test_ensure_expiry_reminder_cron_reads_schedule_from_project_env(
    monkeypatch,
    tmp_path,
):
    installed_crontabs = []
    monkeypatch.delenv("CERTIFICATE_EXPIRY_REMINDER_CRON_SCHEDULE", raising=False)
    (tmp_path / ".env").write_text(
        "CERTIFICATE_EXPIRY_REMINDER_CRON_SCHEDULE=30 6 * * *\n",
        encoding="utf-8",
    )

    def fake_run(cmd, check=False, **kwargs):
        if list(cmd) == ["crontab", "-l"]:
            return subprocess.CompletedProcess(cmd, 1, "", "no crontab for user")
        if list(cmd) == ["crontab", "-"]:
            installed_crontabs.append(kwargs["input"])
            return subprocess.CompletedProcess(cmd, 0, "", "")
        raise AssertionError(f"Oväntat kommando: {cmd}")

    monkeypatch.setattr(ua.os, "name", "posix")
    monkeypatch.setattr(ua, "_command_exists", lambda command: command == "crontab")
    monkeypatch.setattr(ua.subprocess, "run", fake_run)

    ua._ensure_expiry_reminder_cron(tmp_path)

    assert len(installed_crontabs) == 1
    assert ua._build_expiry_reminder_cron_line(tmp_path) in installed_crontabs[0]


def test_ensure_expiry_reminder_cron_does_not_add_duplicate_entry(monkeypatch):
    project_root = Path("/srv/jk-utbildnings-intyg")
    existing_cron = ua._build_expiry_reminder_cron_line(project_root) + "\n"

    def fake_run(cmd, check=False, **kwargs):
        if list(cmd) == ["crontab", "-l"]:
            return subprocess.CompletedProcess(cmd, 0, existing_cron, "")
        if list(cmd) == ["crontab", "-"]:
            raise AssertionError("Cron ska inte installeras en gång till.")
        raise AssertionError(f"Oväntat kommando: {cmd}")

    monkeypatch.setattr(ua.os, "name", "posix")
    monkeypatch.setattr(ua, "_command_exists", lambda command: command == "crontab")
    monkeypatch.setattr(ua.subprocess, "run", fake_run)

    ua._ensure_expiry_reminder_cron(project_root)


def test_main_ensures_expiry_reminder_cron_after_compose_up(monkeypatch):
    calls = []
    _patch_main_runtime(monkeypatch, calls, venv_bin="Y", cron_marker="cron-ensure")

    ua.main()

    up_index = _index_of_command(
        calls,
        [
            "docker",
            "compose",
            "-f",
            "docker-compose.yml",
            "up",
            "-d",
            "app",
            "postgres",
        ],
    )
    cron_index = _index_of_command(calls, ["cron-ensure"])
    assert cron_index == up_index + 1


def test_main_compose_config_failure_prevents_stopping_services(monkeypatch):
    calls = []
    _patch_main_runtime(monkeypatch, calls)

    def fail(root, env):
        raise RuntimeError("Konfigurationen är felaktig")

    monkeypatch.setattr(ua, "_read_compose_config", fail)
    with pytest.raises(RuntimeError, match="Konfigurationen är felaktig"):
        ua.main()
    assert not any({"stop", "up", "prune"}.intersection(cmd) for cmd, _ in calls)
    assert any("pull" in cmd for cmd, _ in calls)


# Copyright (c) Liam Suorsa and Mika Suorsa
