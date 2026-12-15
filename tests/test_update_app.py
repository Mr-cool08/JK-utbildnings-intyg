import json
import os
import subprocess
from contextlib import nullcontext
from pathlib import Path

import pytest

import scripts.update_app as ua


WAIT_UP = ["up", "-d", "--wait", "--wait-timeout", "300", "--no-build", "--pull", "never"]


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
    _index_of_command(calls, ua._compose_command(*WAIT_UP, "app", "postgres"))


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
    prepared = []
    monkeypatch.setattr(
        ua, "ensure_browser", lambda python, root: prepared.append("webbläsare")
    )

    def fake_postgres():
        prepared.append("postgres")
        return nullcontext("testadress")

    monkeypatch.setattr(ua, "_temporary_test_postgres", fake_postgres)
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
    assert not any("stop" in command for command in commands)
    assert [*prefix, *WAIT_UP, *services] in commands
    assert (["cron-ensure"] in commands) is not debug
    assert prepared == (["webbläsare", "postgres"] if debug else [])


@pytest.mark.parametrize("pytest_error", [False, True])
def test_dev_tests_use_only_the_temporary_postgres(
    monkeypatch, tmp_path, pytest_error, capsys
):
    original = "postgresql://localhost/annan"
    monkeypatch.setenv("TEST_ADMIN_POSTGRES_URL", original)
    monkeypatch.setenv("POSTGRES_PASSWORD", "befintligt")
    monkeypatch.setattr(ua, "_build_venv_command", lambda root, a, b: ["venv/python"])
    calls = []
    monkeypatch.setattr(
        ua, "ensure_browser", lambda python, root: calls.append([python, root])
    )
    monkeypatch.setattr(ua, "_wait_for_postgres", lambda cid: calls.append(["redo", cid]))
    container = "a" * 64

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        if cmd[:2] == ["docker", "run"]:
            assert "--rm" in cmd and "--detach" in cmd
            assert cmd[cmd.index("--publish") + 1] == "127.0.0.1::5432"
            assert cmd[cmd.index("--env") + 1] == "POSTGRES_PASSWORD"
            assert cmd[-1] == "postgres:16"
            assert kwargs["env"]["POSTGRES_PASSWORD"] == "slumpat"
            Path(cmd[cmd.index("--cidfile") + 1]).write_text(container, encoding="ascii")
            return subprocess.CompletedProcess(cmd, 0)
        if cmd == ["docker", "port", container, "5432/tcp"]:
            return subprocess.CompletedProcess(cmd, 0, "127.0.0.1:49160\n")
        if cmd == ["docker", "rm", "--force", container]:
            return subprocess.CompletedProcess(cmd, 0)
        assert cmd == ["venv/python", "-m", "pytest", "-n", "auto", "-q", "-rs"]
        assert kwargs["cwd"] == tmp_path
        env = kwargs["env"]
        assert env["TEST_ADMIN_POSTGRES_URL"] == (
            "postgresql+psycopg2://postgres:slumpat@127.0.0.1:49160/postgres"
        )
        assert env["DEV_MODE"] == "false"
        assert env["DATABASE_URL"] == "sqlite:///:memory:"
        assert env["DISABLE_EMAILS"] == "true"
        if pytest_error:
            raise subprocess.CalledProcessError(1, cmd)
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(ua.secrets, "token_hex", lambda length: "slumpat")
    monkeypatch.setattr(ua.subprocess, "run", fake_run)
    with pytest.raises(subprocess.CalledProcessError) if pytest_error else nullcontext():
        ua._run_tests(tmp_path, {"DEV_MODE": "true"})

    assert calls[0] == ["venv/python", tmp_path]
    assert calls[-3] == ["redo", container]
    assert calls[-2][2] == "pytest"
    assert calls[-1] == ["docker", "rm", "--force", container]
    assert os.environ["TEST_ADMIN_POSTGRES_URL"] == original
    assert os.environ["POSTGRES_PASSWORD"] == "befintligt"
    assert "slumpat" not in capsys.readouterr().out


@pytest.mark.parametrize("bad_port", [True, False])
def test_dev_postgres_setup_failure_removes_only_own_container(monkeypatch, bad_port):
    commands = []
    container = "c" * 64

    def fake_run(cmd, **kwargs):
        commands.append(cmd)
        output = ""
        if cmd[1] == "run":
            Path(cmd[cmd.index("--cidfile") + 1]).write_text(container, encoding="ascii")
        if cmd[1] == "port":
            output = "0.0.0.0:5432" if bad_port else "127.0.0.1:49160"
        return subprocess.CompletedProcess(cmd, 0, output)

    times = iter([0, 0, 61])
    monkeypatch.setattr(ua, "_run", fake_run)
    monkeypatch.setattr(ua.time, "monotonic", lambda: next(times))
    monkeypatch.setattr(ua.time, "sleep", lambda _: None)
    monkeypatch.setattr(
        ua.subprocess, "run", lambda cmd, **kwargs: subprocess.CompletedProcess(cmd, 1)
    )
    with pytest.raises(RuntimeError, match="lokal port" if bad_port else "60 sekunder"):
        with ua._temporary_test_postgres():
            pytest.fail("Testservern ska aldrig användas")
    assert commands[-1] == ["docker", "rm", "--force", container]


@pytest.mark.parametrize("cid", ["", "abc", "d" * 64])
def test_interrupted_start_cleans_up_only_with_full_id(monkeypatch, cid, capsys):
    removed = []

    def interrupt(cmd, **kwargs):
        if cmd[:2] == ["docker", "run"]:
            Path(cmd[cmd.index("--cidfile") + 1]).write_text(cid, encoding="ascii")
            raise KeyboardInterrupt
        removed.append(cmd)
        raise subprocess.CalledProcessError(1, cmd)

    monkeypatch.setattr(ua, "_run", interrupt)
    with pytest.raises(KeyboardInterrupt):
        with ua._temporary_test_postgres():
            pytest.fail("Starten avbröts")

    if len(cid) == 64:
        assert removed == [["docker", "rm", "--force", cid]]
        assert cid in capsys.readouterr().err
    else:
        assert not removed


def test_dev_postgres_waits_for_tcp_before_running_tests(monkeypatch):
    results = iter([2, 1, 0])
    delays = []

    def probe(cmd, **kwargs):
        assert cmd[:6] == ["docker", "exec", "test-id", "pg_isready", "-h", "127.0.0.1"]
        assert kwargs["timeout"] > 0
        return subprocess.CompletedProcess(cmd, next(results))

    monkeypatch.setattr(ua.subprocess, "run", probe)
    monkeypatch.setattr(ua.time, "sleep", delays.append)
    ua._wait_for_postgres("test-id")
    assert delays == [1, 1]


def test_main_prunes_only_its_compose_project_after_startup(monkeypatch):
    calls = []
    _patch_main_runtime(monkeypatch, calls, project_name="custom-jk-prod")

    ua.main()

    up_idx = _index_of_command(
        calls, ua._compose_command(*WAIT_UP, "app", "postgres")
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

    assert command == ["docker", "compose", "-f", "docker-compose.yml", *WAIT_UP, "app", "postgres"]


def test_compose_up_ignores_dev_services_in_production():
    services = {name: {} for name in (
        "app", "postgres", "postgres_backup", "expiry_reminder", "dev_http", "vscode",
    )}
    command = ua._build_compose_up_command({"services": services}, {})
    expected = ["app", "postgres", "postgres_backup"]
    assert command == ua._compose_command(*WAIT_UP, *expected)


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

    up_index = _index_of_command(calls, ua._compose_command(*WAIT_UP, "app", "postgres"))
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


def test_managed_cron_replaces_only_this_project_and_keeps_other_lines(monkeypatch):
    root = Path("/srv/jk intyg")
    monkeypatch.setenv("CERTIFICATE_EXPIRY_REMINDER_CRON_SCHEDULE", "30 7 1 * *")
    old = ua._build_expiry_reminder_cron_line(root)
    other = ua._build_expiry_reminder_cron_line(Path("/srv/annan"))
    monkeypatch.setenv("CERTIFICATE_EXPIRY_REMINDER_CRON_SCHEDULE", "45 6 1 * *")
    expected = ua._build_expiry_reminder_cron_line(root)
    installed = []

    def fake_run(cmd, **kwargs):
        if cmd == ["crontab", "-l"]:
            contents = f"# Sparas\n{old}\n{other}\n{old}\n"
            return subprocess.CompletedProcess(cmd, 0, contents, "")
        installed.append(kwargs["input"])

    monkeypatch.setattr(ua.os, "name", "posix")
    monkeypatch.setattr(ua, "_command_exists", lambda name: name == "crontab")
    monkeypatch.setattr(ua.subprocess, "run", fake_run)
    ua._ensure_expiry_reminder_cron(root)
    assert installed == [f"# Sparas\n{expected}\n{other}\n"]


@pytest.mark.parametrize("paused", [True, False])
def test_cron_preserves_paused_job_or_unreadable_table(monkeypatch, paused):
    root = Path("/srv/jk")
    line = ua._build_expiry_reminder_cron_line(root)

    def fake_run(cmd, **kwargs):
        assert cmd == ["crontab", "-l"]
        if paused:
            return subprocess.CompletedProcess(cmd, 0, f"# {line}\n", "")
        return subprocess.CompletedProcess(cmd, 1, "", "Permission denied")

    monkeypatch.setattr(ua.os, "name", "posix")
    monkeypatch.setattr(ua, "_command_exists", lambda name: name == "crontab")
    monkeypatch.setattr(ua.subprocess, "run", fake_run)
    with nullcontext() if paused else pytest.raises(subprocess.CalledProcessError):
        ua._ensure_expiry_reminder_cron(root)


def test_integration_detected_and_started_after_app(monkeypatch):
    calls = []
    services = ("app", "postgres", "postgres_backup", *ua.INTEGRATION_SERVICES)
    _patch_main_runtime(monkeypatch, calls, compose_services=services, cron_marker="cron")
    fake_run = ua._run
    image = "a" * 64

    def inspect_running(cmd, **kwargs):
        result = fake_run(cmd, **kwargs)
        if "ps" in cmd and "--format" in cmd and "--no-trunc" not in cmd:
            result.stdout = "app running id1\nintyg-api exited id2\n"
        if cmd[:3] == ["docker", "container", "inspect"]:
            assert cmd[-1] == "id1"
            result.stdout = f"sha256:{image}\n"
        return result

    monkeypatch.setattr(ua, "_run", inspect_running)
    ua.main(no_pull=True)
    prefix = ua._compose_command("-f", "docker-compose.integration.yml")
    commands = [cmd for cmd, _ in calls]
    assert not any(cmd[0] == "git" for cmd in commands)
    assert [*prefix, "config", "--format", "json"] in commands
    sequence = [
        ["docker", "image", "tag", f"sha256:{image}", f"utbildningsintyg-test-app:rollback-{image}"],
        [*prefix, "build", "--no-cache", "app", "expiry_reminder"],
        [*prefix, "stop", *ua.INTEGRATION_SERVICES],
        [*prefix, *WAIT_UP, "app", "postgres", "postgres_backup"],
        [*prefix, *WAIT_UP, "--no-deps", "intyg-api"],
        [*prefix, *WAIT_UP, "--no-deps", "intyg-aktiveringsmejl"],
        ["cron"],
    ]
    assert [cmd for cmd in commands if cmd in sequence] == sequence


@pytest.mark.parametrize("failed_step", ["build", "app", "intyg-api"])
def test_update_failure_does_not_start_workers_or_prune(monkeypatch, failed_step):
    calls = []
    _patch_main_runtime(monkeypatch, calls, cron_marker="cron")
    fake_run = ua._run

    def fail(cmd, **kwargs):
        result = fake_run(cmd, **kwargs)
        if failed_step in cmd and ("build" in cmd if failed_step == "build" else "up" in cmd):
            raise subprocess.CalledProcessError(1, cmd)
        return result

    monkeypatch.setattr(ua, "_run", fail)
    with pytest.raises(subprocess.CalledProcessError):
        ua.main(integration=True)
    commands = [cmd for cmd, _ in calls]
    assert not any("prune" in cmd or "cron" in cmd for cmd in commands)
    assert not any("up" in cmd and "intyg-aktiveringsmejl" in cmd for cmd in commands)
    if failed_step == "build":
        assert not any("stop" in cmd or "up" in cmd for cmd in commands)
    if failed_step == "intyg-api":
        assert commands[-1][-3:] == ["stop", *ua.INTEGRATION_SERVICES]


@pytest.mark.parametrize(
    ("before", "after", "restart"),
    [
        ("running", "unchanged", ["api", "worker"]),
        ("exited", "unchanged", ["api"]),
        ("running", "changed-app", []),
        ("running", "changed-db", []),
        ("running", "unhealthy", []),
        ("running", "missing", []),
        ("running", "ambiguous", []),
        ("running", "changed-worker", []),
        ("running", "unknown", []),
        ("running", "start-error", ["api", "worker"]),
        ("running", "stop-error", ["api", "worker"]),
    ],
)
def test_failed_app_start_recovers_only_safe_integration(monkeypatch, capsys, before, after, restart):
    calls = []
    _patch_main_runtime(monkeypatch, calls)
    fake_run = ua._run
    app = "app|web|running|healthy\n"
    db = "postgres|db|running|healthy\n"
    stopped = "intyg-api|api|exited|healthy\nintyg-aktiveringsmejl|worker|exited|\n"
    current = {
        "changed-app": app.replace("web", "new") + db + stopped,
        "changed-db": app + db.replace("|db|", "|new|") + stopped,
        "unhealthy": app + db.replace("healthy", "unhealthy") + stopped,
        "missing": db + stopped,
        "ambiguous": app + app + db + stopped,
        "changed-worker": app + db + stopped.replace("worker", "new"),
        "unknown": "okänd status",
    }.get(after, app + db + stopped)
    snapshots = iter([
        app + db + f"intyg-api|api|running|healthy\nintyg-aktiveringsmejl|worker|{before}|\n",
        current,
    ])
    original = subprocess.CalledProcessError(13, "up")

    def fail(cmd, **kwargs):
        result = fake_run(cmd, **kwargs)
        if "--no-trunc" in cmd:
            result.stdout = next(snapshots)
        if "up" in cmd:
            raise original
        if "start" in cmd and after in {"start-error", "stop-error"}:
            raise subprocess.CalledProcessError(1, cmd)
        if "stop" in cmd and after == "stop-error" and any("start" in c for c, _ in calls):
            raise subprocess.CalledProcessError(1, cmd)
        return result

    monkeypatch.setattr(ua, "_run", fail)
    with pytest.raises(subprocess.CalledProcessError) as error:
        ua.main(integration=True)
    assert error.value is original
    commands = [cmd for cmd, _ in calls]
    starts = [cmd for cmd in commands if "start" in cmd]
    assert starts == ([["docker", "container", "start", *restart]] if restart else [])
    if after in {"start-error", "stop-error"}:
        assert commands[-1][-3:] == ["stop", *ua.INTEGRATION_SERVICES]
    if after == "stop-error":
        assert "Stoppet kunde inte bekräftas" in capsys.readouterr().err
    elif not restart or after == "start-error":
        assert "Kontrollera" in capsys.readouterr().err


def test_rollback_restores_only_verified_app_image(monkeypatch):
    calls = []
    _patch_main_runtime(monkeypatch, calls, cron_marker="cron")
    fake_run = ua._run
    image = "b" * 64
    tag = f"utbildningsintyg-test-app:rollback-{image}"

    def verify(cmd, **kwargs):
        result = fake_run(cmd, **kwargs)
        if cmd[:3] == ["docker", "image", "inspect"]:
            assert cmd[-1] == tag
            result.stdout = f"sha256:{image}"
        if "up" in cmd:
            assert json.loads(kwargs["input"]) == {"services": {"app": {"image": tag}}}
        return result

    monkeypatch.setattr(ua, "_run", verify)
    ua.main(integration=True, rollback=image)
    commands = [cmd for cmd, _ in calls]
    assert commands[-2][-3:] == ["stop", *ua.INTEGRATION_SERVICES]
    assert commands[-1] == ua._compose_command(
        "-f", "docker-compose.integration.yml", "-f", "-", *WAIT_UP, "--no-deps", "app",
    )
    assert not any({"pull", "build", "prune", "cron", "down", "volume"} & set(cmd) for cmd in commands)


def test_rollback_rejects_mismatched_image_before_stop(monkeypatch):
    calls = []
    _patch_main_runtime(monkeypatch, calls)
    fake_run = ua._run

    def wrong_image(cmd, **kwargs):
        result = fake_run(cmd, **kwargs)
        if "inspect" in cmd:
            result.stdout = "sha256:" + "c" * 64
        return result

    monkeypatch.setattr(ua, "_run", wrong_image)
    with pytest.raises(RuntimeError, match="stämmer inte"):
        ua.main(integration=True, rollback="b" * 64)
    assert not any("stop" in cmd or "up" in cmd for cmd, _ in calls)


def test_update_leaves_running_reminder_alone(monkeypatch):
    calls = []
    _patch_main_runtime(monkeypatch, calls)
    fake_run = ua._run

    def running_reminder(cmd, **kwargs):
        result = fake_run(cmd, **kwargs)
        if "ps" in cmd and "--format" in cmd:
            result.stdout = "expiry_reminder running abc\n"
        return result

    monkeypatch.setattr(ua, "_run", running_reminder)
    with pytest.raises(RuntimeError, match="pågående påminnelsejobb"):
        ua.main()
    assert not any("stop" in cmd or "up" in cmd or "build" in cmd for cmd, _ in calls)


# Copyright (c) Liam Suorsa and Mika Suorsa
