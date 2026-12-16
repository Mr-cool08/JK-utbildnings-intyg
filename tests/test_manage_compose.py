# Copyright (c) Liam Suorsa and Mika Suorsa
# Tests for the manage_compose script.

from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
from pathlib import Path
from unittest.mock import Mock

import pytest


def _load_module():
    module_path = Path(__file__).resolve().parents[1] / "scripts" / "manage_compose.py"
    spec = importlib.util.spec_from_file_location("manage_compose", module_path)
    module = importlib.util.module_from_spec(spec)
    if spec.loader is None:
        raise AssertionError("Kunde inte ladda manage_compose-modulen.")
    spec.loader.exec_module(module)
    module.send_notification = Mock()
    return module


@pytest.mark.parametrize("dev_mode", ["true", "false"])
def test_compose_notification_uses_selected_recipients_before_exit(tmp_path, monkeypatch, dev_mode):
    from functions.notifications import critical_events
    from scripts import manage_compose

    selected = tmp_path / "compose.env"
    selected.write_text(
        f"DEV_MODE={dev_mode}\nEMAILS_ADMIN_ONLY=true\nADMIN_EMAIL=a@example.test,b@example.test\n"
        "smtp_server=mail.example.test\nDISABLE_EMAILS=false\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("ADMIN_EMAIL", "previous@example.test")
    monkeypatch.setenv("smtp_server", "previous.example.test")
    delivery = Mock(return_value=True)
    monkeypatch.setattr(critical_events.email_service, "send_email", delivery)
    monkeypatch.setattr(critical_events, "collect_log_attachments", pytest.fail)
    monkeypatch.setattr(critical_events, "Thread", pytest.fail)
    with manage_compose._compose_environment(str(selected)):
        assert os.getenv("smtp_server") == "mail.example.test"
        manage_compose.send_notification("up")
        assert [call.args[0] for call in delivery.call_args_list] == [
            "a@example.test", "b@example.test",
        ]
        for call in delivery.call_args_list:
            assert "startades" in call.args[1] and "startades" in call.args[2]
            assert not call.kwargs

    assert os.getenv("ADMIN_EMAIL") == "previous@example.test"
    assert os.getenv("EMAILS_ADMIN_ONLY") == "false"
    assert os.getenv("smtp_server") == "previous.example.test"


def test_compose_notification_failure_is_reported_without_details(monkeypatch, capsys):
    from functions.notifications import critical_events
    from scripts import manage_compose

    monkeypatch.setenv("ADMIN_EMAIL", "admin@example.test")
    monkeypatch.setenv("DEV_MODE", "false")
    monkeypatch.setattr(
        critical_events, "send_unified_notification", Mock(side_effect=RuntimeError("intern text")),
    )
    manage_compose.send_notification("stop")
    message = capsys.readouterr().err
    assert "aviseringen misslyckades" in message
    assert "intern text" not in message


@pytest.fixture
def compose_cli(tmp_path, monkeypatch):
    calls = []

    def fake_runner(cmd, *, check):
        assert check
        calls.append((cmd, os.environ.get("DEV_MODE")))
        return subprocess.CompletedProcess(cmd, 0)

    # Skriptets standardargument binder subprocess.run vid import.
    monkeypatch.setattr(subprocess, "run", fake_runner)
    module = _load_module()
    module.repo_root = lambda: tmp_path
    return module, calls


@pytest.mark.parametrize(
    ("mode", "no_notify", "admin_only"),
    [
        ("true", False, False), ("false", False, False), ("false", True, False),
        ("true", False, True), ("true", True, True),
    ],
)
def test_stop_uses_selected_env_file_for_project_and_notifications(
    tmp_path, monkeypatch, compose_cli, mode, no_notify, admin_only,
):
    module, calls = compose_cli
    previous = "false" if mode == "true" else "true"
    default_env = tmp_path / ".env"
    default_env.write_text(f"DEV_MODE={previous}\n", encoding="utf-8")
    monkeypatch.setenv("CONFIG_PATH", str(default_env))
    monkeypatch.setenv("DEV_MODE", previous)
    selected = tmp_path / "vald.env"
    selected.write_text(
        f'DEV_MODE="{mode}" # vald miljö\nEMAILS_ADMIN_ONLY={str(admin_only).lower()}\n',
        encoding="utf-8",
    )
    args = ["manage_compose", "--env-file", str(selected), "--action", "stop"]
    if no_notify:
        args.append("--no-notify")
    monkeypatch.setattr(sys, "argv", args)

    assert module.main() == 0
    debug = mode == "true"
    filename = "docker-compose.debug.yml" if debug else "docker-compose.yml"
    project = "jk-utbildnings-intyg-debug" if debug else tmp_path.name.lower()
    expected = [
        "docker", "compose", "-f", str(tmp_path / filename), "--env-file", str(selected),
        "--project-name", project, "stop",
    ]
    assert calls == [(expected, mode)]
    assert os.environ["DEV_MODE"] == previous
    if (debug and not admin_only) or no_notify:
        module.send_notification.assert_not_called()
    else:
        module.send_notification.assert_called_once_with("stop")


@pytest.mark.parametrize("selected", [True, False])
def test_admin_only_normalized_before_compose(tmp_path, monkeypatch, selected):
    module = _load_module()
    monkeypatch.setattr(module, "load_environment", lambda: None)
    previous = "false" if selected else "  TrUe "
    monkeypatch.setenv("EMAILS_ADMIN_ONLY", previous)
    path = tmp_path / "debug.env"
    path.write_text('EMAILS_ADMIN_ONLY="  TrUe "\n', encoding="utf-8")
    with module._compose_environment(str(path) if selected else None):
        assert os.getenv("EMAILS_ADMIN_ONLY") == "true"
    assert os.getenv("EMAILS_ADMIN_ONLY") == previous


def test_invalid_admin_only_aborts_before_compose(tmp_path, monkeypatch, compose_cli, capsys):
    module, calls = compose_cli
    path = tmp_path / "debug.env"
    path.write_text("EMAILS_ADMIN_ONLY=felskrivet\n", encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["manage_compose", "--env-file", str(path), "--action", "up"])
    assert module.main() == 1
    assert "EMAILS_ADMIN_ONLY" in capsys.readouterr().err
    assert not calls


def test_stop_loads_default_environment_when_no_file_is_selected(monkeypatch, compose_cli):
    module, calls = compose_cli
    monkeypatch.delenv("DEV_MODE", raising=False)
    module.load_environment = lambda: monkeypatch.setenv("DEV_MODE", "true")
    monkeypatch.setattr(sys, "argv", ["manage_compose", "--action", "stop"])

    assert module.main() == 0
    expected = [
        "docker", "compose", "-f", str(module.repo_root() / "docker-compose.debug.yml"),
        "--project-name", "jk-utbildnings-intyg-debug", "stop",
    ]
    assert calls == [(expected, "true")]
    module.send_notification.assert_not_called()


def test_stop_preserves_explicit_compose_file_and_project(tmp_path, monkeypatch, compose_cli):
    module, calls = compose_cli
    selected = tmp_path / "debug.env"
    selected.write_text("DEV_MODE=true\n", encoding="utf-8")
    monkeypatch.delenv("DEV_MODE", raising=False)
    flags = ["-f", "egen.yml", "--env-file", str(selected), "--project-name", "eget"]
    monkeypatch.setattr(sys, "argv", ["manage_compose", *flags, "--action", "stop"])

    assert module.main() == 0
    assert calls == [(["docker", "compose", *flags, "stop"], "true")]
    assert "DEV_MODE" not in os.environ
    module.send_notification.assert_not_called()


@pytest.mark.parametrize("contents", [None, b"DEV_MODE=\xff\n"], ids=["saknas", "olasbar"])
def test_stop_aborts_when_selected_env_file_cannot_be_read(
    tmp_path, monkeypatch, compose_cli, capsys, contents,
):
    module, calls = compose_cli
    selected = tmp_path / "debug.env"
    if contents is not None:
        selected.write_bytes(contents)
    monkeypatch.setenv("DEV_MODE", "false")
    args = ["manage_compose", "--env-file", str(selected), "--action", "stop"]
    monkeypatch.setattr(sys, "argv", args)

    assert module.main() == 1
    assert "Kunde inte läsa miljöfilen" in capsys.readouterr().err
    assert calls == []
    module.send_notification.assert_not_called()


def test_build_compose_args_includes_expected_flags():
    module = _load_module()
    args = module.build_compose_args("docker-compose.yml", "./.env", "local")

    assert args == [
        "-f",
        "docker-compose.yml",
        "--env-file",
        "./.env",
        "--project-name",
        "local",
    ]


def test_default_compose_file_uses_repo_root(monkeypatch):
    monkeypatch.setenv("DEV_MODE", "false")
    module = _load_module()
    root = Path(module.__file__).resolve().parents[1]
    assert module.default_compose_file() == str(root / "docker-compose.yml")

    monkeypatch.setenv("DEV_MODE", "true")
    assert module.default_compose_file() == str(root / "docker-compose.debug.yml")
    assert module.default_project_name() == "jk-utbildnings-intyg-debug"


def test_default_compose_file_falls_back_to_standard_file(tmp_path, monkeypatch):
    monkeypatch.setenv("DEV_MODE", "false")
    module = _load_module()
    module.repo_root = lambda: tmp_path

    standard = tmp_path / "docker-compose.yml"
    standard.write_text("services: {}\n")

    assert module.default_compose_file() == str(standard)


def test_build_venv_command_raises_clear_error(tmp_path):
    module = _load_module()

    try:
        module._build_venv_command(
            tmp_path,
            unix_executable="pytest",
            windows_executable="pytest.exe",
        )
    except FileNotFoundError as exc:
        assert str(exc) == "Kunde inte hitta pytest i venv/.venv-katalogen."
    else:
        raise AssertionError("Förväntade FileNotFoundError när pytest saknas.")


def test_run_compose_action_cycle_orders_commands():
    module = _load_module()
    events: list[dict[str, object]] = []

    module.build_pytest_command = lambda root: ["venv/bin/pytest"]
    module.install_requirements = lambda root, runner: events.append(
        {"event": "install", "root": root}
    )
    module._ensure_compose_volumes = lambda *args, **kwargs: events.append(
        {"event": "ensure"}
    )

    def fake_runner(cmd, check, **kwargs):
        events.append(
            {
                "event": "cmd",
                "cmd": list(cmd),
                "check": check,
                "cwd": kwargs.get("cwd"),
            }
        )
        return subprocess.CompletedProcess(cmd, 0)

    module.run_compose_action(["-f", "docker-compose.yml"], "cycle", runner=fake_runner)

    repo_root = Path(module.__file__).resolve().parents[1]

    assert events == [
        {"event": "cmd", "cmd": ["git", "pull"], "check": True, "cwd": None},

        {
            "event": "cmd",
            "cmd": ["docker", "compose", "-f", "docker-compose.yml", "stop"],
            "check": True,
            "cwd": None,
        },

        {"event": "install", "root": repo_root},

        {"event": "cmd", "cmd": ["venv/bin/pytest", "-n", "auto"], "check": True, "cwd": repo_root},

        {"event": "cmd", "cmd": ["docker", "system", "df"], "check": True, "cwd": None},

        {
            "event": "cmd",
            "cmd": ["docker", "compose", "-f", "docker-compose.yml", "build", "--no-cache"],
            "check": True,
            "cwd": None,
        },

        {"event": "ensure"},

        {
            "event": "cmd",
            "cmd": [
                "docker",
                "compose",
                "-f",
                "docker-compose.yml",
                "up",
                "-d",
            ],
            "check": True,
            "cwd": None,
        },

    ]

def test_run_compose_action_build_up_orders_commands():
    module = _load_module()
    events: list[dict[str, object]] = []

    module._ensure_compose_volumes = lambda *args, **kwargs: events.append(
        {"event": "ensure"}
    )

    def fake_runner(cmd, check, **kwargs):
        events.append(
            {
                "event": "cmd",
                "cmd": list(cmd),
                "check": check,
                "cwd": kwargs.get("cwd"),
            }
        )
        return subprocess.CompletedProcess(cmd, 0)

    module.run_compose_action(["-f", "docker-compose.yml"], "build-up", runner=fake_runner)

    assert events == [
        {
            "event": "cmd",
            "cmd": ["docker", "compose", "-f", "docker-compose.yml", "build"],
            "check": True,
            "cwd": None,
        },
        {"event": "ensure"},
        {
            "event": "cmd",
            "cmd": ["docker", "compose", "-f", "docker-compose.yml", "up", "-d"],
            "check": True,
            "cwd": None,
        },
    ]


def test_select_action_returns_none_for_exit():
    module = _load_module()

    def fake_input(prompt):
        return "9"

    assert module.select_action(fake_input) is None


def test_run_compose_action_git_pull_runs_git():
    module = _load_module()
    calls: list[tuple[list[str], bool]] = []

    def fake_runner(cmd, check, **kwargs):
        calls.append((list(cmd), check))
        return subprocess.CompletedProcess(cmd, 0)

    module.run_compose_action(["-f", "docker-compose.yml"], "git-pull", runner=fake_runner)

    assert calls == [(["git", "pull"], True)]


def test_build_pytest_command_uses_repo_venv(tmp_path):
    module = _load_module()
    pytest_path = tmp_path / "venv" / "bin" / "pytest"
    pytest_path.parent.mkdir(parents=True)
    pytest_path.write_text("#!/bin/sh\n")

    assert module.build_pytest_command(tmp_path) == [str(pytest_path)]


def test_run_compose_action_pytest_uses_repo_root():
    module = _load_module()
    calls: list[dict[str, object]] = []

    module.build_pytest_command = lambda root: ["venv/bin/pytest"]

    def fake_runner(cmd, check, **kwargs):
        calls.append(
            {
                "cmd": list(cmd),
                "check": check,
                "cwd": kwargs.get("cwd"),
            }
        )
        return subprocess.CompletedProcess(cmd, 0)

    module.run_compose_action(["-f", "docker-compose.yml"], "pytest", runner=fake_runner)

    repo_root = Path(module.__file__).resolve().parents[1]

    assert calls == [{"cmd": ["venv/bin/pytest", "-n", "auto", "-q"], "check": True, "cwd": repo_root}]


def test_build_pip_command_uses_repo_venv(tmp_path):
    module = _load_module()
    pip_path = tmp_path / "venv" / "bin" / "pip"
    pip_path.parent.mkdir(parents=True)
    pip_path.write_text("#!/bin/sh\n")

    assert module.build_pip_command(tmp_path) == [str(pip_path)]


def test_find_requirements_files_ignores_virtualenv_paths(tmp_path):
    module = _load_module()
    root_requirements = tmp_path / "requirements.txt"
    service_requirements = tmp_path / "service" / "requirements.txt"
    venv_requirements = tmp_path / "venv" / "requirements.txt"

    root_requirements.write_text("flask\n")
    service_requirements.parent.mkdir(parents=True)
    service_requirements.write_text("requests\n")
    venv_requirements.parent.mkdir(parents=True)
    venv_requirements.write_text("pytest\n")

    assert module.find_requirements_files(tmp_path) == [
        root_requirements,
        service_requirements,
    ]


def test_install_requirements_runs_pip_for_all_files(tmp_path):
    module = _load_module()
    requirements_one = tmp_path / "requirements.txt"
    requirements_two = tmp_path / "service" / "requirements.txt"
    requirements_one.write_text("flask\n")
    requirements_two.parent.mkdir(parents=True)
    requirements_two.write_text("requests\n")

    module.build_pip_command = lambda root: ["venv/bin/pip"]
    calls: list[dict[str, object]] = []

    def fake_runner(cmd, check, **kwargs):
        calls.append({"cmd": list(cmd), "check": check, "cwd": kwargs.get("cwd")})
        return subprocess.CompletedProcess(cmd, 0)

    module.install_requirements(tmp_path, runner=fake_runner)

    assert calls == [
        {
            "cmd": ["venv/bin/pip", "install", "-r", str(requirements_one)],
            "check": True,
            "cwd": tmp_path,
        },
        {
            "cmd": ["venv/bin/pip", "install", "-r", str(requirements_two)],
            "check": True,
            "cwd": tmp_path,
        },
    ]


def test_run_compose_action_prune_volumes_runs_docker_volume_prune():
    module = _load_module()
    calls: list[tuple[list[str], bool]] = []

    def fake_runner(cmd, check, **kwargs):
        calls.append((list(cmd), check))
        return subprocess.CompletedProcess(cmd, 0)

    module.run_compose_action(["-f", "docker-compose.yml"], "prune-volumes", runner=fake_runner)

    assert calls == [(["docker", "volume", "prune", "--force"], True)]


def test_run_compose_action_system_df_runs_docker_system_df():
    module = _load_module()
    calls: list[tuple[list[str], bool]] = []

    def fake_runner(cmd, check, **kwargs):
        calls.append((list(cmd), check))
        return subprocess.CompletedProcess(cmd, 0)

    module.run_compose_action(["-f", "docker-compose.yml"], "system-df", runner=fake_runner)

    assert calls == [(["docker", "system", "df"], True)]


def test_run_compose_action_up_ensures_volumes_first():
    module = _load_module()
    events: list[dict[str, object]] = []

    module._ensure_compose_volumes = lambda *args, **kwargs: events.append(
        {"event": "ensure"}
    )

    def fake_runner(cmd, check, **kwargs):
        events.append(
            {
                "event": "cmd",
                "cmd": list(cmd),
                "check": check,
            }
        )
        return subprocess.CompletedProcess(cmd, 0)

    module.run_compose_action(["-f", "docker-compose.yml"], "up", runner=fake_runner)

    assert events == [
        {"event": "ensure"},
        {"event": "cmd", "cmd": ["docker", "compose", "-f", "docker-compose.yml", "up", "-d"], "check": True},
    ]


def test_ensure_compose_volumes_creates_missing_volume():
    module = _load_module()
    calls: list[list[str]] = []

    def fake_runner(cmd, check, **kwargs):
        calls.append(list(cmd))
        if cmd[:4] == ["docker", "compose", "-f", "docker-compose.yml"]:
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout='{"volumes": {"env_data": {}}}',
                stderr="",
            )
        if cmd[:3] == ["docker", "volume", "inspect"]:
            raise subprocess.CalledProcessError(1, cmd)
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    module._ensure_compose_volumes(
        ["-f", "docker-compose.yml", "--project-name", "local"],
        runner=fake_runner,
    )

    assert calls == [
        ["docker", "compose", "-f", "docker-compose.yml", "--project-name", "local", "config", "--format", "json"],
        ["docker", "volume", "inspect", "local_env_data"],
        ["docker", "volume", "create", "local_env_data"],
    ]


def test_ensure_compose_volumes_preserves_existing_volume_with_inaccessible_mountpoint(tmp_path):
    module = _load_module()
    calls: list[list[str]] = []
    missing_mount = tmp_path / "missing"

    def fake_runner(cmd, check, **kwargs):
        calls.append(list(cmd))
        if cmd[:4] == ["docker", "compose", "-f", "docker-compose.yml"]:
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout='{"volumes": {"env_data": {}}}',
                stderr="",
            )
        if cmd[:3] == ["docker", "volume", "inspect"]:
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout=f'[{{"Mountpoint": "{missing_mount}"}}]',
                stderr="",
            )
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    module._ensure_compose_volumes(
        ["-f", "docker-compose.yml", "--project-name", "local"],
        runner=fake_runner,
    )

    assert calls == [
        ["docker", "compose", "-f", "docker-compose.yml", "--project-name", "local", "config", "--format", "json"],
        ["docker", "volume", "inspect", "local_env_data"],
    ]


def test_run_menu_executes_selected_action():
    module = _load_module()
    calls: list[str] = []

    def fake_input(prompt):
        return "1"

    def fake_runner(cmd, check, **kwargs):
        calls.append(" ".join(cmd))
        return subprocess.CompletedProcess(cmd, 0)

    result = module.run_menu(["-f", "docker-compose.yml"], input_func=fake_input, runner=fake_runner)

    assert result == 0
    assert calls == ["docker compose -f docker-compose.yml stop"]
