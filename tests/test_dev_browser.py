import os
import shutil
import subprocess
import sys

import pytest

from scripts.update_app import ensure_browser


PYTHON = "venv med mellanslag/bin/python"
PIP = [PYTHON, "-m", "pip", "install", "playwright==1.65.2"]
CHROMIUM = [PYTHON, "-m", "playwright", "install", "--only-shell", "chromium"]
DEPS = [PYTHON, "-m", "playwright", "install-deps", "chromium"]
SUDO = ["/usr/bin/sudo", "-n", "-v"]
UPDATE = ["/usr/bin/apt-get", "update"]
ATOMIC = ["/usr/bin/apt-get", "install", "-y", "--no-install-recommends", "libatomic1"]


@pytest.fixture
def browser_commands(monkeypatch, tmp_path):
    monkeypatch.setattr(sys, "platform", "linux")

    def system_program(name, *, path):
        assert path == os.defpath
        return f"/usr/bin/{name}"

    monkeypatch.setattr(shutil, "which", system_program)
    commands = []

    def run_checks(*errors, missing=False, root=True, denied=False, failure=None):
        monkeypatch.setattr(os, "geteuid", lambda: 0 if root else 1000, raising=False)
        probes = iter((*errors, b""))

        def fake_run(command, *, cwd=None, check=False, capture_output=False, **kwargs):
            assert check and cwd == tmp_path
            if command == SUDO:
                commands.append(command)
                assert capture_output
                if denied:
                    raise subprocess.CalledProcessError(1, command)
                return subprocess.CompletedProcess(command, 0)
            if command[:2] == [PYTHON, "-c"]:
                assert capture_output
                assert "from playwright.sync_api import sync_playwright" in command[2]
                if "chromium.launch" in command[2]:
                    commands.append("start")
                    error = next(probes)
                    if error:
                        raise subprocess.CalledProcessError(1, command, stderr=error)
                    return subprocess.CompletedProcess(command, 0)
                commands.append("import")
                if missing:
                    raise subprocess.CalledProcessError(1, command)
                return subprocess.CompletedProcess(command, 0)
            commands.append(command)
            if command == DEPS or command[-1] == "libatomic1":
                assert kwargs["env"]["DEBIAN_FRONTEND"] == "noninteractive"
                assert kwargs["stdin"] == subprocess.DEVNULL
            if command == DEPS:
                assert kwargs["start_new_session"]
            if command == failure:
                raise subprocess.CalledProcessError(1, command)
            return subprocess.CompletedProcess(command, 0)

        monkeypatch.setattr(subprocess, "run", fake_run)
        ensure_browser(PYTHON, tmp_path)

    return run_checks, commands


@pytest.mark.parametrize(
    ("missing", "errors", "expected"),
    [
        (False, [], ["import", "start"]),
        (True, [], ["import", PIP, "start"]),
        (False, [b"missing"], ["import", "start", CHROMIUM, "start"]),
        (True, [b"missing"], ["import", PIP, "start", CHROMIUM, "start"]),
    ],
)
def test_installs_only_missing_components(browser_commands, missing, errors, expected):
    run, commands = browser_commands
    run(*errors, missing=missing)
    assert commands == expected


def test_root_can_repair_node_without_downloading_chromium(browser_commands):
    run, commands = browser_commands
    run(b"libatomic.so.1")
    assert commands == ["import", "start", UPDATE, ATOMIC, "start"]


@pytest.mark.parametrize("platform", ["win32", "linux"])
def test_system_installs_require_linux_and_apt(browser_commands, monkeypatch, platform):
    run, commands = browser_commands
    monkeypatch.setattr(sys, "platform", platform)
    if platform == "linux":
        monkeypatch.setattr(shutil, "which", lambda _, path: None)
    with pytest.raises(RuntimeError, match="kunde inte starta"):
        run(b"libatomic.so.1", b"Host system is missing dependencies")
    assert commands == ["import", "start", CHROMIUM, "start"]


@pytest.mark.parametrize(
    "error", [b"error while loading shared libraries", b"Host system is missing dependencies"]
)
def test_installs_missing_linux_libraries_and_retries(browser_commands, error):
    run, commands = browser_commands
    run(b"libatomic.so.1", b"missing", error, root=False)
    assert commands == [
        "import", "start", SUDO, ["/usr/bin/sudo", "-n", *UPDATE], ["/usr/bin/sudo", "-n", *ATOMIC],
        "start", CHROMIUM, "start", SUDO, DEPS, "start",
    ]


@pytest.mark.parametrize(
    "errors", [(b"libatomic.so.1",), (b"missing", b"Host system is missing dependencies")]
)
def test_no_system_package_changes_when_sudo_needs_password(browser_commands, errors):
    run, commands = browser_commands
    with pytest.raises(RuntimeError, match="utan lösenord"):
        run(*errors, root=False, denied=True)
    assert commands[-1] == SUDO
    assert all(cmd in ("import", "start", CHROMIUM, SUDO) for cmd in commands)


@pytest.mark.parametrize(
    ("error", "failure", "message"),
    [
        (b"missing", PIP, "installera Playwright"),
        (b"missing", CHROMIUM, "installera Chromium"),
        (b"libatomic.so.1", ATOMIC, "installera systembiblioteken"),
        (b"missing", None, "kunde inte starta"),
    ],
)
def test_aborts_before_pytest_when_setup_fails(browser_commands, error, failure, message):
    run, _ = browser_commands
    with pytest.raises(RuntimeError, match=message):
        run(error, b"unknown", missing=True, failure=failure)


# Copyright (c) Liam Suorsa and Mika Suorsa
