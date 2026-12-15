#!/usr/bin/env python3
"""Helper script for performing an update workflow.

The updater can be invoked directly or as a module.

The sequence executed by :func:`main` is:

1. display current Docker container status
2. pull Git updates only if the branch can fast-forward
3. pause five seconds and optionally run OS package update/upgrade
4. display Docker storage usage
5. locate virtualenv commands
6. find Python requirements
7. install Python requirements found in the repo tree
8. prepare PostgreSQL and Chromium in dev mode and run pytest
9. pull latest images and read the Compose configuration
10. stop main compose containers
11. rebuild and bring up the main compose services without cache
12. ensure cron is configured for expiry reminders
13. display live ``docker stats`` for sixty seconds
14. remove stopped containers belonging to the Compose project

Most shell steps are executed via :func:`_run`. If a command fails,
underlying exceptions such as ``subprocess.CalledProcessError`` and
``OSError`` (or other standard exceptions) can bubble up to :func:`main`.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import shlex
import shutil
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any, Iterable, Iterator, List

from dotenv import load_dotenv

if __package__:
    from .dev_browser import ensure_browser
else:
    from dev_browser import ensure_browser

COMPOSE_FILE = "docker-compose.yml"
DEBUG_COMPOSE_FILE = "docker-compose.debug.yml"
DEBUG_PROJECT = "jk-utbildnings-intyg-debug"
DEFAULT_EXPIRY_REMINDER_CRON_SCHEDULE = "0 7 1 * *"
EXPIRY_REMINDER_CRON_MARKER = "# jk-utbildnings-intyg expiry_reminder"


# --- helpers ----------------------------------------------------------------


def _build_venv_command(root: Path, unix_exe: str, win_exe: str) -> list[str]:
    """Return the full path to an executable inside the project's venv."""

    venv_dirs = ("venv", ".venv")
    if sys.platform.startswith("win"):
        layout = (("Scripts", win_exe), ("bin", unix_exe))
    else:
        layout = (("bin", unix_exe), ("Scripts", win_exe))

    for v in venv_dirs:
        for folder, exe in layout:
            candidate = root / v / folder / exe
            if candidate.is_file():
                return [str(candidate)]
    raise FileNotFoundError(f"Could not locate {unix_exe} in a venv directory.")


def _find_requirements(root: Path) -> List[Path]:
    """Recursively locate all ``requirements.txt`` files, excluding venvs."""

    excluded = {".git", "venv", ".venv", "__pycache__"}
    reqs: List[Path] = []
    for p in root.rglob("requirements.txt"):
        if any(part in excluded for part in p.parts):
            continue
        reqs.append(p)
    return sorted(reqs)


def _run(cmd: Iterable[str], **kwargs) -> subprocess.CompletedProcess:
    """Run a command and raise on failure."""

    print("$", " ".join(cmd))
    return subprocess.run(list(cmd), check=True, **kwargs)


def _is_debug_environment(env: dict[str, str]) -> bool:
    return env.get("DEV_MODE", "").strip().lower() == "true"


def _compose_command(*args: str, env: dict[str, str] | None = None) -> list[str]:
    # Använd aldrig produktionsprojektets namn, nät eller volymer i debugläge.
    if env is not None and _is_debug_environment(env):
        return [
            "docker", "compose", "-f", DEBUG_COMPOSE_FILE,
            "--project-name", DEBUG_PROJECT, *args,
        ]
    return ["docker", "compose", "-f", COMPOSE_FILE, *args]


def _get_valid_postgres_public_port(default: str = "1543") -> str:
    """Return a valid host port for the postgres compose mapping."""

    raw = os.getenv("POSTGRES_PUBLIC_PORT")
    if not raw:
        return default

    try:
        port = int(raw)
    except ValueError:
        print(
            f"Ogiltigt värde i POSTGRES_PUBLIC_PORT, använder standardport {default}."
        )
        return default

    if 1 <= port <= 65535:
        return str(port)

    print(
        f"POSTGRES_PUBLIC_PORT måste vara mellan 1 och 65535, använder standardport {default}."
    )
    return default


def _command_exists(command: str) -> bool:
    return shutil.which(command) is not None


def _read_compose_config(root: Path, compose_env: dict[str, str]) -> dict[str, Any]:
    result = _run(
        _compose_command("config", "--format", "json", env=compose_env),
        cwd=root,
        env=compose_env,
        capture_output=True,
        text=True,
    )
    output = (result.stdout or "").strip()
    if not output:
        raise RuntimeError("Kunde inte läsa Docker Compose-konfigurationen.")
    return json.loads(output)


def _build_compose_up_command(
    config: dict[str, Any], compose_env: dict[str, str]
) -> list[str]:
    """Build a compose up command that excludes one-shot reminder services."""

    services = list((config.get("services") or {}).keys())
    excluded_services = {"expiry_reminder"}
    if not _is_debug_environment(compose_env):
        excluded_services.update({"dev_http", "vscode"})
    filtered_services = [
        service
        for service in services
        if service not in excluded_services
    ]
    if not filtered_services:
        raise RuntimeError("Inga docker compose-tjanster kunde startas.")

    return _compose_command("up", "-d", *filtered_services, env=compose_env)


def _load_project_environment(root: Path) -> None:
    env_paths = ("/config/.env", os.path.join(str(root), ".env"))
    for env_path in env_paths:
        if os.path.isfile(env_path):
            load_dotenv(env_path, override=False)


def _build_pytest_environment(root: Path) -> dict[str, str]:
    """Build a deterministic environment for pytest runs."""

    log_dir = root / ".pytest_tmp" / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)

    env = os.environ.copy()
    env.update(
        {
            "DATABASE_URL": "sqlite:///:memory:",
            "DEV_MODE": "false",
            "DISABLE_EMAILS": "true",
            "LOG_FILE": os.fspath(log_dir / "pytest.log"),
            "admin_username": "test_admin",
            "admin_password": "test_password_123",
            "secret_key": "test-secret-key",
        }
    )
    return env


def _wait_for_postgres(container: str) -> None:
    # Under initieringen svarar en tillfällig server enbart på Unix-socket.
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        result = subprocess.run(
            [
                "docker", "exec", container, "pg_isready",
                "-h", "127.0.0.1", "-U", "postgres", "-d", "postgres",
            ],
            capture_output=True,
            timeout=10,
        )
        if result.returncode == 0:
            return
        time.sleep(1)
    raise RuntimeError("PostgreSQL för testerna blev inte redo inom 60 sekunder.")


def _test_postgres_port(container: str) -> int:
    result = _run(
        ["docker", "port", container, "5432/tcp"],
        stdout=subprocess.PIPE,
        text=True,
    )
    match = re.fullmatch(r"127\.0\.0\.1:(\d{1,5})", result.stdout.strip())
    if not match or not 1 <= int(match[1]) <= 65535:
        raise RuntimeError("Ogiltig lokal port för PostgreSQL-testservern.")
    return int(match[1])


@contextmanager
def _temporary_test_postgres() -> Iterator[str]:
    # Docker skriver id:t redan när containern skapas, även om starten avbryts.
    password = secrets.token_hex(24)
    with TemporaryDirectory(prefix="jk-pytest-") as directory:
        cidfile = Path(directory) / "postgres.cid"
        try:
            _run(
                [
                    "docker", "run", "--detach", "--rm", "--cidfile", str(cidfile),
                    "--publish", "127.0.0.1::5432", "--env", "POSTGRES_PASSWORD",
                    "--tmpfs", "/var/lib/postgresql/data", "postgres:16",
                ],
                # Skicka aldrig lösenordet i kommandologgen.
                env={**os.environ, "POSTGRES_PASSWORD": password},
            )
            container = cidfile.read_text(encoding="ascii").strip()
            port = _test_postgres_port(container)
            _wait_for_postgres(container)
            yield f"postgresql+psycopg2://postgres:{password}@127.0.0.1:{port}/postgres"
        finally:
            if cidfile.is_file():
                container = cidfile.read_text(encoding="ascii").strip()
                if re.fullmatch(r"[a-f0-9]{64}", container):
                    _remove_test_postgres(container)


def _remove_test_postgres(container: str) -> None:
    # Ett städfel får inte dölja varför uppdateringen redan avbröts.
    failed = sys.exc_info()[0] is not None
    try:
        _run(["docker", "rm", "--force", container])
    except (OSError, subprocess.CalledProcessError):
        if not failed:
            raise
        print(f"Kontrollera att testcontainern {container} är borttagen.", file=sys.stderr)


def _run_tests(root: Path, compose_env: dict[str, str]) -> None:
    test_env = _build_pytest_environment(root)
    if not _is_debug_environment(compose_env):
        pytest = _build_venv_command(root, "pytest", "pytest.exe")
        _run([*pytest, "-n", "auto", "-q"], cwd=root, env=test_env)
        return

    python = _build_venv_command(root, "python", "python.exe")[0]
    ensure_browser(python, root)
    with _temporary_test_postgres() as address:
        test_env["TEST_ADMIN_POSTGRES_URL"] = address
        _run(
            [python, "-m", "pytest", "-n", "auto", "-q", "-rs"],
            cwd=root,
            env=test_env,
        )


def _get_expiry_reminder_cron_schedule() -> str:
    schedule = (
        os.getenv(
            "CERTIFICATE_EXPIRY_REMINDER_CRON_SCHEDULE",
            DEFAULT_EXPIRY_REMINDER_CRON_SCHEDULE,
        ).strip()
        or DEFAULT_EXPIRY_REMINDER_CRON_SCHEDULE
    )
    if len(schedule.split()) != 5:
        raise ValueError(
            "CERTIFICATE_EXPIRY_REMINDER_CRON_SCHEDULE måste vara ett cron-uttryck med fem fält."
        )
    return schedule


def _build_expiry_reminder_cron_line(root: Path) -> str:
    project_root = shlex.quote(root.as_posix())
    schedule = _get_expiry_reminder_cron_schedule()
    return (
        f"{schedule} cd {project_root} && docker compose "
        f"-f {COMPOSE_FILE} run --rm expiry_reminder "
        f"{EXPIRY_REMINDER_CRON_MARKER}"
    )


def _ensure_expiry_reminder_cron(root: Path) -> None:
    _load_project_environment(root)
    if os.name == "nt":
        print("Hoppar över cron för utgångspåminnelser: cron stöds inte på Windows.")
        return

    if not _command_exists("crontab"):
        print(
            "Hoppar över cron för utgångspåminnelser: crontab finns inte installerat."
        )
        return

    result = subprocess.run(
        ["crontab", "-l"],
        capture_output=True,
        check=False,
        text=True,
    )

    if result.returncode == 0:
        current_crontab = result.stdout
    elif result.returncode == 1 and not result.stdout.strip():
        current_crontab = ""
    else:
        raise subprocess.CalledProcessError(
            result.returncode,
            result.args,
            output=result.stdout,
            stderr=result.stderr,
        )

    cron_line = _build_expiry_reminder_cron_line(root)
    existing_lines = current_crontab.splitlines()
    if any(
        EXPIRY_REMINDER_CRON_MARKER in line or line.strip() == cron_line
        for line in existing_lines
    ):
        print("Cron för utgångspåminnelser finns redan.")
        return

    updated_lines = [*existing_lines, cron_line]
    updated_crontab = "\n".join(updated_lines).rstrip("\n") + "\n"
    subprocess.run(
        ["crontab", "-"],
        check=True,
        input=updated_crontab,
        text=True,
    )
    print("Lade till cron för utgångspåminnelser.")


def _os_upgrade_enabled() -> bool:
    raw = os.getenv("ENABLE_OS_UPGRADE") or os.getenv("CHECK_OS_UPDATES")
    if not raw:
        return False
    return raw.strip().lower() in {"1", "true", "on", "ja", "yes"}


def _run_os_upgrade_if_enabled() -> None:
    if not _os_upgrade_enabled():
        print("OS-uppdatering är avstängd. Sätt ENABLE_OS_UPGRADE=true för att aktivera.")
        return

    if not _command_exists("apt-get"):
        print("Hoppar över OS-uppdatering: apt-get finns inte i miljön.")
        return

    prefix: list[str] = []
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        sudo = shutil.which("sudo")
        if not sudo:
            print("Hoppar över OS-uppdatering: kräver root eller sudo -n utan prompt.")
            return

        # Kontrollera sudo separat så att fel från apt-get fortfarande avbryter.
        prefix = [sudo, "-n"]
        try:
            _run([*prefix, "-v"])
        except subprocess.CalledProcessError:
            print(
                "Varning! Hoppar över OS-uppdateringen eftersom sudo inte "
                "kunde verifieras utan lösenordsfråga. Appuppdateringen "
                "fortsätter. Sätt ENABLE_OS_UPGRADE=false om du hanterar "
                "systempaket separat.",
                file=sys.stderr,
            )
            return

    apt = [*prefix, "env", "DEBIAN_FRONTEND=noninteractive", "apt-get"]
    _run([*apt, "update"])
    _run(
        [
            *apt, "upgrade", "-y",
            "-o", "Dpkg::Options::=--force-confdef",
            "-o", "Dpkg::Options::=--force-confold",
        ]
    )


# --- workflow ---------------------------------------------------------------


def main() -> None:
    root = Path(__file__).resolve().parent.parent
    _load_project_environment(root)
    compose_env = os.environ.copy()
    compose_env["POSTGRES_PUBLIC_PORT"] = _get_valid_postgres_public_port()

    # Visa status innan uppdateringen börjar.
    _run(_compose_command("ps", "--all", env=compose_env), cwd=root, env=compose_env)

    # Låt aldrig en automatisk uppdatering slå ihop olika grenhistoriker.
    try:
        _run(["git", "pull", "--ff-only"], cwd=root)
    except subprocess.CalledProcessError as exc:
        raise SystemExit(
            "Uppdateringen avbröts eftersom git pull --ff-only misslyckades. "
            "Läs Git-felet ovan och kör git status -sb i projektmappen. "
            "Om grenarna har gått isär behöver du hantera det manuellt. "
            "Inga containrar har stoppats."
        ) from exc

    time.sleep(5)
    _run_os_upgrade_if_enabled()
    _run(["docker", "system", "df"])

    pip_cmd = _build_venv_command(root, "pip", "pip.exe")

    # 7. install requirements
    reqs = _find_requirements(root)
    if not reqs:
        print("No requirements files found.")
    else:
        for r in reqs:
            print(f"Installing {r.relative_to(root)}")
            _run([*pip_cmd, "install", "-r", str(r)], cwd=root)

    # 8. run pytest
    _run_tests(root, compose_env)

    # 8.5 pull images
    _run(_compose_command("pull", env=compose_env), cwd=root, env=compose_env)

    # Läs Compose-konfigurationen innan några tjänster stoppas.
    config = _read_compose_config(root, compose_env)
    project_name = config.get("name")
    if not isinstance(project_name, str) or not project_name.strip():
        raise RuntimeError("Kunde inte fastställa namnet på Docker Compose-projektet.")
    compose_up = _build_compose_up_command(config, compose_env)

    # 8. stop containers
    _run(_compose_command("stop", env=compose_env), cwd=root, env=compose_env)

    # 9. rebuild & up without cache
    _run(
        _compose_command("build", "--no-cache", env=compose_env),
        cwd=root,
        env=compose_env,
    )
    _run(compose_up, cwd=root, env=compose_env)
    if not _is_debug_environment(compose_env):
        _ensure_expiry_reminder_cron(root)

    # 13. show stats for 60 seconds
    proc = subprocess.Popen(["docker", "stats", "--all"], cwd=root)
    try:
        time.sleep(60)
    finally:
        proc.terminate()
        proc.wait()

    # Docker filtrerar på Compose-projektets etikett och på stoppade containrar.
    _run(
        [
            "docker", "container", "prune", "--force", "--filter",
            f"label=com.docker.compose.project={project_name}",
        ],
        cwd=root,
        env=compose_env,
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Uppdatera applikationen.")
    parser.parse_args()
    main()

# Copyright (c) Liam Suorsa and Mika Suorsa
