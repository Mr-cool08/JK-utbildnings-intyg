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
10. retain the current app image and build before stopping any service
11. wait for healthy services before starting the integration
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
from typing import TYPE_CHECKING, Any, Iterable, Iterator, List

from dotenv import load_dotenv

if TYPE_CHECKING or __package__:
    from . import dev_browser
else:
    import dev_browser

COMPOSE_FILE = "docker-compose.yml"
DEBUG_COMPOSE_FILE = "docker-compose.debug.yml"
DEBUG_PROJECT = "jk-utbildnings-intyg-debug"
INTEGRATION_SERVICES = ("intyg-api", "intyg-aktiveringsmejl")
UP_OPTIONS = ("up", "-d", "--wait", "--wait-timeout", "300", "--no-build", "--pull", "never")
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
    command = ["docker", "compose", "-f", COMPOSE_FILE]
    if env and env.get("JKUPDATE_INTEGRATION") == "true":
        command.extend(["-f", "docker-compose.integration.yml"])
    return [*command, *args]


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
    excluded_services = {"expiry_reminder", *INTEGRATION_SERVICES}
    if not _is_debug_environment(compose_env):
        excluded_services.update({"dev_http", "vscode"})
    filtered_services = [
        service
        for service in services
        if service not in excluded_services
    ]
    if not filtered_services:
        raise RuntimeError("Inga docker compose-tjanster kunde startas.")

    return _compose_command(*UP_OPTIONS, *filtered_services, env=compose_env)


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


def ensure_browser(python: str, root: Path) -> None:
    def probe(command: list[str]) -> bytes | None:
        try:
            _run(command, cwd=root, capture_output=True)
        except subprocess.CalledProcessError as exc:
            return exc.stderr or b""
        return None

    def install(
        command: list[str], message: str, *, system: bool = False,
        start_new_session: bool = False,
    ) -> None:
        try:
            _run(
                command, cwd=root, start_new_session=start_new_session,
                env={**os.environ, "DEBIAN_FRONTEND": "noninteractive"} if system else None,
                stdin=subprocess.DEVNULL if system else None,
            )
        except subprocess.CalledProcessError as exc:
            raise RuntimeError(message) from exc

    dev_browser.prepare_browser(python, probe, install)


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
    if len(schedule.split()) != 5 or any(char in schedule for char in "\n\r%"):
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
        env={**os.environ, "LC_ALL": "C"},
        capture_output=True,
        check=False,
        text=True,
    )

    if result.returncode == 0:
        current_crontab = result.stdout
    elif result.returncode == 1 and result.stderr.startswith("no crontab for "):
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
    # Behåll andra projekt och användarens manuellt pausade jobb.
    command = cron_line.split(maxsplit=5)[5]
    updated_lines = []
    replaced = False
    for line in existing_lines:
        if line.lstrip().startswith("#") and line.rstrip().endswith(command):
            print("Påminnelsejobbet är pausat. Kontrollera schemat före återstart.")
            return
        if line.split(maxsplit=5)[5:] != [command]:
            updated_lines.append(line)
        elif not replaced:
            updated_lines.append(cron_line)
            replaced = True
    if not replaced:
        updated_lines.append(cron_line)
    if updated_lines == existing_lines:
        print("Cron för utgångspåminnelser finns redan.")
        return

    updated_crontab = "\n".join(updated_lines) + "\n"
    subprocess.run(
        ["crontab", "-"],
        check=True,
        input=updated_crontab,
        text=True,
    )
    print("Uppdaterade cron för utgångspåminnelser.")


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


def _pull_changes(root: Path) -> None:
    try:
        _run(["git", "pull", "--ff-only"], cwd=root)
    except subprocess.CalledProcessError as exc:
        raise SystemExit(
            "Uppdateringen avbröts eftersom git pull --ff-only misslyckades. "
            "Läs Git-felet ovan och kör git status -sb i projektmappen. "
            "Om grenarna har gått isär behöver du hantera det manuellt. "
            "Inga containrar har stoppats."
        ) from exc


def _prepare_update(root: Path, compose_env: dict[str, str]) -> None:
    time.sleep(5)
    _run_os_upgrade_if_enabled()
    _run(["docker", "system", "df"])

    pip_cmd = _build_venv_command(root, "pip", "pip.exe")

    for requirement in _find_requirements(root):
        print(f"Installerar {requirement.relative_to(root)}")
        _run([*pip_cmd, "install", "-r", str(requirement)], cwd=root)

    _run_tests(root, compose_env)


def _current_app(root: Path, env: dict[str, str]) -> str | None:
    # En integration som inte ingår i grundfilen visas som föräldralös.
    result = _run(
        _compose_command(
            "ps", "--all", "--orphans=true", "--format", "{{.Service}} {{.State}} {{.ID}}",
            env=env,
        ),
        cwd=root, env=env, capture_output=True, text=True,
    )
    app_id = None
    for line in (result.stdout or "").splitlines():
        service, state, container_id = line.split()
        if service in INTEGRATION_SERVICES and not _is_debug_environment(env):
            env["JKUPDATE_INTEGRATION"] = "true"
        if state == "running" and service == "expiry_reminder":
            raise RuntimeError("Vänta tills pågående påminnelsejobb har avslutats.")
        if state == "running" and service == "app":
            app_id = container_id
    return app_id


def _rollback_tag(project: str, image_id: str) -> str:
    if not re.fullmatch(r"[a-f0-9]{64}", image_id):
        raise ValueError("Ange appbildens fullständiga ID med 64 hextecken.")
    return f"{project}-app:rollback-{image_id}"


def _retain_app_image(project: str, container: str) -> None:
    result = _run(
        ["docker", "container", "inspect", "--format", "{{.Image}}", container],
        capture_output=True, text=True,
    )
    image = result.stdout.strip()
    image_id = image.removeprefix("sha256:")
    _run(["docker", "image", "tag", image, _rollback_tag(project, image_id)])
    print(f"Sparad appbild för manuell återgång med --rollback {image_id}", flush=True)


def _stop_integration(root: Path, env: dict[str, str]) -> None:
    if env.get("JKUPDATE_INTEGRATION") == "true":
        _run(_compose_command("stop", *INTEGRATION_SERVICES, env=env), cwd=root, env=env)


def _stop_after_start_error(root: Path, env: dict[str, str]) -> None:
    try:
        _stop_integration(root, env)
    except (OSError, subprocess.CalledProcessError, KeyboardInterrupt):
        print("Stoppet kunde inte bekräftas. Kontrollera integrationen direkt.", file=sys.stderr)


def _integration_state(root: Path, env: dict[str, str]) -> dict[str, tuple[str, str, str]]:
    result = _run(
        _compose_command(
            "ps", "--all", "--no-trunc", "--format", "{{.Service}}|{{.ID}}|{{.State}}|{{.Health}}",
            "app", "postgres", *INTEGRATION_SERVICES, env=env,
        ),
        cwd=root, env=env, capture_output=True, text=True,
    )
    services = {}
    for line in (result.stdout or "").splitlines():
        service, container, state, health = line.split("|")
        if service in services or not container:
            return {}
        services[service] = (container, state, health)
    return services


def _resume_integration(
    root: Path, env: dict[str, str], before: dict[str, tuple[str, str, str]],
) -> None:
    restart = {
        s: before[s][0] for s in INTEGRATION_SERVICES if s in before and before[s][1] == "running"
    }
    try:
        after = _integration_state(root, env)
        unchanged = all(
            s in before and before[s][1:] == ("running", "healthy") and before[s] == after.get(s)
            for s in ("app", "postgres")
        )
        stopped = all(
            s in after and after[s][:2] == (container, "exited")
            for s, container in restart.items()
        )
        if not (restart and unchanged and stopped):
            print(
                "Integrationen förblir pausad. Kontrollera app, databas och tidigare "
                "driftstatus innan du startar integrationen manuellt.", file=sys.stderr,
            )
            return
        _run(["docker", "container", "start", *restart.values()], cwd=root, env=env)
        print("Tidigare körande integrationscontainrar har startats igen.", file=sys.stderr)
    except (OSError, subprocess.CalledProcessError, ValueError, KeyboardInterrupt):
        print(
            "Kunde inte återstarta integrationen säkert. Kontrollera containerstatus "
            "och loggar före manuell återstart.", file=sys.stderr,
        )
        _stop_after_start_error(root, env)


def _rollback_app(root: Path, env: dict[str, str], project: str, image_id: str) -> None:
    tag = _rollback_tag(project, image_id)
    image = _run(
        ["docker", "image", "inspect", "--format", "{{.Id}}", tag],
        capture_output=True, text=True,
    )
    if image.stdout.strip() != f"sha256:{image_id}":
        raise RuntimeError("Den sparade appbilden stämmer inte med angivet ID.")
    _stop_integration(root, env)
    _run(
        _compose_command("-f", "-", *UP_OPTIONS, "--no-deps", "app", env=env),
        input=json.dumps({"services": {"app": {"image": tag}}}), text=True,
        cwd=root, env=env,
    )
    print("Tidigare appbild startad. Kontrollera databasen och jobben före återstart.")


def _deploy(root: Path, env: dict[str, str], config: dict[str, Any]) -> None:
    up = _build_compose_up_command(config, env)
    debug = _is_debug_environment(env)
    images = ["app"] if debug else ["app", "expiry_reminder"]
    external = [s for s in config["services"] if s not in images and s not in INTEGRATION_SERVICES]
    if external:
        _run(_compose_command("pull", *external, env=env), cwd=root, env=env)
    _run(_compose_command("build", "--no-cache", *images, env=env), cwd=root, env=env)
    integration = env.get("JKUPDATE_INTEGRATION") == "true"
    previous = _integration_state(root, env) if integration else {}
    _stop_integration(root, env)
    try:
        _run(up, cwd=root, env=env)
    except (OSError, subprocess.CalledProcessError, KeyboardInterrupt):
        if integration:
            _resume_integration(root, env, previous)
        raise
    if integration:
        try:
            for service in INTEGRATION_SERVICES:
                _run(
                    _compose_command(*UP_OPTIONS, "--no-deps", service, env=env),
                    cwd=root, env=env,
                )
        except (OSError, subprocess.CalledProcessError, KeyboardInterrupt):
            _stop_after_start_error(root, env)
            raise
    if not debug:
        _ensure_expiry_reminder_cron(root)


def main(*, integration: bool = False, no_pull: bool = False, rollback: str | None = None) -> None:
    root = Path(__file__).resolve().parent.parent
    _load_project_environment(root)
    compose_env = os.environ.copy()
    compose_env["POSTGRES_PUBLIC_PORT"] = _get_valid_postgres_public_port()
    compose_env.pop("JKUPDATE_INTEGRATION", None)
    if integration:
        if _is_debug_environment(compose_env):
            raise ValueError("Integrationen får inte kombineras med debugläge.")
        compose_env["JKUPDATE_INTEGRATION"] = "true"
    _run(_compose_command("ps", "--all", env=compose_env), cwd=root, env=compose_env)
    if rollback is None:
        if not no_pull:
            _pull_changes(root)
        _prepare_update(root, compose_env)

    current_app = _current_app(root, compose_env)
    config = _read_compose_config(root, compose_env)
    project_name = config.get("name")
    if not isinstance(project_name, str) or not project_name.strip():
        raise RuntimeError("Kunde inte fastställa namnet på Docker Compose-projektet.")
    if rollback is not None:
        _rollback_app(root, compose_env, project_name, rollback)
        return
    if current_app:
        _retain_app_image(project_name, current_app)
    _deploy(root, compose_env, config)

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
    parser.add_argument("--integration", action="store_true", help="Ta med den interna integrationen.")
    parser.add_argument("--no-pull", action="store_true", help="Använd redan hämtad Git-revision.")
    parser.add_argument("--rollback", help="Starta endast tidigare appbild efter schemakontroll.")
    main(**vars(parser.parse_args()))

# Copyright (c) Liam Suorsa and Mika Suorsa
