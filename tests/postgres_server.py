"""Gemensam PostgreSQL-server för en pytest-körning."""

import os
import re
import secrets
import subprocess
import sys
import time
from contextlib import ExitStack, contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Iterator

import pytest


def configure_postgres(config: pytest.Config) -> None:
    if (
        config.option.collectonly
        or hasattr(config, "workerinput")
        or os.getenv("TEST_ADMIN_POSTGRES_URL", "").strip()
    ):
        return

    stack = ExitStack()
    config.add_cleanup(stack.close)
    try:
        address = stack.enter_context(temporary_postgres())
    except (OSError, subprocess.SubprocessError, RuntimeError) as exc:
        raise pytest.UsageError(
            "Kunde inte starta PostgreSQL för testerna. Kontrollera Docker "
            f"eller ange TEST_ADMIN_POSTGRES_URL för en lokal testserver. {exc}"
        ) from exc
    env = stack.enter_context(pytest.MonkeyPatch.context())
    env.setenv("TEST_ADMIN_POSTGRES_URL", address)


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
    result = subprocess.run(
        ["docker", "port", container, "5432/tcp"],
        stdout=subprocess.PIPE,
        check=True,
        text=True,
    )
    match = re.fullmatch(r"127\.0\.0\.1:(\d{1,5})", result.stdout.strip())
    if not match or not 1 <= int(match[1]) <= 65535:
        raise RuntimeError("Ogiltig lokal port för PostgreSQL-testservern.")
    return int(match[1])


@contextmanager
def temporary_postgres() -> Iterator[str]:
    # Docker skriver id:t redan när containern skapas, även om starten avbryts.
    password = secrets.token_hex(24)
    with TemporaryDirectory(prefix="jk-pytest-") as directory:
        cidfile = Path(directory) / "postgres.cid"
        try:
            subprocess.run(
                [
                    "docker", "run", "--detach", "--rm", "--cidfile", str(cidfile),
                    "--publish", "127.0.0.1::5432", "--env", "POSTGRES_PASSWORD",
                    "--tmpfs", "/var/lib/postgresql/data", "postgres:16",
                ],
                check=True,
                stdout=subprocess.DEVNULL,
                env={**os.environ, "POSTGRES_PASSWORD": password},
            )
            container = cidfile.read_text(encoding="ascii").strip()
            port = _test_postgres_port(container)
            _wait_for_postgres(container)
            yield f"postgresql+psycopg2://postgres:{password}@127.0.0.1:{port}/postgres"
        finally:
            _remove_test_postgres(cidfile)


def _remove_test_postgres(cidfile: Path) -> None:
    if not cidfile.is_file():
        return
    container = cidfile.read_text(encoding="ascii").strip()
    if not re.fullmatch(r"[a-f0-9]{64}", container):
        return

    # Ett städfel får inte dölja det ursprungliga startfelet.
    failed = sys.exc_info()[0] is not None
    try:
        subprocess.run(
            ["docker", "rm", "--force", container], check=True, stdout=subprocess.DEVNULL
        )
    except (OSError, subprocess.CalledProcessError):
        if not failed:
            raise
        print(f"Kontrollera att testcontainern {container} är borttagen.", file=sys.stderr)


# Copyright (c) Liam Suorsa and Mika Suorsa
