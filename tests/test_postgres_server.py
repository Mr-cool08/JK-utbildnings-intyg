import os
import subprocess
from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import pytest

import postgres_server as pg


@pytest.mark.parametrize("dev_mode", ["true", "false"])
@pytest.mark.parametrize("original", [None, ""])
def test_one_postgres_server_per_session(monkeypatch, dev_mode, original):
    monkeypatch.setenv("DEV_MODE", dev_mode)
    if original is None:
        monkeypatch.delenv("TEST_ADMIN_POSTGRES_URL", raising=False)
    else:
        monkeypatch.setenv("TEST_ADMIN_POSTGRES_URL", original)
    original_password = uuid4().hex
    monkeypatch.setenv("POSTGRES_PASSWORD", original_password)
    monkeypatch.setattr(pg.secrets, "token_hex", lambda length: "slumpat")
    container = "a" * 64
    commands = []

    def run(cmd, **kwargs):
        commands.append(cmd)
        if cmd[1] == "run":
            assert "--rm" in cmd and "--detach" in cmd
            assert cmd[cmd.index("--publish") + 1] == "127.0.0.1::5432"
            assert cmd[cmd.index("--env") + 1] == "POSTGRES_PASSWORD"
            assert cmd[-1] == "postgres:16"
            assert kwargs["env"]["POSTGRES_PASSWORD"] == "slumpat"
            Path(cmd[cmd.index("--cidfile") + 1]).write_text(container, encoding="ascii")
        if cmd[1] == "port":
            return subprocess.CompletedProcess(cmd, 0, "127.0.0.1:49160\n")
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(subprocess, "run", run)
    with ExitStack() as cleanup:
        config = SimpleNamespace(
            option=SimpleNamespace(collectonly=False), add_cleanup=cleanup.callback
        )
        pg.configure_postgres(config)
        assert os.environ["TEST_ADMIN_POSTGRES_URL"] == (
            "postgresql+psycopg2://postgres:slumpat@127.0.0.1:49160/postgres"
        )
        worker = SimpleNamespace(option=config.option, workerinput={})
        pg.configure_postgres(worker)
        assert [cmd[1] for cmd in commands] == ["run", "port", "exec"]
        assert os.environ["POSTGRES_PASSWORD"] == original_password
        assert all("slumpat" not in " ".join(cmd) for cmd in commands)

    assert commands[-1] == ["docker", "rm", "--force", container]
    assert os.getenv("TEST_ADMIN_POSTGRES_URL") == original


@pytest.mark.parametrize("mode", ["configured", "collectonly", "worker"])
def test_postgres_startup_is_skipped_when_unnecessary(monkeypatch, mode):
    monkeypatch.delenv("TEST_ADMIN_POSTGRES_URL", raising=False)
    config = SimpleNamespace(option=SimpleNamespace(collectonly=mode == "collectonly"))
    if mode == "configured":
        monkeypatch.setenv("TEST_ADMIN_POSTGRES_URL", "postgresql://127.0.0.1/postgres")
    if mode == "worker":
        config.workerinput = {}
    address = os.getenv("TEST_ADMIN_POSTGRES_URL")
    monkeypatch.setattr(pg, "temporary_postgres", lambda: pytest.fail("Oväntad container"))
    pg.configure_postgres(config)
    assert os.getenv("TEST_ADMIN_POSTGRES_URL") == address


def test_unavailable_docker_explains_how_to_select_a_server(monkeypatch):
    monkeypatch.delenv("TEST_ADMIN_POSTGRES_URL", raising=False)

    def unavailable(*args, **kwargs):
        raise FileNotFoundError("docker")

    monkeypatch.setattr(subprocess, "run", unavailable)
    with ExitStack() as cleanup:
        config = SimpleNamespace(
            option=SimpleNamespace(collectonly=False), add_cleanup=cleanup.callback
        )
        with pytest.raises(pytest.UsageError, match="Docker.*TEST_ADMIN_POSTGRES_URL"):
            pg.configure_postgres(config)
    assert "TEST_ADMIN_POSTGRES_URL" not in os.environ


@pytest.mark.parametrize("bad_port", [True, False])
def test_postgres_setup_failure_removes_only_own_container(monkeypatch, bad_port):
    commands = []
    container = "c" * 64

    def fake_run(cmd, **kwargs):
        commands.append(cmd)
        if cmd[1] == "exec":
            return subprocess.CompletedProcess(cmd, 1)
        output = ""
        if cmd[1] == "run":
            Path(cmd[cmd.index("--cidfile") + 1]).write_text(container, encoding="ascii")
        if cmd[1] == "port":
            output = "0.0.0.0:5432" if bad_port else "127.0.0.1:49160"
        return subprocess.CompletedProcess(cmd, 0, output)

    times = iter([0, 0, 61])
    monkeypatch.setattr(subprocess, "run", fake_run)
    monkeypatch.setattr(pg.time, "monotonic", lambda: next(times))
    monkeypatch.setattr(pg.time, "sleep", lambda _: None)
    with pytest.raises(RuntimeError, match="lokal port" if bad_port else "60 sekunder"):
        with pg.temporary_postgres():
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

    monkeypatch.setattr(subprocess, "run", interrupt)
    with pytest.raises(KeyboardInterrupt):
        with pg.temporary_postgres():
            pytest.fail("Starten avbröts")

    if len(cid) == 64:
        assert removed == [["docker", "rm", "--force", cid]]
        assert cid in capsys.readouterr().err
    else:
        assert not removed


def test_postgres_waits_for_tcp_before_running_tests(monkeypatch):
    results = iter([2, 1, 0])
    delays = []

    def probe(cmd, **kwargs):
        assert cmd[:6] == ["docker", "exec", "test-id", "pg_isready", "-h", "127.0.0.1"]
        assert kwargs["timeout"] > 0
        return subprocess.CompletedProcess(cmd, next(results))

    monkeypatch.setattr(subprocess, "run", probe)
    monkeypatch.setattr(pg.time, "sleep", delays.append)
    pg._wait_for_postgres("test-id")
    assert delays == [1, 1]


# Copyright (c) Liam Suorsa and Mika Suorsa
