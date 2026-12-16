# Copyright (c) Liam Suorsa and Mika Suorsa
import os
import sys
from pathlib import Path
from uuid import uuid4

import pytest
import werkzeug

from postgres_server import configure_postgres

sys.path.append(os.path.dirname(os.path.dirname(__file__)))


def _force_test_environment() -> None:
    # Force a hermetic pytest configuration even when the caller has already
    # loaded a .env file into the process environment.
    os.environ["DATABASE_URL"] = "sqlite:///:memory:"
    os.environ["admin_username"] = "test_admin"
    os.environ["admin_password"] = "test_password_123"
    os.environ["secret_key"] = "test-secret-key"
    os.environ["DEV_MODE"] = "false"
    os.environ["LOG_LEVEL"] = "INFO"
    os.environ["DISABLE_EMAILS"] = "true"
    os.environ["EMAILS_ADMIN_ONLY"] = "false"
    # Tomma värden hindrar dotenv från att läsa in driftens mejluppgifter.
    for key in ("smtp_server", "smtp_user", "smtp_password", "smtp_from", "ADMIN_EMAIL"):
        os.environ[key] = ""
    os.environ["smtp_port"] = "587"
    os.environ["smtp_timeout"] = "10"


_force_test_environment()

# Ensure tests keep log output inside the workspace to avoid temp-dir permission issues.
_test_log_dir = Path(__file__).resolve().parents[1] / ".pytest_tmp" / "logs"
_test_log_dir.mkdir(parents=True, exist_ok=True)
# På Windows kan en loggfil inte roteras medan en annan arbetare har den öppen.
_test_log_file = os.fspath(_test_log_dir / f"pytest-{os.getpid()}.log")
os.environ["LOG_FILE"] = _test_log_file
import app  # noqa: E402
import functions  # noqa: E402
from services.pdf_scanner import ScanVerdict  # noqa: E402

if not hasattr(werkzeug, "__version__"):
    werkzeug.__version__ = "3.0.0"


def _uses_repo_shared_basetemp(config: pytest.Config) -> bool:
    basetemp = getattr(config.option, "basetemp", None)
    shared_basetemp = Path(config.rootpath) / ".pytest_tmp" / "run"
    if not basetemp:
        return True

    configured_basetemp = Path(str(basetemp))
    if not configured_basetemp.is_absolute():
        configured_basetemp = Path(config.rootpath) / configured_basetemp
    return configured_basetemp.resolve() == shared_basetemp.resolve()


@pytest.hookimpl(tryfirst=True)
def pytest_configure(config: pytest.Config) -> None:
    # Use a session-specific temp dir to avoid stale Windows locks between runs.
    if not _uses_repo_shared_basetemp(config):
        return

    temp_root = Path(config.rootpath) / ".pytest_tmp"
    temp_root.mkdir(parents=True, exist_ok=True)
    config.option.basetemp = os.fspath(
        temp_root / f"run-{os.getpid()}-{uuid4().hex[:8]}"
    )


@pytest.hookimpl(tryfirst=True)
def pytest_sessionstart(session: pytest.Session) -> None:
    # Starta före xdist så att alla lokala arbetare ärver samma testadress.
    configure_postgres(session.config)


def _prepare_database(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    db_url = f"sqlite:///{tmp_path / 'test.db'}"
    monkeypatch.setenv("DATABASE_URL", db_url)
    monkeypatch.setenv("admin_username", "test_admin")
    monkeypatch.setenv("admin_password", "test_password_123")
    functions.reset_engine()
    functions.create_database()
    app.app.secret_key = "test-secret"


@pytest.fixture(autouse=True)
def allow_pdf_scanning(monkeypatch: pytest.MonkeyPatch):
    """Stubba PDF-skanning för tester som inte behöver säkerhetskontrollen."""

    def _allow_scan(_content: bytes, _logger=None):
        return ScanVerdict("ALLOW", [])

    monkeypatch.setattr("functions.pdf.service.scan_pdf_bytes", _allow_scan)


@pytest.fixture(autouse=True)
def isolate_public_form_attempts(monkeypatch: pytest.MonkeyPatch) -> None:
    # Varje test får en egen historik. Alla anrop inom testet delar samma spärr.
    from functions import requests as request_limits

    monkeypatch.setattr(request_limits, "_public_form_attempts", {})
    monkeypatch.setattr(request_limits, "_last_cleanup", 0.0)


@pytest.fixture(autouse=True)
def allow_public_rate_limited_routes(
    request: pytest.FixtureRequest,
    monkeypatch: pytest.MonkeyPatch,
):
    if request.node.get_closest_marker("allow_public_rate_limited") is None:
        return
    monkeypatch.setattr(app, "register_public_submission", lambda _ip: True)


@pytest.fixture
def empty_db(tmp_path, monkeypatch):
    # Provide a fresh empty database for a test.
    _prepare_database(monkeypatch, tmp_path)
    return functions.get_engine()


@pytest.fixture(name="_empty_db")
def unused_empty_db(empty_db):
    # Alias fixture so tests can use an underscored name without Ruff warnings.
    return empty_db


@pytest.fixture
def debug_db(tmp_path, monkeypatch):
    # Varje test får en egen debugkatalog, även med flera pytest-processer.
    monkeypatch.setattr(functions.database, "APP_ROOT", str(tmp_path))
    monkeypatch.setenv("DEV_MODE", "true")
    functions.reset_engine()
    try:
        functions.create_database()
        yield functions.get_engine()
    finally:
        functions.reset_engine()


@pytest.fixture
def empty_postgres(monkeypatch):
    from uuid import uuid4

    from sqlalchemy import create_engine
    from sqlalchemy.engine import make_url

    address = os.getenv("TEST_ADMIN_POSTGRES_URL")
    if not address:
        pytest.fail("PostgreSQL-testservern saknar en anslutningsadress.")
    url = make_url(address)
    if (
        url.get_backend_name() != "postgresql" or url.host not in {"127.0.0.1", "::1"}
        or url.database != "postgres" or url.query
    ):
        pytest.fail("Ange en lokal PostgreSQL-testserver med databasen postgres.")
    name = f"jkadmin_{uuid4().hex}"
    server = create_engine(url, isolation_level="AUTOCOMMIT", connect_args={"connect_timeout": 5})
    try:
        with server.connect() as conn:
            conn.exec_driver_sql(f"CREATE DATABASE {name} TEMPLATE template0")
        try:
            monkeypatch.setenv("DATABASE_URL", url.set(database=name).render_as_string(hide_password=False))
            monkeypatch.setenv("DEV_MODE", "false")
            monkeypatch.setenv("DATABASE_INIT_MAX_ATTEMPTS", "1")
            functions.reset_engine()
            yield functions.get_engine()
        finally:
            functions.reset_engine()
            with server.connect() as conn:
                conn.exec_driver_sql(f"DROP DATABASE {name}")
    finally:
        server.dispose()


@pytest.fixture
def admin_postgres(empty_postgres):
    functions.create_database()
    return empty_postgres


@pytest.fixture
def user_db(tmp_path, monkeypatch):
    # Provide a database pre-populated with a default user.
    _prepare_database(monkeypatch, tmp_path)
    engine = functions.get_engine()
    with engine.begin() as conn:
        conn.execute(
            functions.users_table.insert().values(
                username="Test",
                email=functions.hash_value("test@example.com"),
                password=functions.hash_password("secret"),
                personnummer=functions.hash_value("9001011234"),
            )
        )
    return engine
