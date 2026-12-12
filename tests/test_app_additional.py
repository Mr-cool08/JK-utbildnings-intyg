# Copyright (c) Liam Suorsa and Mika Suorsa
import logging
import sys
from types import SimpleNamespace
from unittest.mock import Mock, call

import pytest
from flask import Flask
from werkzeug.middleware.proxy_fix import ProxyFix

import app


@pytest.mark.parametrize(
    ("dev_mode", "dev_host", "expected_host", "expected_debug"),
    [
        ("false", "0.0.0.0", "127.0.0.1", False),
        ("true", None, "127.0.0.1", True),
        ("true", "192.0.2.10", "192.0.2.10", False),
    ],
)
def test_standalone_start_keeps_debug_local(
    monkeypatch, dev_mode, dev_host, expected_host, expected_debug
):
    if dev_host is None:
        monkeypatch.delenv("APP_DEV_HOST", raising=False)
    else:
        monkeypatch.setenv("APP_DEV_HOST", dev_host)
    monkeypatch.setenv("DEV_MODE", dev_mode)
    monkeypatch.setenv("PORT", "10000")
    flask_app = Flask(__name__)
    run = Mock()
    monkeypatch.setattr(flask_app, "run", run)

    app._run_standalone(flask_app)

    run.assert_called_once_with(
        debug=expected_debug,
        host=expected_host,
        port=10000,
        request_handler=app.AccessLogRequestHandler,
    )


def test_render_start_uses_gunicorn_port_and_private_access_logs(monkeypatch):
    server = Mock()
    gunicorn = SimpleNamespace(WSGIApplication=lambda: server)
    monkeypatch.setitem(sys.modules, "gunicorn.app.wsgiapp", gunicorn)
    monkeypatch.setattr(sys, "argv", ["app.py"])
    monkeypatch.setenv("PORT", "13123")

    app._run_on_render()

    assert server.mock_calls == [
        call.cfg.set("preload_app", False),
        call.run(),
    ]
    assert sys.argv[1:] == [
        "--bind", ":13123",
        "--workers", "1",
        "--threads", "8",
        "--timeout", "60",
        "--log-level", "info",
        "--access-logformat", "%(h)s %(t)s %(m)s %(H)s %(s)s %(b)s",
        "wsgi:app",
    ]


def test_render_retains_dev_mode_without_flask_debug(monkeypatch):
    monkeypatch.setenv("RENDER", "true")
    monkeypatch.setenv("DEV_MODE", "true")
    monkeypatch.setenv("secret_key", "render-test-secret")
    monkeypatch.setenv("ENABLE_DEMO_MODE", "false")
    monkeypatch.setattr(app.functions, "create_database", lambda: None)

    flask_app = app.create_app()

    assert flask_app.config["DEV_MODE"] is True
    assert flask_app.debug is False


@pytest.mark.parametrize("backend", ["postgresql", "sqlite"])
def test_wsgi_worker_replaces_only_the_inherited_postgres_pool(monkeypatch, backend):
    import wsgi

    dispose = Mock()
    engine = SimpleNamespace(dialect=SimpleNamespace(name=backend), dispose=dispose)
    monkeypatch.setattr(wsgi, "get_engine", lambda: engine)

    wsgi._replace_inherited_postgres_pool()

    if backend == "postgresql":
        dispose.assert_called_once_with(close=False)
    else:
        dispose.assert_not_called()


def test_trusted_proxy_hops_handles_defaults_and_invalid(caplog):
    original_propagate = app.logger.propagate
    app.logger.propagate = True
    caplog.set_level(logging.WARNING, logger="app")

    assert app._trusted_proxy_hops(None) == 1
    assert app._trusted_proxy_hops("   ") == 1

    try:
        invalid = app._trusted_proxy_hops("abc")
        assert invalid == 1
        assert "Ogiltigt värde" in caplog.text

        negative = app._trusted_proxy_hops("-2")
        assert negative == 0
        assert "kan inte vara negativt" in caplog.text
    finally:
        app.logger.propagate = original_propagate


def test_configure_proxy_fix_applies_when_positive(monkeypatch):
    flask_app = Flask(__name__)
    original_wsgi = flask_app.wsgi_app
    monkeypatch.setattr(app, "_trusted_proxy_hops", lambda raw: 2)

    app._configure_proxy_fix(flask_app)

    assert isinstance(flask_app.wsgi_app, ProxyFix)
    assert flask_app.wsgi_app is not original_wsgi


def test_configure_proxy_fix_disabled_when_zero(monkeypatch):
    flask_app = Flask(__name__)
    original_wsgi = flask_app.wsgi_app
    monkeypatch.setattr(app, "_trusted_proxy_hops", lambda raw: 0)

    app._configure_proxy_fix(flask_app)

    assert not isinstance(flask_app.wsgi_app, ProxyFix)



def test_resolve_secret_key_generates_in_pytest(monkeypatch):
    monkeypatch.delenv("secret_key", raising=False)
    monkeypatch.setenv("PYTEST_CURRENT_TEST", "true")
    monkeypatch.setenv("DEV_MODE", "true")
    monkeypatch.setattr(app, "_is_pytest_running", lambda: True)

    resolved = app._resolve_secret_key()

    assert resolved
    assert len(resolved) >= 32


def test_enable_debug_mode_sets_handlers(monkeypatch):
    root_logger = logging.getLogger()
    original_level = root_logger.level
    original_handlers = list(root_logger.handlers)
    for handler in list(root_logger.handlers):
        root_logger.removeHandler(handler)

    functions_logger = logging.getLogger("app_test_functions_logger")
    for handler in list(functions_logger.handlers):
        functions_logger.removeHandler(handler)
    functions_logger.setLevel(logging.WARNING)
    monkeypatch.setattr(app.functions, "logger", functions_logger)

    flask_app = Flask(__name__)
    for handler in list(flask_app.logger.handlers):
        flask_app.logger.removeHandler(handler)

    try:
        app._enable_debug_mode(flask_app)

        assert any(isinstance(h, logging.StreamHandler) for h in root_logger.handlers)
        assert any(isinstance(h, logging.StreamHandler) for h in flask_app.logger.handlers)
        assert any(isinstance(h, logging.StreamHandler) for h in functions_logger.handlers)
        assert functions_logger.level == logging.DEBUG
    finally:
        for handler in list(root_logger.handlers):
            root_logger.removeHandler(handler)
        for handler in original_handlers:
            root_logger.addHandler(handler)
        root_logger.setLevel(original_level)


def test_create_app_enables_debug_mode_via_dev_mode(monkeypatch):
    monkeypatch.setenv("TRUSTED_PROXY_COUNT", "0")
    monkeypatch.setenv("secret_key", "debug-secret")
    monkeypatch.setenv("DEV_MODE", "true")

    monkeypatch.setattr(app.functions, "create_database", lambda: None)
    monkeypatch.setattr(app, "_enable_debug_mode", lambda app_obj: None)

    flask_app = app.create_app()

    assert flask_app.debug is True
    assert flask_app.config["DEV_MODE"] is True


def test_create_app_defaults_without_debug(monkeypatch):
    monkeypatch.setenv("TRUSTED_PROXY_COUNT", "0")
    monkeypatch.setenv("secret_key", "start-secret")
    monkeypatch.delenv("DEV_MODE", raising=False)

    monkeypatch.setattr(app.functions, "create_database", lambda: None)

    flask_app = app.create_app()

    assert flask_app.debug is False
    assert flask_app.config["DEV_MODE"] is False
    assert flask_app.secret_key == "start-secret"


def test_create_app_forces_info_level_when_dev_mode_is_off(monkeypatch):
    monkeypatch.setenv("TRUSTED_PROXY_COUNT", "0")
    monkeypatch.setenv("secret_key", "start-secret")
    monkeypatch.setenv("LOG_LEVEL", "DEBUG")
    monkeypatch.setenv("DEV_MODE", "false")

    monkeypatch.setattr(app.functions, "create_database", lambda: None)

    root_logger = logging.getLogger()
    original_root_level = root_logger.level
    original_app_level = app.logger.level
    original_functions_level = app.functions.logger.level

    try:
        flask_app = app.create_app()

        assert root_logger.getEffectiveLevel() == logging.INFO
        assert flask_app.logger.level == logging.INFO
        assert app.logger.level == logging.INFO
        assert app.functions.logger.level == logging.INFO
    finally:
        root_logger.setLevel(original_root_level)
        app.logger.setLevel(original_app_level)
        app.functions.logger.setLevel(original_functions_level)


def test_debug_clear_session_requires_debug(monkeypatch):
    app.app.secret_key = "test-secret"
    monkeypatch.setattr(app.app, "debug", False)

    client = app.app.test_client()
    response = client.get("/debug/clear-session")

    assert response.status_code == 404


def test_debug_clear_session_clears_session_in_debug(monkeypatch):
    app.app.secret_key = "test-secret"
    monkeypatch.setattr(app.app, "debug", True)
    monkeypatch.setitem(app.app.config, "DEV_MODE", True)

    client = app.app.test_client()
    with client.session_transaction() as sess:
        sess["keep"] = "nope"

    response = client.get("/debug/clear-session")

    assert response.status_code == 302
    with client.session_transaction() as sess:
        assert "keep" not in sess


def test_configure_timezone_uses_stockholm_default(monkeypatch):
    monkeypatch.delenv("APP_TIMEZONE", raising=False)

    timezone_name = app._configure_timezone()

    assert timezone_name == "Europe/Stockholm"
    assert app.os.environ["TZ"] == "Europe/Stockholm"


def test_configure_timezone_uses_env_override(monkeypatch):
    monkeypatch.setenv("APP_TIMEZONE", "UTC")

    timezone_name = app._configure_timezone()

    assert timezone_name == "UTC"
    assert app.os.environ["TZ"] == "UTC"
