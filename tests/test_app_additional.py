# Copyright (c) Liam Suorsa and Mika Suorsa
import logging
import sys
from types import SimpleNamespace
from unittest.mock import Mock, call

import pytest
from flask import Flask, session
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


def test_render_retains_dev_mode_without_flask_debug(monkeypatch, debug_db):
    monkeypatch.setenv("RENDER", "true")
    monkeypatch.setenv("LOG_LEVEL", "ERROR")
    root = logging.getLogger()
    original_level = root.level
    try:
        flask_app = app.create_app()
        assert flask_app.config["SESSION_COOKIE_SECURE"] is True
        assert flask_app.config["PREFERRED_URL_SCHEME"] == "https"
        assert flask_app.config["DEV_MODE"] is True
        assert flask_app.debug is False
        assert root.getEffectiveLevel() == logging.DEBUG
        assert flask_app.jinja_env.globals["debug_logins"]
    finally:
        root.setLevel(original_level)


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



def test_missing_secret_key_fails_in_production(monkeypatch):
    monkeypatch.delenv("secret_key", raising=False)
    with pytest.raises(RuntimeError, match="secret_key"):
        app.create_app()


def test_debug_bootstraps_without_configuration_and_keeps_data(debug_db, monkeypatch):
    from functions import debug_data

    monkeypatch.delenv("secret_key", raising=False)
    monkeypatch.delenv("RENDER", raising=False)
    monkeypatch.setenv("PREFERRED_URL_SCHEME", "https")
    monkeypatch.setenv("SESSION_COOKIE_SECURE", "true")
    monkeypatch.setenv("LOG_LEVEL", "WARNING")
    root = logging.getLogger()
    original_level = root.level
    try:
        first = app.create_app()
        assert first.debug and first.config["DEV_MODE"]
        assert first.secret_key and len(first.secret_key) >= 32
        assert first.config["SESSION_COOKIE_NAME"] != "session"
        assert first.config["PREFERRED_URL_SCHEME"] == "http"
        assert first.config["SESSION_COOKIE_SECURE"] is False
        assert first.jinja_env.globals["debug_logins"] == debug_data.DEBUG_LOGINS
        password = debug_data.debug_start_password()
        assert password and first.jinja_env.globals["debug_password"] == password
        # Länkarna använder routarna på modulens app, panelen den nya appens uppgifter.
        with app.app.test_request_context("/"):
            panel = first.jinja_env.get_template("_debug_accounts.html").render(
                url_for=app.app.url_for,
            )
        assert f"<code>{password}</code>" in panel
        assert first.logger.level == logging.NOTSET
        for log in (root, first.logger, app.logger, app.functions.logger):
            assert log.getEffectiveLevel() == logging.DEBUG

        monkeypatch.setenv("secret_key", "ordinarie-nyckel")
        app.functions.reset_engine()
        second = app.create_app()
        assert second.secret_key == first.secret_key
        assert second.jinja_env.globals["debug_password"] == password
        assert debug_data.ensure_debug_data() is False

        monkeypatch.setenv("DEV_MODE", "false")
        ordinary = app.create_app()
        assert ordinary.logger.getEffectiveLevel() == logging.WARNING
        assert not ordinary.debug
        assert ordinary.secret_key == "ordinarie-nyckel"
        assert "debug_password" not in ordinary.jinja_env.globals
    finally:
        root.setLevel(original_level)


def test_create_app_defaults_without_debug(monkeypatch):
    monkeypatch.setenv("TRUSTED_PROXY_COUNT", "0")
    monkeypatch.setenv("secret_key", "start-secret")
    monkeypatch.delenv("DEV_MODE", raising=False)
    monkeypatch.delenv("PREFERRED_URL_SCHEME", raising=False)
    monkeypatch.delenv("SESSION_COOKIE_SECURE", raising=False)

    monkeypatch.setattr(app.functions, "create_database", lambda: None)

    flask_app = app.create_app()

    assert flask_app.debug is False
    assert flask_app.config["DEV_MODE"] is False
    assert flask_app.secret_key == "start-secret"
    assert flask_app.config["PREFERRED_URL_SCHEME"] == "http"
    assert flask_app.config["SESSION_COOKIE_SECURE"] is False


def test_https_deployment_uses_secure_session_and_external_urls(monkeypatch):
    monkeypatch.setenv("DEV_MODE", "false")
    monkeypatch.setenv("PREFERRED_URL_SCHEME", "https")
    monkeypatch.setenv("SESSION_COOKIE_SECURE", "true")
    monkeypatch.setattr(app.functions, "create_database", lambda: None)
    flask_app = app.create_app()
    flask_app.config["SERVER_NAME"] = "intyg.example.test"

    @flask_app.get("/session")
    def start_session():
        session["active"] = True
        return ""

    with flask_app.app_context():
        url = flask_app.url_for("start_session", _external=True)
        assert url == "https://intyg.example.test/session"
    response = flask_app.test_client().get("/session")
    assert response.status_code == 200
    assert "Secure" in response.headers["Set-Cookie"].split("; ")


def test_account_links_omit_third_party_scripts_even_on_error(user_db):
    token = app.functions.create_password_reset_token("9001011234", "test@example.com")
    client = app.app.test_client()
    for path, status in (
        (f"/aterstall-losenord/{token}", 200),
        ("/foretagskonto/aterstall-losenord/ogiltig", 200),
        ("/foretagskonto/skapa/ogiltig", 200),
        ("/create_user/ogiltig?activation_token=ogiltig", 404),
    ):
        response = client.get(path)
        assert response.status_code == status
        assert response.cache_control.no_store
        assert response.headers["Referrer-Policy"] == "no-referrer"
        html = response.get_data(as_text=True)
        for host in ("consentmanager.net", "googletagmanager.com", "clarity.ms"):
            assert host not in html


@pytest.mark.parametrize("level", [logging.DEBUG, logging.WARNING, logging.ERROR])
def test_create_app_respects_log_level_outside_debug(monkeypatch, level):
    monkeypatch.setenv("LOG_LEVEL", logging.getLevelName(level))
    monkeypatch.setenv("DEV_MODE", "false")
    monkeypatch.setattr(app.functions, "create_database", lambda: None)
    root = logging.getLogger()
    original_level = root.level
    try:
        flask_app = app.create_app()
        for log in (root, flask_app.logger, app.logger, app.functions.logger):
            assert log.getEffectiveLevel() == level
        assert not flask_app.debug
        assert "debug_logins" not in flask_app.jinja_env.globals
    finally:
        root.setLevel(original_level)


@pytest.mark.parametrize("dev_mode, debug", [(False, False), (False, True), (True, False)])
def test_debug_routes_require_dev_mode_and_debug(monkeypatch, dev_mode, debug):
    monkeypatch.setitem(app.app.config, "DEV_MODE", dev_mode)
    monkeypatch.setattr(app.app, "debug", debug)
    notifications = Mock()
    monkeypatch.setattr(app.critical_events, "send_critical_error_notification", notifications)

    client = app.app.test_client()
    assert client.get("/debug/clear-session").status_code == 404
    assert client.get("/error").status_code == 404
    notifications.assert_not_called()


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
