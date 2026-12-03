"""Regression checks: the app runs HTTP and shared Traefik owns TLS."""
from pathlib import Path
import runpy

import pytest
from flask import Flask

import functions

ROOT = Path(__file__).resolve().parent.parent


def test_wsgi_delegates_https_without_cert_handling():
    wsgi = (ROOT / "wsgi.py").read_text(encoding="utf-8")
    assert "app = application" in wsgi
    assert "application.run(" in wsgi
    assert "ssl_context=" not in wsgi
    for obsolete in ("get_ssl_context", "TLS_CERT", "TLS_KEY", "ORIGIN_CERT_PATH", "ORIGIN_KEY_PATH"):
        assert obsolete not in wsgi


@pytest.mark.parametrize("module", ["app", "wsgi"])
def test_direct_flask_entry_point_keeps_debug_server_local(monkeypatch, module):
    monkeypatch.setenv("DEV_MODE", "true")
    monkeypatch.setenv("ENABLE_DEMO_MODE", "false")
    monkeypatch.setenv("PORT", "8123")
    monkeypatch.setattr(functions, "create_database", lambda: None)
    calls = []

    def record_start(_app, **options):
        calls.append(options)

    monkeypatch.setattr(Flask, "run", record_start)
    runpy.run_module(module, run_name="__main__")

    assert calls == [{"debug": True, "host": "127.0.0.1", "port": 8123}]


def test_app_example_env_has_no_tls_secrets_or_domain_routing():
    env = (ROOT / ".example.env").read_text(encoding="utf-8")
    for obsolete in (
        "ORIGIN_CERT_PATH", "ORIGIN_KEY_PATH", "TLS_CERT=", "TLS_KEY=",
        "TLS_DOMAINS=", "APP_UPSTREAM=",
    ):
        assert obsolete not in env
    assert "PREFERRED_URL_SCHEME=https" in env
    assert "SESSION_COOKIE_SECURE=true" in env
    assert "TRUSTED_PROXY_COUNT=1" in env
