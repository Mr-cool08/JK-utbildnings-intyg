import os
import re
from email import policy
from email.parser import BytesParser
from secrets import token_urlsafe
from urllib.parse import parse_qs, urlsplit

import pytest

import app
from functions import database, debug_data, hash_value, internal_activation
from functions.admin_workspace import administrators
from functions.emails import service as email


@pytest.mark.parametrize("part", ["instance", "debug", "post"])
def test_debug_storage_rejects_redirected_directories(tmp_path, monkeypatch, part):
    root = tmp_path.resolve()
    monkeypatch.setattr(database, "APP_ROOT", str(root))
    monkeypatch.setenv("DEV_MODE", "true")
    monkeypatch.setenv("DISABLE_EMAILS", "false")
    target = root / "annan"
    target.mkdir()
    directory = root / "instance" / "debug"
    link = {"instance": directory.parent, "debug": directory, "post": directory / "post"}[part]
    link.parent.mkdir(parents=True, exist_ok=True)
    try:
        link.symlink_to(target, target_is_directory=True)
    except OSError as exc:
        if os.name != "nt" or exc.winerror != 1314:
            raise
        # Utan Windows-behörighet för länkar, simulera den omdirigerade sökvägen.
        path_type = type(link)
        resolve = path_type.resolve

        def redirected(path, *args, **kwargs):
            if path.is_relative_to(link):
                return target / path.relative_to(link)
            return resolve(path, *args, **kwargs)

        monkeypatch.setattr(path_type, "resolve", redirected)

    with pytest.raises(RuntimeError, match="lokal"):
        if part == "post":
            email.send_email("test@example.test", "Prova", "Endast lokalt")
        else:
            database._build_engine()
    assert not list(target.iterdir())


def test_debug_storage_checks_links_again_before_connect(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "APP_ROOT", str(tmp_path))
    monkeypatch.setenv("DEV_MODE", "true")
    engine = database._build_engine()
    target = tmp_path / "annan.sqlite3"
    target.write_bytes(b"oforandrad")
    try:
        database._debug_database_path().hardlink_to(target)
        with pytest.raises(RuntimeError, match="lokal"):
            with engine.connect():
                pytest.fail("Anslutningen till en länkad fil skulle ha stoppats.")
        assert target.read_bytes() == b"oforandrad"
    finally:
        engine.dispose()


def test_debug_mail_stays_local_with_links_and_attachments(debug_db, monkeypatch):
    monkeypatch.setenv("DISABLE_EMAILS", "false")
    monkeypatch.setenv("BASE_URL", "https://ordinarie.example.test")
    monkeypatch.setenv("PORT", "80")
    assert email.build_app_url("/aktivera") == "http://127.0.0.1:80/aktivera"
    monkeypatch.setenv("ADMIN_RECOVERY_ORIGIN", "https://admin.example.test")
    monkeypatch.setattr(email, "load_smtp_settings", lambda: pytest.fail("SMTP lästes"))
    with app.app.test_request_context("/", base_url="http://localhost:8500/"):
        assert administrators._recovery_base() == "http://localhost:8500"
        link = email.build_app_url("/aktivera")
        assert link == "http://localhost:8500/aktivera"
        assert email.send_email(
            "test@example.test", "Prova ett intyg", f'<a href="{link}">Aktivera</a>',
            attachments=[("test.pdf", b"%PDF-1.4")],
        )
    [message] = (database.debug_directory() / "post").glob("*.eml")
    parsed = BytesParser(policy=policy.default).parsebytes(message.read_bytes())
    assert parsed["To"] == "test@example.test"
    assert link in parsed.get_body().get_content()
    assert next(parsed.iter_attachments()).get_content() == b"%PDF-1.4"


@pytest.mark.parametrize(
    ("origin", "expected"),
    [
        ("http://127.0.0.1:8501/", "http://127.0.0.1:8501"),
        ("http://[::1]:8001/", "http://[::1]:8001"),
        ("https://localhost/", "https://localhost"),
        ("https://test.example.test/", "http://127.0.0.1:8000"),
    ],
)
def test_debug_links_only_use_local_origins(debug_db, monkeypatch, origin, expected):
    monkeypatch.delenv("PORT", raising=False)
    with app.app.test_request_context("/", base_url=origin):
        assert email.build_app_url("/dashboard") == f"{expected}/dashboard"
        assert administrators._recovery_base() == expected


def test_debug_mail_respects_explicit_opt_out(debug_db, monkeypatch):
    monkeypatch.setenv("DISABLE_EMAILS", "true")
    assert not email.send_email("test@example.test", "Avstängt", "Innehåll")
    assert not (database.debug_directory() / "post").exists()


def test_debug_panel_explains_real_admin_delivery(monkeypatch):
    monkeypatch.setitem(app.app.config, "DEV_MODE", True)
    monkeypatch.setitem(app.app.jinja_env.globals, "debug_emails_admin_only", True)
    preview = app.app.test_client().get("/login").get_data(as_text=True)
    assert "Mejl till administratörerna skickas på riktigt" in preview
    assert "instance/debug/post" not in preview


def test_imported_certificate_activation_uses_local_mailbox(debug_db, monkeypatch):
    monkeypatch.setenv("DISABLE_EMAILS", "false")
    monkeypatch.delenv("INTERNAL_ACTIVATION_KEY_FILE", raising=False)
    debug_data.ensure_debug_data()
    assert internal_activation.requeue_internal_activation(hash_value("8803130080"), "Alva Lind")
    with app.app.test_request_context("/", method="POST", base_url="http://localhost:8500/"):
        response = app.Response(status=303)
        assert app._deliver_debug_activations(response) is response
        app._deliver_debug_activations(response)
    [message] = (database.debug_directory() / "post").glob("*.eml")
    parsed = BytesParser(policy=policy.default).parsebytes(message.read_bytes())
    assert parsed["To"] == "amin.dahl@example.test"
    link = re.search(r"http://localhost:8500/aktivera-privatkonto[?]token=[0-9a-f.]+",
                     parsed.get_body().get_content())
    assert link
    token = parse_qs(urlsplit(link.group()).query)["token"][0]
    assert internal_activation.has_valid_activation_token(token)
    assert internal_activation.activate_with_token(token, "NyttTestkonto2026!")
    assert not internal_activation.has_valid_activation_token(token)


@pytest.mark.parametrize("path", ["/", "/login", "/foretagskonto/login", "/login_admin"])
def test_accounts_visible_only_in_debug_mode(empty_db, monkeypatch, path):
    client = app.app.test_client()
    password = token_urlsafe(24)
    variables = app.app.jinja_env.globals
    monkeypatch.setitem(variables, "debug_logins", debug_data.DEBUG_LOGINS)
    monkeypatch.setitem(variables, "debug_password", password)
    normal = client.get(path).get_data(as_text=True)
    assert "debug-accounts" not in normal
    assert "debug-copy" not in normal
    assert password not in normal
    if path == "/":
        sources = re.findall(r'data-cmp-src="([^"]+)"', normal)
        assert any(
            urlsplit(src).hostname == "www.googletagmanager.com" for src in sources
        )

    monkeypatch.setitem(app.app.config, "DEV_MODE", True)
    preview = client.get(path).get_data(as_text=True)
    assert "Debugläge" in preview
    assert preview.count(password) == 1
    assert preview.count("js/debug-copy.js") == 1
    assert 'aria-label="Kopiera startlösenord"' in preview
    assert 'aria-label="Kopiera sökväg till testmejlen"' in preview
    count = sum(len(accounts) for _, _, accounts in debug_data.DEBUG_LOGINS)
    assert preview.count('class="debug-copy"') == count + 2
    for role, _, accounts in debug_data.DEBUG_LOGINS:
        assert role in preview
        for _, identifier in accounts:
            assert identifier in preview
    assert "googletagmanager.com" not in preview
    assert "clarity.ms" not in preview
    assert "consentmanager.net" not in preview


def test_debug_panel_explains_legacy_database_without_start_password(empty_db, monkeypatch):
    monkeypatch.setitem(app.app.config, "DEV_MODE", True)
    monkeypatch.setitem(app.app.jinja_env.globals, "debug_logins", debug_data.DEBUG_LOGINS)
    monkeypatch.setitem(app.app.jinja_env.globals, "debug_password", None)
    preview = app.app.test_client().get("/login").get_data(as_text=True)
    assert "Använd dina befintliga lösenord" in preview
    assert "Startlösenord" not in preview
    assert "Kopiera startlösenord" not in preview
    assert "Kopiera användarnamn" in preview
    assert "<code>None</code>" not in preview


# Copyright (c) Liam Suorsa and Mika Suorsa
