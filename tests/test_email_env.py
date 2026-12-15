# Copyright (c) Liam Suorsa and Mika Suorsa
import runpy
from email.message import EmailMessage
from smtplib import SMTP, SMTPDataError, SMTPRecipientsRefused
from unittest.mock import MagicMock

import pytest

from functions.emails import service as email_service


@pytest.fixture(autouse=True)
def _enable_email_sending(monkeypatch):
    monkeypatch.setenv("DISABLE_EMAILS", "false")


@pytest.mark.parametrize("dev_mode", ["true", "false"])
def test_admin_only_sends_to_exact_admin_addresses_via_smtp(monkeypatch, debug_db, dev_mode):
    monkeypatch.setenv("DEV_MODE", dev_mode)
    monkeypatch.setenv("EMAILS_ADMIN_ONLY", "true")
    monkeypatch.setenv("ADMIN_EMAIL", " admin@example.test, , Team@Example.test ")
    settings = email_service.SMTPSettings(
        "smtp.example.test", 587, "user", "password", 10, "from@example.test",
    )
    smtp = MagicMock()
    smtp.__enter__.return_value = smtp
    smtp.send_message.return_value = {}
    monkeypatch.setattr(email_service, "load_smtp_settings", lambda: settings)
    monkeypatch.setattr(email_service, "SMTP", lambda *args, **kwargs: smtp)

    assert not email_service.send_email("nonadmin@example.test", "Stopp", "Innehåll")
    assert not email_service.send_email("admin@example.test.se", "Stopp", "Innehåll")
    assert email_service.send_email(" ADMIN@example.test ", "Första", "Innehåll")
    assert email_service.send_email("team@example.test", "Andra", "Innehåll")

    calls = smtp.send_message.call_args_list
    assert [call.kwargs["to_addrs"] for call in calls] == [
        ["admin@example.test"], ["team@example.test"],
    ]
    assert [call.args[0]["Subject"] for call in calls] == ["Första", "Andra"]
    assert not (email_service.debug_directory() / "post").exists()


@pytest.mark.parametrize("admins, disabled", [("", "false"), ("admin@example.test", "true")])
def test_admin_only_respects_missing_admin_and_total_stop(monkeypatch, debug_db, admins, disabled):
    monkeypatch.setenv("EMAILS_ADMIN_ONLY", "true")
    monkeypatch.setenv("ADMIN_EMAIL", admins)
    monkeypatch.setenv("DISABLE_EMAILS", disabled)
    monkeypatch.setattr(email_service, "load_smtp_settings", lambda: pytest.fail("SMTP lästes"))

    assert not email_service.send_email("admin@example.test", "Stopp", "Innehåll")
    assert not (email_service.debug_directory() / "post").exists()


@pytest.mark.parametrize("dev_mode", ["true", "false"])
def test_standalone_email_script_respects_admin_only(monkeypatch, dev_mode):
    monkeypatch.setenv("DEV_MODE", dev_mode)
    monkeypatch.setenv("EMAILS_ADMIN_ONLY", "true")
    monkeypatch.setenv("ADMIN_EMAIL", "admin@example.test")
    monkeypatch.setattr(email_service, "load_smtp_settings", lambda: pytest.fail("SMTP lästes"))
    with pytest.raises(SystemExit, match="utskick till testadressen är avstängda"):
        runpy.run_module("scripts.send_test_email", run_name="__main__")


def test_standalone_email_script_cannot_send_in_debug_mode(monkeypatch):
    def reject_smtp(*args, **kwargs):
        pytest.fail("Testskriptet försökte ansluta till SMTP i debugläge.")

    monkeypatch.setenv("DEV_MODE", "true")
    monkeypatch.setattr(email_service, "SMTP", reject_smtp)
    with pytest.raises(SystemExit, match="avstängda i debugläge"):
        runpy.run_module("scripts.send_test_email", run_name="__main__")


def test_send_creation_email_uses_env_credentials(monkeypatch):
    """Säkerställ att send_creation_email använder uppgifterna från .env och skickar korrekt EmailMessage via STARTTLS."""
    from dotenv import dotenv_values

    # Läs in exempel-credentials
    env_values = dotenv_values(".example.env")
    for key in ("smtp_server", "smtp_port", "smtp_user", "smtp_password", "smtp_timeout"):
        monkeypatch.setenv(key, env_values[key])

    sent = {}

    class DummySMTP:
        def __init__(self, server, port, timeout=30):
            sent["server"] = server
            sent["port"] = port
            sent["timeout"] = timeout
            sent["ehlo_calls"] = 0
            sent["starttls_called"] = False

        def ehlo(self):
            sent["ehlo_calls"] += 1

        def starttls(self, context=None):
            # STARTTLS ska anropas på port 587
            sent["starttls_called"] = True
            sent["tls_context_provided"] = context is not None

        def login(self, user, password):
            sent["login"] = (user, password)

        def send_message(self, msg, from_addr=None, to_addrs=None):
            # Spara hela EmailMessage för assertioner
            sent["message"] = msg
            sent["from_addr"] = from_addr
            sent["to_addrs"] = to_addrs
            return {}

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            pass

    # Peta in vår dummy i e-postmodulen
    monkeypatch.setattr(email_service, "SMTP", DummySMTP)

    # Kör funktionen
    link = "https://example.com/create"
    email_service.send_creation_email("liamsuorsa08@gmail.com", link)

    # Assertions: inloggning via env
    assert sent["login"] == (env_values["smtp_user"], env_values["smtp_password"])
    # Rätt server/port
    assert sent["server"] == env_values["smtp_server"]
    assert sent["port"] == int(env_values["smtp_port"])
    assert sent["timeout"] == int(env_values["smtp_timeout"])
    # STARTTLS-sekvensen kördes
    assert sent["starttls_called"] is True
    assert sent["ehlo_calls"] >= 2  # EHLO före och efter STARTTLS
    assert sent["tls_context_provided"] is True

    # Meddelandet skickades med korrekta headers och innehåll
    msg = sent["message"]
    assert msg["From"] == env_values["smtp_user"]
    assert msg["To"] == "liamsuorsa08@gmail.com"
    assert msg["Subject"] == "Skapa ditt konto"
    assert sent["from_addr"] == env_values["smtp_user"]
    assert sent["to_addrs"] == ["liamsuorsa08@gmail.com"]
    # Innehållet ska innehålla länken
    assert link in msg.get_content()


def test_send_creation_email_uses_ssl_on_port_465(monkeypatch):
    """Om port 465 anges ska funktionen använda SMTP_SSL utan STARTTLS."""
    from dotenv import dotenv_values

    env_values = dotenv_values(".example.env")
    for key in ("smtp_server", "smtp_user", "smtp_password", "smtp_timeout"):
        monkeypatch.setenv(key, env_values[key])
    monkeypatch.setenv("smtp_port", "465")

    sent = {}

    class DummySMTPSSL:
        def __init__(self, server, port, context=None, timeout=30):
            sent["server"] = server
            sent["port"] = port
            sent["timeout"] = timeout
            sent["context_provided"] = context is not None

        def ehlo(self):
            sent["ehlo_called"] = True

        def login(self, user, password):
            sent["login"] = (user, password)

        def send_message(self, msg, from_addr=None, to_addrs=None):
            sent["message"] = msg
            sent["from_addr"] = from_addr
            sent["to_addrs"] = to_addrs
            return {}

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            pass

    class FailSMTP:
        def __init__(self, *args, **kwargs):
            raise AssertionError("SMTP should not be used for port 465")

    monkeypatch.setattr(email_service, "SMTP_SSL", DummySMTPSSL)
    monkeypatch.setattr(email_service, "SMTP", FailSMTP)

    link = "https://example.com/create"
    email_service.send_creation_email("liamsuorsa08@gmail.com", link)

    assert sent["login"] == (env_values["smtp_user"], env_values["smtp_password"])
    assert sent["server"] == env_values["smtp_server"]
    assert sent["port"] == 465
    assert sent["timeout"] == int(env_values["smtp_timeout"])
    assert sent["context_provided"] is True
    msg = sent["message"]
    assert msg["From"] == env_values["smtp_user"]
    assert msg["To"] == "liamsuorsa08@gmail.com"
    assert msg["Subject"] == "Skapa ditt konto"
    assert link in msg.get_content()
    assert sent["from_addr"] == env_values["smtp_user"]
    assert sent["to_addrs"] == ["liamsuorsa08@gmail.com"]


def test_send_creation_email_uses_configured_from_address(monkeypatch):
    """Om smtp_from anges ska meddelandet använda den adressen som avsändare."""
    from dotenv import dotenv_values

    env_values = dotenv_values(".example.env")
    for key in ("smtp_server", "smtp_port", "smtp_user", "smtp_password", "smtp_timeout"):
        monkeypatch.setenv(key, env_values[key])
    monkeypatch.setenv("smtp_from", "no-reply@example.com")

    sent = {}

    class DummySMTP:
        def __init__(self, server, port, timeout=30):
            sent["server"] = server
            sent["port"] = port
            sent["timeout"] = timeout

        def ehlo(self):
            pass

        def starttls(self, context=None):
            pass

        def login(self, user, password):
            sent["login"] = (user, password)

        def send_message(self, msg, from_addr=None, to_addrs=None):
            sent["message"] = msg
            sent["from_addr"] = from_addr
            sent["to_addrs"] = to_addrs
            return {}

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            pass

    monkeypatch.setattr(email_service, "SMTP", DummySMTP)

    email_service.send_creation_email(
        "liamsuorsa08@gmail.com", "https://example.com/create"
    )

    msg = sent["message"]
    assert msg["From"] == "no-reply@example.com"
    assert sent["from_addr"] == "no-reply@example.com"
    assert sent["to_addrs"] == ["liamsuorsa08@gmail.com"]


def test_send_creation_email_raises_on_refused_recipient(monkeypatch):
    """Ett avvisat mottagarsvar från SMTP ska ge ett fel."""
    from dotenv import dotenv_values

    env_values = dotenv_values(".example.env")
    for key in ("smtp_server", "smtp_port", "smtp_user", "smtp_password"):
        monkeypatch.setenv(key, env_values[key])

    class RefusingSMTP:
        def __init__(self, _server, _port, **_kwargs):
            pass

        def ehlo(self):
            pass

        def starttls(self, context=None):
            pass

        def login(self, _user, _password):
            pass

        def send_message(self, msg, from_addr=None, to_addrs=None):
            return {msg["To"]: (550, b"Mailbox unavailable")}

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            pass

    monkeypatch.setattr(email_service, "SMTP", RefusingSMTP)

    with pytest.raises(RuntimeError) as exc:
        email_service.send_creation_email(
            "liamsuorsa08@gmail.com", "https://example.com/create"
        )

    assert "accepterade inte mottagaren" in str(exc.value)


def test_send_email_message_masks_smtp_user_in_debug_log(monkeypatch):
    debug_messages = []

    class DummySMTP:
        def __init__(self, _server, _port, **_kwargs):
            pass

        def ehlo(self):
            pass

        def starttls(self, context=None):
            pass

        def login(self, _user, _password):
            pass

        def send_message(self, _msg, from_addr=None, to_addrs=None):
            return {}

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

    monkeypatch.setattr(email_service, "SMTP", DummySMTP)
    monkeypatch.setattr(
        email_service.logger,
        "debug",
        lambda message, *args: debug_messages.append(message % args if args else message),
    )

    msg = EmailMessage()
    msg["Subject"] = "Test"
    msg["From"] = "from@example.com"
    msg["To"] = "to@example.com"
    msg.set_content("Hej")

    settings = email_service.SMTPSettings(
        server="smtp.example.com",
        port=587,
        user="real.user@example.com",
        password="x",
        timeout=10,
        from_address="from@example.com",
    )

    email_service.send_email_message(msg, "to@example.com", settings)

    login_logs = [entry for entry in debug_messages if "SMTP inloggning lyckades" in entry]
    assert login_logs
    assert all("real.user@example.com" not in entry for entry in login_logs)


def test_send_email_message_retries_connection_before_success(monkeypatch):
    attempts = []
    sleep_calls = []

    class FlakySMTP:
        def __init__(self, _server, _port, **_kwargs):
            attempts.append(1)
            if len(attempts) < 3:
                raise OSError("Try again")

        def ehlo(self):
            pass

        def starttls(self, context=None):
            pass

        def login(self, _user, _password):
            pass

        def send_message(self, _msg, from_addr=None, to_addrs=None):
            return {}

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

    monkeypatch.setattr(email_service, "SMTP", FlakySMTP)
    monkeypatch.setattr(email_service.time, "sleep", sleep_calls.append)

    msg = EmailMessage()
    msg["Subject"] = "Test"
    msg["From"] = "from@example.com"
    msg["To"] = "to@example.com"
    msg.set_content("Hej")

    settings = email_service.SMTPSettings(
        server="smtp.example.com",
        port=587,
        user="real.user@example.com",
        password="x",
        timeout=10,
        from_address="from@example.com",
    )

    email_service.send_email_message(msg, "to@example.com", settings)

    assert len(attempts) == 3
    assert sleep_calls == [1, 2]


def test_send_email_message_raises_after_exhausted_connection_retries(monkeypatch):
    attempts = []
    sleep_calls = []

    class FailingSMTP:
        def __init__(self, _server, _port, **_kwargs):
            attempts.append(1)
            raise OSError("Try again")

    monkeypatch.setattr(email_service, "SMTP", FailingSMTP)
    monkeypatch.setattr(email_service.time, "sleep", sleep_calls.append)

    msg = EmailMessage()
    msg["Subject"] = "Test"
    msg["From"] = "from@example.com"
    msg["To"] = "to@example.com"
    msg.set_content("Hej")

    settings = email_service.SMTPSettings(
        server="smtp.example.com",
        port=587,
        user="real.user@example.com",
        password="x",
        timeout=10,
        from_address="from@example.com",
    )

    with pytest.raises(RuntimeError) as exc:
        email_service.send_email_message(msg, "to@example.com", settings)

    assert "ansluta till e-postservern" in str(exc.value)
    assert len(attempts) == email_service.SMTP_CONNECT_MAX_ATTEMPTS
    assert sleep_calls == [1, 2]


@pytest.fixture
def smtp_quit_failure(monkeypatch):
    settings = email_service.SMTPSettings(
        server="smtp.example.com",
        port=465,
        user="user@example.com",
        password="x",
        timeout=10,
        from_address="from@example.com",
    )
    smtp = SMTP()
    commands = []

    def reject_quit(command):
        commands.append(command)
        return 421, b"Service unavailable"

    monkeypatch.setattr(smtp, "ehlo", lambda: None)
    monkeypatch.setattr(smtp, "login", lambda _user, _password: None)
    monkeypatch.setattr(smtp, "docmd", reject_quit)
    monkeypatch.setattr(
        email_service, "open_smtp_connection", lambda _settings, _context: smtp
    )
    return smtp, settings, commands


def test_send_email_message_preserves_smtp_acceptance_after_quit_error(
    monkeypatch, smtp_quit_failure
):
    smtp, settings, commands = smtp_quit_failure

    def accept_message(*_args, **_kwargs):
        commands.append("DATA")
        return {}

    monkeypatch.setattr(smtp, "send_message", accept_message)

    email_service.send_email_message(EmailMessage(), "to@example.com", settings)

    assert commands == ["DATA", "QUIT"]


@pytest.mark.parametrize(
    ("send_error", "expected_code", "retryable"),
    [
        (SMTPDataError(451, b"Temporary failure"), "smtp_utskicksfel", True),
        (
            SMTPRecipientsRefused({"to@example.com": (550, b"No mailbox")}),
            "smtp_mottagare_avvisad",
            False,
        ),
    ],
)
def test_send_email_message_preserves_smtp_rejection_after_quit_error(
    monkeypatch, smtp_quit_failure, send_error, expected_code, retryable
):
    smtp, settings, commands = smtp_quit_failure

    def reject_message(*_args, **_kwargs):
        raise send_error

    monkeypatch.setattr(smtp, "send_message", reject_message)

    with pytest.raises(email_service.EmailDeliveryError) as exc:
        email_service.send_email_message(EmailMessage(), "to@example.com", settings)

    assert exc.value.code == expected_code
    assert exc.value.retryable is retryable
    assert commands == ["QUIT"]
