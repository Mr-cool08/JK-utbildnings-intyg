from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import logging
import re
from threading import Barrier, Event
import time
from urllib.parse import urlsplit

import pytest
from sqlalchemy import select

import app
from functions import admin_password_recovery as recovery
from functions.admin import AdminActor
from functions.admin_accounts import (
    get_administrator,
    new_admin_session_version,
    normalize_admin_username,
    set_administrator_active,
    update_administrator,
)
from functions.admin_panel import recovery as routes
from functions.database import (
    admin_accounts_table,
    admin_audit_log_table,
    admin_mail_attempts_table,
    admin_password_resets_table,
)
from functions.emails import service as email_service
from functions.hashing import hash_password, verify_password
from functions.security import CSRF_SESSION_KEY


_OLD_PASSWORD = "Gammalt testlösenord 42"
_NEW_PASSWORD = "Nytt säkert testlösenord 387"
_RECOVERY_FORM = "/login_admin/aterstallning"
_CHOOSE_PASSWORD = "/login_admin/aterstallning/valj-losenord"


def _insert_account(conn, username, email, *, active=True):
    display = f"Testadministratör {username}"
    version = new_admin_session_version()
    result = conn.execute(
        admin_accounts_table.insert().values(
            username=username,
            display_name=display,
            username_key=normalize_admin_username(username),
            email=email,
            active=active,
            session_version=version,
            password_hash=hash_password(_OLD_PASSWORD),
        )
    )
    return AdminActor(int(result.inserted_primary_key[0]), username, display, version)


def _client(actor=None):
    client = app.app.test_client()
    with client.session_transaction() as session:
        session[CSRF_SESSION_KEY] = "syntetisk-aterstallnings-csrf"
        if actor is not None:
            session.update(
                admin_logged_in=True,
                admin_id=actor.id,
                admin_username=actor.username,
                admin_session_version=actor.session_version,
                admin_login_time=int(time.time()),
            )
    return client


def _csrf(client):
    with client.session_transaction() as session:
        return {"X-CSRF-Token": session[CSRF_SESSION_KEY]}


def _reset_for(actor):
    return f"/admin/administratorer/{actor.id}/aterstallning"


def _fake_mail(monkeypatch):
    sent = []
    monkeypatch.setenv("DISABLE_EMAILS", "false")
    monkeypatch.setenv("BASE_URL", "https://admin.example.invalid")
    monkeypatch.setattr(
        email_service,
        "send_email",
        lambda address, subject, body: sent.append((address, subject, body)),
    )
    return sent


def _recovery_link(messages):
    match = re.search(
        r"href='(https://admin\.example\.invalid/login_admin/aterstallning/[A-Za-z0-9_-]+)'",
        messages[-1][2],
    )
    assert match
    return match.group(1)


def test_admin_issued_reset_is_csrf_protected_and_redemption_is_audited(empty_db, monkeypatch):
    sent = _fake_mail(monkeypatch)
    with empty_db.begin() as conn:
        issuer = _insert_account(conn, "utfärdare", "utfardare@example.invalid")
        target = _insert_account(conn, "mottagare", "mottagare@example.invalid")
    owner_client = _client(target)
    issuer_client = _client(issuer)
    response = issuer_client.post(_reset_for(target), data={"bekrafta": "ja"})
    assert response.status_code == 400
    response = issuer_client.post(_reset_for(target), headers=_csrf(issuer_client))
    assert response.status_code == 303 and not sent
    response = issuer_client.post(
        _reset_for(target), headers=_csrf(issuer_client), data={"bekrafta": "ja"}
    )
    assert response.status_code == 303
    assert sent[0][0] == "mottagare@example.invalid"
    link = _recovery_link(sent)
    token = urlsplit(link).path.rsplit("/", 1)[-1]
    digest = sha256(token.encode("ascii")).hexdigest()
    assert (
        token not in response.get_data(as_text=True) and token not in response.headers["Location"]
    )

    with empty_db.connect() as conn:
        stored = conn.execute(select(admin_password_resets_table)).one()
        assert stored.token_hash == digest and stored.session_version == target.session_version
        assert conn.scalar(select(admin_mail_attempts_table.c.state)) == "accepterat_av_smtp"

    original_csrf = _csrf(issuer_client)
    opened = issuer_client.get(urlsplit(link).path)
    assert opened.status_code == 303 and opened.headers["Location"] == _CHOOSE_PASSWORD
    assert opened.headers["Referrer-Policy"] == "no-referrer"
    with issuer_client.session_transaction() as state:
        assert state["admin_recovery_proof"] == digest and token not in str(state)
    form = issuer_client.get(_CHOOSE_PASSWORD)
    assert form.status_code == 200 and token not in form.get_data(as_text=True)
    assert "no-store" in form.headers["Cache-Control"]
    passwords = {"password": _NEW_PASSWORD, "confirm_password": _NEW_PASSWORD}
    assert issuer_client.post(_CHOOSE_PASSWORD, data=passwords).status_code == 400
    assert _csrf(issuer_client) != original_csrf
    assert issuer_client.post(
        _CHOOSE_PASSWORD, headers=original_csrf, data=passwords,
    ).status_code == 400

    for invalid, message in (
        ({**passwords, "confirm_password": _OLD_PASSWORD}, "Lösenorden måste vara lika"),
        ({"password": "för kort", "confirm_password": "för kort"}, "Lösenordet ska vara mellan"),
    ):
        rejected = issuer_client.post(_CHOOSE_PASSWORD, headers=_csrf(issuer_client), data=invalid)
        assert rejected.status_code == 400 and message in rejected.text
        assert issuer_client.get(_CHOOSE_PASSWORD).status_code == 200
    with empty_db.connect() as conn:
        assert conn.scalar(select(admin_password_resets_table.c.used_at)) is None
        assert conn.scalar(select(admin_accounts_table.c.session_version).where(
            admin_accounts_table.c.id == target.id,
        )) == target.session_version

    result = issuer_client.post(_CHOOSE_PASSWORD, headers=_csrf(issuer_client), data=passwords)
    assert result.status_code == 303 and result.headers["Location"] == "/login_admin"
    assert owner_client.get("/admin").headers["Location"] == "/login_admin"

    with empty_db.connect() as conn:
        changes = conn.execute(
            select(admin_audit_log_table).order_by(admin_audit_log_table.c.id)
        ).all()
        account = conn.execute(
            select(admin_accounts_table).where(admin_accounts_table.c.id == target.id)
        ).one()
    assert [row.admin_account_id for row in changes] == [issuer.id, target.id]
    assert all(token not in record.details for record in changes)
    assert verify_password(account.password_hash, _NEW_PASSWORD)
    assert account.session_version != target.session_version

    another_browser = _client()
    another_browser.get(urlsplit(link).path)
    assert another_browser.get(_CHOOSE_PASSWORD).status_code == 400


@pytest.mark.parametrize(("email", "active", "message"), [
    (None, True, "Kontot behöver en giltig e-postadress för återställning."),
    ("mottagare@example.invalid", False,
     "Återställning kan bara skickas till ett aktivt administratörskonto."),
])
def test_recovery_requires_an_active_account_with_email(empty_db, monkeypatch, email, active, message):
    sent = _fake_mail(monkeypatch)
    with empty_db.begin() as conn:
        issuer = _insert_account(conn, "utfärdare", "utfardare@example.invalid")
        target = _insert_account(conn, "mottagare", email, active=active)
    client = _client(issuer)
    response = client.post(
        _reset_for(target), headers=_csrf(client), data={"bekrafta": "ja"}, follow_redirects=True,
    )

    assert response.status_code == 200 and message in response.text
    assert not sent
    with empty_db.connect() as conn:
        assert not conn.execute(select(admin_password_resets_table.c.id)).all()
        assert not conn.execute(select(admin_mail_attempts_table.c.id)).all()
        assert not conn.execute(select(admin_audit_log_table.c.id)).all()


def test_audit_filters_recovery_by_its_target_after_profile_change(empty_db, monkeypatch):
    sent = _fake_mail(monkeypatch)
    with empty_db.begin() as conn:
        issuer = _insert_account(conn, "utfärdare", "utfardare@example.invalid")
        target = _insert_account(conn, "mottagare", "mottagare@example.invalid")
    recovery.request_admin_password_recovery(target.id, issuer)
    token = _recovery_link(sent).rsplit("/", 1)[-1]
    proof = recovery.open_admin_recovery_link(token)
    assert proof is not None and recovery.redeem_admin_password_recovery(proof, _NEW_PASSWORD)
    profile = get_administrator(target.id)
    assert profile is not None
    update_administrator(
        target.id, expected_revision=profile.revision, username="nytt-kontonamn",
        display_name="Nytt visningsnamn", email=profile.email, actor=issuer,
    )

    client = _client(issuer)
    filtered = client.post(
        "/admin/revisionshistorik", headers=_csrf(client), data={"post": str(target.id)},
    )
    assert filtered.status_code == 200 and token not in filtered.text
    for action, actor in (
        ("begärde återställning av administratörslösenord", issuer),
        ("återställde administratörslösenord", target),
    ):
        row = next((row for row in filtered.text.split("</tr>") if action in row), "")
        assert actor.display_name in row
        assert re.search(rf"<td\b[^>]*>\s*{target.id}\s*</td>", row)


def test_public_recovery_responses_do_not_wait_for_smtp_or_reveal_account(empty_db, monkeypatch):
    sent = _fake_mail(monkeypatch)
    with empty_db.begin() as conn:
        _insert_account(conn, "Mottagare", "mottagare@example.invalid")
    monkeypatch.setattr(routes, "register_public_submission", lambda _ip: True)
    smtp_started, finish_smtp = Event(), Event()

    def wait_in_smtp(address, subject, body):
        sent.append((address, subject, body))
        smtp_started.set()
        assert finish_smtp.wait(timeout=10)

    monkeypatch.setattr(email_service, "send_email", wait_in_smtp)
    with ThreadPoolExecutor(max_workers=2) as executor:
        monkeypatch.setattr(recovery, "_public_executor", executor)
        client = _client()
        try:
            existing = client.post(
                _RECOVERY_FORM,
                headers=_csrf(client),
                data={
                    "username": "MOTTAGARE",
                    "email": "MOTTAGARE@example.invalid",
                },
                follow_redirects=True,
            )
            assert smtp_started.wait(timeout=5)
            unknown = client.post(
                _RECOVERY_FORM,
                headers=_csrf(client),
                data={
                    "username": "saknas",
                    "email": "saknas@example.invalid",
                },
                follow_redirects=True,
            )
            duplicate = client.post(
                _RECOVERY_FORM,
                headers=_csrf(client),
                data={
                    "username": "mottagare",
                    "email": "mottagare@example.invalid",
                },
                follow_redirects=True,
            )
            assert existing.status_code == duplicate.status_code == unknown.status_code == 200
            assert existing.data == duplicate.data == unknown.data
            assert len(sent) == 1
        finally:
            finish_smtp.set()
    with empty_db.connect() as conn:
        issuance = conn.execute(select(admin_audit_log_table)).one()
        assert issuance.admin == "självservice" and issuance.admin_account_id is None
        assert conn.scalar(select(admin_mail_attempts_table.c.state)) == "accepterat_av_smtp"


@pytest.mark.parametrize("revoke_by", ["expiry", "email", "deactivation", "another-password-reset"])
def test_recovery_is_revoked_when_account_or_reset_changes(empty_db, monkeypatch, revoke_by):
    sent = _fake_mail(monkeypatch)
    with empty_db.begin() as conn:
        issuer = _insert_account(conn, "utfärdare", "utfardare@example.invalid")
        target = _insert_account(conn, "mottagare", "mottagare@example.invalid")
    assert recovery.request_admin_password_recovery(target.id, issuer) == "accepterat_av_smtp"
    token = _recovery_link(sent).rsplit("/", 1)[-1]
    proof = recovery.open_admin_recovery_link(token)
    assert proof is not None
    profile = get_administrator(target.id)
    assert profile is not None
    if revoke_by == "expiry":
        with empty_db.begin() as conn:
            conn.execute(
                admin_password_resets_table.update().values(
                    expires_at=datetime.now(timezone.utc) - timedelta(seconds=1)
                )
            )
    elif revoke_by == "email":
        update_administrator(
            target.id,
            expected_revision=profile.revision,
            username=profile.username,
            display_name=profile.display_name,
            email="andra@example.invalid",
            actor=issuer,
        )
    elif revoke_by == "deactivation":
        set_administrator_active(target.id, False, expected_revision=profile.revision, actor=issuer)
        inactive = get_administrator(target.id)
        assert inactive is not None
        set_administrator_active(target.id, True, expected_revision=inactive.revision, actor=issuer)
    else:
        recovery.request_admin_password_recovery(target.id, issuer)
        newer = recovery.open_admin_recovery_link(_recovery_link(sent).rsplit("/", 1)[-1])
        assert newer is not None and recovery.redeem_admin_password_recovery(newer, _NEW_PASSWORD)

    assert recovery.open_admin_recovery_link(token) is None
    assert not recovery.redeem_admin_password_recovery(proof, _NEW_PASSWORD)


def test_smtp_failure_is_tracked_and_does_not_change_admin_credentials(empty_db, monkeypatch):
    monkeypatch.setenv("DISABLE_EMAILS", "false")
    monkeypatch.setenv("BASE_URL", "https://admin.example.invalid")

    def fail(_address, _subject, _body):
        raise RuntimeError("Syntetiskt SMTP-avbrott")

    monkeypatch.setattr(email_service, "send_email", fail)
    with empty_db.begin() as conn:
        issuer = _insert_account(conn, "utfärdare", "utfardare@example.invalid")
        target = _insert_account(conn, "mottagare", "mottagare@example.invalid")
    with _client(issuer) as client:
        response = client.post(
            _reset_for(target),
            headers=_csrf(client),
            data={"bekrafta": "ja"},
            follow_redirects=True,
        )
    assert (
        "Återställningen registrerades, men e-postutskicket kunde inte slutföras."
        in response.get_data(as_text=True)
    )

    with empty_db.connect() as conn:
        account = conn.execute(
            select(admin_accounts_table).where(admin_accounts_table.c.id == target.id)
        ).one()
        mail = conn.execute(select(admin_mail_attempts_table)).one()
    assert verify_password(account.password_hash, _OLD_PASSWORD)
    assert account.session_version == target.session_version
    assert mail.state == "misslyckat" and mail.error_code == "smtp_utskicksfel"


def test_admin_recovery_tokens_are_redacted_from_access_loggers(caplog):
    token = "x" * 42 + "-"
    path = f"/login_admin/aterstallning/{token}"
    werkzeug = logging.getLogger("werkzeug")
    gunicorn = logging.getLogger("gunicorn.access")
    with (
        caplog.at_level(logging.INFO, logger=werkzeug.name),
        caplog.at_level(logging.INFO, logger=gunicorn.name),
    ):
        for logger in (werkzeug, gunicorn):
            logger.addHandler(caplog.handler)
        try:
            werkzeug.info('"%s" %s', f"GET {path} HTTP/1.1", 303)
            gunicorn.info('"%(r)s" %(s)s', {"r": f"GET {path} HTTP/1.1", "s": 303})
            werkzeug.info("GET /login_admin/aterstallning/valj-losenord HTTP/1.1")
        finally:
            for logger in (werkzeug, gunicorn):
                logger.removeHandler(caplog.handler)
    assert token not in caplog.text
    link_requests = [record for record in caplog.records if "303" in record.message]
    assert {record.name for record in link_requests} == {"werkzeug", "gunicorn.access"}
    assert all("/login_admin/aterstallning/[skyddat]" in record.message for record in link_requests)
    assert "GET /login_admin/aterstallning/valj-losenord HTTP/1.1" in caplog.text


@pytest.fixture(params=["empty_db", "postgres_admin_db"])
def recovery_database(request):
    return request.getfixturevalue(request.param)


def test_only_one_reset_can_consume_a_recovery_token(recovery_database, monkeypatch):
    sent = _fake_mail(monkeypatch)
    with recovery_database.begin() as conn:
        issuer = _insert_account(conn, "utfärdare", "utfardare@example.invalid")
        target = _insert_account(conn, "mottagare", "mottagare@example.invalid")
    recovery.request_admin_password_recovery(target.id, issuer)
    proof = recovery.open_admin_recovery_link(_recovery_link(sent).rsplit("/", 1)[-1])
    assert proof is not None
    barrier = Barrier(2, timeout=10)

    def redeem(password):
        barrier.wait()
        return recovery.redeem_admin_password_recovery(proof, password)

    passwords = [_NEW_PASSWORD, "Ytterligare nytt lösenord 12"]
    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(redeem, passwords, timeout=20))
    assert results.count(True) == 1
    with recovery_database.connect() as conn:
        password_hash = conn.scalar(
            select(admin_accounts_table.c.password_hash).where(
                admin_accounts_table.c.id == target.id
            )
        )
        resets = conn.execute(
            select(admin_audit_log_table).where(
                admin_audit_log_table.c.admin_account_id == target.id
            )
        ).all()
    assert verify_password(password_hash, passwords[results.index(True)])
    assert len(resets) == 1


# Copyright (c) Liam Suorsa and Mika Suorsa
