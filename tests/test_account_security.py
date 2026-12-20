import hmac
import re
from datetime import datetime, timedelta, timezone
from secrets import token_urlsafe

import pytest
from sqlalchemy import select, update

from app import app
from functions.database import (
    admin_audit_log_table, companies_table, company_users_table, supervisor_connections_table,
    supervisors_table, user_pdfs_table, users_table,
)
from functions.emails import service as mail
from functions.hashing import hash_password, hash_value, verify_password
from functions.password_resets import (
    create_password_reset_token, create_supervisor_password_reset_token,
    reset_password_with_token, reset_supervisor_password_with_token,
)
from services import account_email_changes as changes
from services.account_security import session_proof
from test_supervisor_features import _capture_supervisor_share


_PRIVATE = "/dashboard/installningar"
_COMPANY = "/foretagskonto/installningar"
_PATHS = [_PRIVATE, _COMPANY]
_PERSON = "9001011234"
_ORG = "5569668337"
_PRIVATE_EMAIL = "privat@example.test"
_MAIN = "foretag@example.test"
_NEW = "ny@example.test"


@pytest.fixture
def accounts(empty_db):
    return _create_accounts(empty_db)


def _create_accounts(engine):
    password = token_urlsafe(24)
    with engine.begin() as conn:
        conn.execute(users_table.insert().values(
            username="Privat", personnummer=hash_value(_PERSON), email=_PRIVATE_EMAIL,
            password=hash_password(password),
        ))
        company = conn.execute(companies_table.insert().values(
            name="Företag", orgnr=_ORG,
        )).inserted_primary_key[0]
        conn.execute(company_users_table.insert().values(
            company_id=company, name="Kontakt", role="foretagskonto", email=_MAIN,
        ))
        conn.execute(supervisors_table.insert().values(
            name="Kontakt", email=_MAIN, password=hash_password(password),
        ))
        conn.execute(supervisor_connections_table.insert().values(
            supervisor_email=_MAIN, user_personnummer=hash_value(_PERSON),
        ))
    return password


@pytest.fixture
def sent(monkeypatch):
    messages = []

    def send(address, subject, body):
        messages.append((address, body))
        return True

    monkeypatch.setattr(mail, "send_email", send)
    return messages


def _post(client, path, **fields):
    with client.session_transaction() as state:
        csrf = state["csrf_token"]
    return client.post(path, data={**fields, "csrf_token": csrf})


def _login(client, path, password):
    if path == _PRIVATE:
        login = "/login"
        data = {"personnummer": _PERSON}
    else:
        login = "/foretagskonto/login"
        data = {"orgnr": _ORG}
    assert client.get(login).status_code == 200
    return _post(client, login, password=password, **data)


@pytest.mark.parametrize("kind", ["private", "company"])
def test_existing_session_signatures_survive_upgrade_until_revoked(kind, monkeypatch):
    key = token_urlsafe(32)
    monkeypatch.setattr(app, "secret_key", key)
    stored = hash_password(token_urlsafe(16))
    legacy = f"{kind}-session:7:{stored}".encode()
    expected = hmac.digest(key.encode(), legacy, "sha256").hex()
    with app.app_context():
        assert session_proof(kind, 7, stored, 0) == expected
        assert session_proof(kind, 7, stored, 1) != expected


@pytest.mark.parametrize("path", _PATHS)
def test_settings_redirect_to_the_mounted_portal(accounts, path):
    client = app.test_client()
    assert _login(client, path, accounts).status_code == 302
    fields = {"action": "save_reminders", "period": "default"}
    mount = {"SCRIPT_NAME": "/intyg"}
    for csrf in (False, True):
        if csrf:
            with client.session_transaction() as state:
                fields["csrf_token"] = state["csrf_token"]
        response = client.post(path, data=fields, environ_overrides=mount)
        assert response.status_code == 302
        assert response.location == "/intyg" + path


def _link(messages):
    body = next(body for address, body in reversed(messages) if address == _NEW)
    return re.search(r"/kontouppgifter/epostbyte/[a-zA-Z0-9_-]+", body)[0]


@pytest.mark.parametrize("path", _PATHS)
@pytest.mark.parametrize("db_fixture", ["empty_db", "admin_postgres"], ids=["sqlite", "postgres"])
def test_email_change_requires_password_and_new_mailbox(request, db_fixture, sent, path):
    db = request.getfixturevalue(db_fixture)
    password = _create_accounts(db)
    client = app.test_client()
    assert _login(client, path, password).status_code == 302
    table = users_table if path == _PRIVATE else supervisors_table
    old = _PRIVATE_EMAIL if path == _PRIVATE else _MAIN
    fields = {"action": "change_email", "email": _NEW}
    assert client.post(path, data=fields).location == path
    assert _post(client, path, current_password="fel", **fields).status_code == 400
    assert sent == []
    assert _post(client, path, current_password=password, **fields).status_code == 302
    assert _NEW in client.get(path).text
    assert len(sent) == 2
    notice = next(body for address, body in sent if address == old)
    assert "/kontouppgifter/epostbyte" not in notice
    assert all("administratör" not in body for _, body in sent)
    link = _link(sent)
    recipient = app.test_client()
    assert recipient.get(link).status_code == 200
    with db.connect() as conn:
        assert conn.scalar(select(table.c.email)) == old
        change = conn.execute(select(changes._CHANGES)).one()
        assert change.old_token is None and change.new_token not in link
    assert recipient.post(link).status_code == 400
    assert _post(recipient, link).status_code == 200
    assert recipient.get(link).status_code == 410
    with db.connect() as conn:
        assert conn.scalar(select(table.c.email)) == _NEW
        if path == _COMPANY:
            assert conn.scalar(select(company_users_table.c.email)) == _NEW
            assert conn.scalar(select(supervisor_connections_table.c.supervisor_email)) == _NEW
        audits = conn.execute(select(admin_audit_log_table)).all()
        assert len(audits) == 2
        assert all(r.admin_id is None and r.admin == "Kontoinnehavaren" for r in audits)
    assert _login(client, path, password).status_code == 302
    assert _NEW in client.get(path).text


def test_resend_cancel_and_failed_delivery_are_scoped(empty_db, accounts, sent, monkeypatch):
    client = app.test_client()
    for path in _PATHS:
        assert _login(client, path, accounts).status_code == 302
    with monkeypatch.context() as patch:
        patch.setattr(mail, "send_email", lambda *args: False)
        failed = _post(
            client, _PRIVATE, action="change_email", current_password=accounts, email=_NEW,
        )
        assert failed.status_code == 400 and "kunde inte skickas" in failed.text
    with empty_db.connect() as conn:
        request_id = conn.scalar(select(changes._CHANGES.c.id))
    fields = {"pending_email_id": request_id}
    for action in ("cancel_email", "resend_email"):
        assert _post(client, _COMPANY, action=action, **fields).status_code == 400
    assert sent == []
    assert _post(client, _PRIVATE, action="resend_email", **fields).status_code == 302
    first = _link(sent)
    assert _post(client, _PRIVATE, action="resend_email", **fields).status_code == 302
    second = _link(sent)
    assert first != second and client.get(first).status_code == 410
    assert client.get(second).status_code == 200
    assert _post(client, _PRIVATE, action="cancel_email", **fields).status_code == 302
    assert client.get(second).status_code == 410
    assert _NEW not in client.get(_PRIVATE).text


def test_invalid_addresses_and_passwords_leave_account_unchanged(accounts, sent):
    client = app.test_client()
    assert _login(client, _PRIVATE, accounts).status_code == 302
    fields = {"current_password": accounts}
    for email in (f"{_NEW},{_MAIN}", f"<{_NEW}>"):
        response = _post(client, _PRIVATE, action="change_email", email=email, **fields)
        assert response.status_code == 400
    assert not sent
    new = token_urlsafe(24)
    for value, repeat in (("x", "x"), (new, "annan"), (accounts, accounts)):
        response = _post(
            client, _PRIVATE, action="change_password", new_password=value,
            confirm_password=repeat, **fields,
        )
        assert response.status_code == 400
        assert accounts not in response.text and new not in response.text
    assert _login(client, _PRIVATE, accounts).status_code == 302


@pytest.mark.parametrize("path", _PATHS)
@pytest.mark.parametrize("db_fixture", ["empty_db", "admin_postgres"], ids=["sqlite", "postgres"])
def test_password_change_invalidates_other_sessions_and_links(request, db_fixture, sent, path):
    db = request.getfixturevalue(db_fixture)
    password = _create_accounts(db)
    a, b = app.test_client(), app.test_client()
    for client in (a, b):
        assert _login(client, path, password).status_code == 302
    pending = _post(a, path, action="change_email", current_password=password, email=_NEW)
    assert pending.status_code == 302
    if path == _PRIVATE:
        token = create_password_reset_token(_PERSON, _PRIVATE_EMAIL)
        reset = reset_password_with_token
    else:
        token = create_supervisor_password_reset_token(_MAIN)
        reset = reset_supervisor_password_with_token
    new = token_urlsafe(24)
    fields = {"action": "change_password", "new_password": new, "confirm_password": new}
    assert _post(a, path, current_password="fel", **fields).status_code == 400
    assert _post(a, path, current_password=password, **fields).status_code == 302
    assert a.get(path).status_code == 200
    assert b.get(path).status_code == 302
    assert a.get(_link(sent)).status_code == 410
    assert not reset(token, token_urlsafe(24))
    table = users_table if path == _PRIVATE else supervisors_table
    with db.connect() as conn:
        assert verify_password(conn.scalar(select(table.c.password)), new)
        assert conn.scalar(select(changes._CHANGES.c.id)) is None


@pytest.mark.parametrize("path", _PATHS)
def test_logout_all_leaves_the_other_account_active(accounts, path):
    a, b = app.test_client(), app.test_client()
    other = _COMPANY if path == _PRIVATE else _PRIVATE
    for client in (a, b):
        for login in (path, other):
            assert _login(client, login, accounts).status_code == 302
    assert _post(a, path, action="logout_all").status_code == 302
    for client in (a, b):
        assert client.get(path).status_code == 302
        assert client.get(other).status_code == 200
    assert _login(a, path, accounts).status_code == 302
    assert a.get(path).status_code == 200
    assert b.get(path).status_code == 302


def test_company_can_share_after_logout_all_and_new_login(empty_db, accounts, monkeypatch):
    client = app.test_client()
    assert _login(client, _COMPANY, accounts).status_code == 302
    assert _post(client, _COMPANY, action="logout_all").status_code == 302
    assert _login(client, _COMPANY, accounts).status_code == 302
    person = hash_value(_PERSON)
    with empty_db.begin() as conn:
        conn.execute(update(supervisors_table).values(name="Ny kontaktperson"))
        pdf_id = conn.scalar(user_pdfs_table.insert().values(
            personnummer=person, filename="intyg.pdf", content=b"%PDF-1.4",
        ).returning(user_pdfs_table.c.id))
    assert "Ny kontaktperson" in client.get(_COMPANY).text
    captured = _capture_supervisor_share(monkeypatch)
    response = _post(client, f"/foretagskonto/dela/{person}/{pdf_id}", recipient_email=_NEW)
    assert response.status_code == 302
    assert captured["recipient"] == _NEW
    assert captured["sender"] == "Ny kontaktperson"


@pytest.mark.parametrize("path", _PATHS)
def test_login_history_only_records_successful_logins(empty_db, accounts, path):
    table = users_table if path == _PRIVATE else supervisors_table
    previous = datetime(2025, 5, 2, 9, 17, tzinfo=timezone.utc)
    with empty_db.begin() as conn:
        conn.execute(update(table).values(last_login_at=previous))
    client = app.test_client()
    assert _login(client, path, "fel").status_code != 302
    assert _login(client, path, accounts).status_code == 302
    for _ in range(2):
        assert "2025-05-02 kl. 11.17" in client.get(path).text
    with empty_db.connect() as conn:
        row = conn.execute(select(table)).one()
        assert row.previous_login_at.replace(tzinfo=timezone.utc) == previous
        assert row.last_login_at > row.previous_login_at


def test_repeated_password_failures_limit_company_invites_and_changes(empty_db, accounts, sent):
    client = app.test_client()
    assert _login(client, _COMPANY, accounts).status_code == 302
    with empty_db.begin() as conn:
        conn.execute(update(supervisors_table).values(
            password_check_started_at=datetime.now(timezone.utc), password_check_failures=7,
        ))
    invite = _post(client, _COMPANY, action="invite", current_password="fel", email=_NEW)
    assert invite.status_code == 400
    fields = {"action": "change_email", "current_password": accounts, "email": _NEW}
    blocked = _post(client, _COMPANY, **fields)
    assert blocked.status_code == 400 and "För många försök" in blocked.text
    assert not sent
    with empty_db.begin() as conn:
        conn.execute(update(supervisors_table).values(
            password_check_started_at=datetime.now(timezone.utc) - timedelta(minutes=16),
        ))
    assert _post(client, _COMPANY, **fields).status_code == 302


# Copyright (c) Liam Suorsa and Mika Suorsa
