import re
from secrets import token_urlsafe

import pytest
from sqlalchemy import delete, insert, select, update

import functions
from admin_test_helpers import sign_in_private_session
from app import app
from functions import database as db
from functions.database import (
    company_reminder_preferences_table as company_prefs,
    company_reminder_recipients_table as recipients,
    user_reminder_preferences_table as user_prefs,
)
from functions.reminder_tracking import reminder_contact_index, reminder_deliveries_table
from services import account_reminders as reminders


PRIVATE = "/dashboard/installningar"
COMPANY = "/foretagskonto/installningar"
ADDRESS = "kontakt@example.test"
EXTRA = "personal@example.test"
ORG = "5569668337"


def _post(client, path, action="", **values):
    with client.session_transaction() as session:
        token = session["csrf_token"]
    return client.post(path, data={"csrf_token": token, "action": action, **values})


def _invite(client, password, email=EXTRA):
    return _post(client, COMPANY, "invite", email=email, current_password=password)


def _company(engine, password, *, org=ORG, address=ADDRESS):
    with engine.begin() as conn:
        company = conn.scalar(
            insert(db.companies_table).values(name="Testbolaget", orgnr=org)
            .returning(db.companies_table.c.id)
        )
        conn.execute(insert(db.company_users_table).values(
            company_id=company, name="Kontaktperson", role="foretagskonto", email=address,
        ))
        conn.execute(insert(db.supervisors_table).values(
            name="Kontaktperson", email=address, password=functions.hash_password(password),
        ))
    return company


def _signed_in(engine):
    password = token_urlsafe(16)
    company_id = _company(engine, password)
    client = app.test_client()
    login = "/foretagskonto/login"
    assert client.get(login).status_code == 200
    assert _post(client, login, orgnr=ORG, password=password).status_code == 302
    assert client.get(COMPANY).status_code == 200
    return client, password, company_id


@pytest.fixture
def outbox(monkeypatch):
    messages = []

    def send(address, subject, body):
        messages.append((address, subject, body))
        return True

    monkeypatch.setattr(reminders.mail, "send_email", send)
    return messages


def _link(messages):
    match = re.search(r"/kontouppgifter/paminnelser/[A-Za-z0-9_-]+", messages[-1][2])
    assert match
    return match.group()


def test_private_reminders_are_account_specific_and_protected(user_db):
    client = app.test_client()
    assert client.get(PRIVATE).location.endswith("/login")
    sign_in_private_session(client, functions.hash_value("9001011234"))
    assert client.get(PRIVATE).status_code == 200
    assert client.get(COMPANY).location.endswith("/foretagskonto/login")
    fields = {"action": "save_reminders", "period": "default"}
    assert client.post(PRIVATE, data=fields).location == PRIVATE
    assert _post(client, PRIVATE, "disable_primary").status_code == 400
    for bad in ("0", "-1", "25", "2.5", "", "abc"):
        response = _post(client, PRIVATE, "save_reminders", period="custom", months=bad)
        assert response.status_code == 400
    with user_db.connect() as conn:
        assert not conn.scalar(select(user_prefs.c.user_id))
    for count in (1, 24):
        response = _post(client, PRIVATE, "save_reminders", period="custom", months=count)
        assert response.status_code == 302
        with user_db.connect() as conn:
            row = conn.execute(select(user_prefs)).one()
            assert row.enabled is False and row.months == count
    response = _post(client, PRIVATE, "save_reminders", period="default", enabled="1")
    assert response.status_code == 302
    with user_db.connect() as conn:
        row = conn.execute(select(user_prefs)).one()
        assert row.enabled is True and row.months is None
        assert not conn.scalar(select(company_prefs.c.company_id))


@pytest.mark.parametrize("backend", ["empty_db", "admin_postgres"])
def test_company_invitation_and_recipient_lifecycle(request, backend, outbox):
    engine = request.getfixturevalue(backend)
    client, password, company = _signed_in(engine)
    assert _post(client, COMPANY, "disable_primary").status_code == 302
    assert _post(client, COMPANY, "save_reminders", period="custom", months=24).status_code == 302
    assert _invite(client, "wrong").status_code == 400
    for invalid in (ADDRESS.upper(), "a@example.test,b@example.test", "abc", "x\r\n@example.test"):
        assert _invite(client, password, invalid).status_code == 400
    assert not outbox
    assert _invite(client, password, EXTRA.upper()).status_code == 302
    assert outbox[-1][0] == EXTRA
    first = _link(outbox)
    assert _invite(client, password).status_code == 400
    with engine.connect() as conn:
        contact = conn.execute(select(recipients)).one()
        assert contact.company_id == company
        assert contact.status == "pending" and contact.token_hash not in first
        prefs = conn.execute(select(company_prefs)).one()
        assert prefs.enabled is False and prefs.months == 24
    data = {"recipient_id": contact.id}
    for action in ("resume", "pause", "test"):
        assert _post(client, COMPANY, action, **data).status_code == 400
    assert len(outbox) == 1
    assert _post(client, COMPANY, "resend", **data).status_code == 302
    url = _link(outbox)
    visitor = app.test_client()
    assert visitor.get(first).status_code == 410
    page = visitor.get(url)
    assert page.status_code == 200
    assert page.headers["Referrer-Policy"] == "no-referrer"
    assert "no-store" in page.headers["Cache-Control"]
    assert visitor.post(url).status_code == 400
    with engine.connect() as conn:
        assert conn.scalar(select(recipients.c.status)) == "pending"
    assert _post(visitor, url).status_code == 200
    assert visitor.get(url).status_code == 410
    assert visitor.get(COMPANY).location.endswith("/foretagskonto/login")
    assert len(outbox) == 2
    assert _post(client, COMPANY, "test", **data).status_code == 302
    assert outbox[-1][0] == EXTRA and "testmejl" in outbox[-1][2].lower()
    assert "/kontouppgifter/paminnelser/" not in outbox[-1][2]
    assert _post(client, COMPANY, "pause", **data).status_code == 302
    assert "Inga aktiva" in client.get(COMPANY).get_data(as_text=True)
    assert _post(client, COMPANY, "resume", **data).status_code == 302
    assert "Inga aktiva" not in client.get(COMPANY).get_data(as_text=True)
    assert _post(client, COMPANY, "remove", **data).status_code == 302
    assert "Inga aktiva" in client.get(COMPANY).get_data(as_text=True)
    assert _post(client, COMPANY, "enable_primary").status_code == 302
    assert _post(client, COMPANY, "test_primary").status_code == 302
    assert outbox[-1][0] == ADDRESS
    with engine.connect() as conn:
        assert conn.scalar(select(company_prefs.c.months)) == 24
        assert conn.scalar(select(company_prefs.c.enabled))
        assert not conn.scalar(select(recipients.c.id))


def test_invitation_errors_expiry_revocation_and_isolation(empty_db, monkeypatch, outbox):
    client, password, _ = _signed_in(empty_db)
    other = _company(empty_db, password, org="5560160680", address="annat@example.test")
    with empty_db.begin() as conn:
        other_id = conn.scalar(insert(recipients).values(
            company_id=other, email=EXTRA, status="active",
        ).returning(recipients.c.id))
    for action in ("remove", "pause", "test", "resend"):
        assert _post(client, COMPANY, action, recipient_id=other_id).status_code == 400
    assert not outbox
    with monkeypatch.context() as patch:
        patch.setattr(reminders.mail, "send_email", lambda *_: False)
        response = _invite(client, password)
        assert response.status_code == 400
        assert "kunde inte skickas" in response.get_data(as_text=True)
    with empty_db.connect() as conn:
        contact = conn.execute(select(recipients).where(recipients.c.company_id != other)).one()
        assert contact.status == "pending"
    assert _post(client, COMPANY, "resend", recipient_id=contact.id).status_code == 302
    with empty_db.begin() as conn:
        conn.execute(update(recipients).where(recipients.c.id == contact.id).values(expires_at=0))
    assert app.test_client().get(_link(outbox)).status_code == 410
    assert _post(client, COMPANY, "resend", recipient_id=contact.id).status_code == 302
    assert _post(client, COMPANY, "remove", recipient_id=contact.id).status_code == 302
    assert app.test_client().get(_link(outbox)).status_code == 410
    with empty_db.connect() as conn:
        assert conn.execute(select(recipients.c.id)).scalar_one() == other_id


@pytest.mark.parametrize("status", ["paused", "active", "pending"])
def test_promoting_recipient_preserves_preferences_and_avoids_duplicates(empty_db, outbox, status):
    client, password, company_id = _signed_in(empty_db)
    with empty_db.begin() as conn:
        conn.execute(insert(company_prefs).values(
            company_id=company_id, enabled=False, months=4,
        ))
        conn.execute(insert(recipients).values(company_id=company_id, email=EXTRA, status=status))
        conn.execute(insert(recipients).values(
            company_id=company_id, email="annan@example.test", status="active",
        ))
    result = _post(client, COMPANY, "change_email", current_password=password, email=EXTRA)
    assert result.status_code == 302
    body = next(html for address, _, html in outbox if address == EXTRA)
    url = re.search(r"/kontouppgifter/epostbyte/[a-zA-Z0-9_-]+", body)[0]
    visitor = app.test_client()
    assert visitor.get(url).status_code == 200
    assert _post(visitor, url).status_code == 200
    with empty_db.connect() as conn:
        assert conn.scalar(select(db.company_users_table.c.email)) == EXTRA
        assert conn.execute(select(recipients.c.email)).scalar_one() == "annan@example.test"
        prefs = conn.execute(select(company_prefs)).one()
        assert prefs.enabled == (status == "active")
        assert prefs.months == 4


def test_mail_limit_is_shared_by_tests_and_invites_and_resets(empty_db, monkeypatch, outbox):
    client, password, _ = _signed_in(empty_db)
    monkeypatch.setattr(reminders, "_MAIL_LIMIT", 1)
    assert _post(client, COMPANY, "test_primary").status_code == 302
    assert _invite(client, password).status_code == 400
    assert len(outbox) == 1
    with empty_db.begin() as conn:
        assert not conn.scalar(select(recipients.c.id))
        conn.execute(update(company_prefs).values(mail_window=1))
    assert _invite(client, password).status_code == 302
    assert len(outbox) == 2


def test_invalid_default_does_not_block_settings(empty_db, monkeypatch):
    monkeypatch.setenv("CERTIFICATE_EXPIRY_REMINDER_MONTHS", "fel")
    client, _, _ = _signed_in(empty_db)
    page = client.get(COMPANY).text
    assert "Systemets standard är ogiltig" in page
    assert "Begär att avsluta kontot" in page
    assert _post(client, COMPANY, "disable_primary").status_code == 302


def test_remove_only_selected_connection_from_settings(user_db):
    identity = functions.hash_value("9001011234")
    _company(user_db, token_urlsafe(18))
    other_email = "annan@example.test"
    _company(user_db, token_urlsafe(18), org="5560160680", address=other_email)
    with user_db.begin() as conn:
        link = conn.scalar(insert(db.supervisor_connections_table).values(
            supervisor_email=ADDRESS, user_personnummer=identity,
        ).returning(db.supervisor_connections_table.c.id))
        conn.execute(insert(db.supervisor_connections_table).values(
            supervisor_email=other_email, user_personnummer=identity,
        ))
        conn.execute(insert(db.user_pdfs_table).values(
            personnummer=identity, filename="intyg.pdf", content=b"%PDF",
        ))
    client = app.test_client()
    sign_in_private_session(client, identity)
    page = client.get(PRIVATE).get_data(as_text=True)
    proof = re.search(
        rf'name="connection_id" value="{link}">\s*<input type="hidden" '
        r'name="connection_proof" value="([a-f0-9]+)"', page,
    )
    assert proof
    assert _post(client, PRIVATE, "disconnect", connection_id=link).status_code == 400
    response = _post(client, PRIVATE, "disconnect", connection_id=link, connection_proof=proof[1])
    assert response.status_code == 302 and response.location == PRIVATE
    with user_db.connect() as conn:
        remaining = select(db.supervisor_connections_table.c.supervisor_email)
        assert conn.execute(remaining).scalar_one() == other_email
        assert conn.scalar(select(db.user_pdfs_table.c.personnummer)) == identity


def test_removing_accounts_clears_their_preferences(user_db):
    company_id = _company(user_db, token_urlsafe(12))
    with user_db.begin() as conn:
        user_id = conn.scalar(select(db.users_table.c.id))
        conn.execute(insert(user_prefs).values(user_id=user_id, enabled=False))
        conn.execute(insert(company_prefs).values(company_id=company_id, enabled=False))
        conn.execute(insert(recipients).values(company_id=company_id, email=EXTRA, status="active"))
        conn.execute(delete(db.users_table).where(db.users_table.c.id == user_id))
        conn.execute(delete(db.companies_table).where(db.companies_table.c.id == company_id))
        for table in (company_prefs, user_prefs, recipients):
            assert not conn.execute(select(table)).first()


@pytest.mark.parametrize("backend", ["empty_db", "admin_postgres"])
def test_upgrade_preserves_existing_accounts_and_follows_system_default(request, backend):
    engine = request.getfixturevalue(backend)
    company_id = _company(engine, token_urlsafe(18))
    identity = functions.hash_value("9001011234")
    with engine.begin() as conn:
        user_id = conn.scalar(insert(db.users_table).values(
            username="Anna", email=EXTRA, personnummer=identity,
            password=functions.hash_password(token_urlsafe(18)),
        ).returning(db.users_table.c.id))
        conn.execute(insert(db.supervisor_connections_table).values(
            user_personnummer=identity, supervisor_email=ADDRESS,
        ))
        supervisor_id = conn.scalar(select(db.supervisors_table.c.id))
        versions = db.schema_migrations_table
        conn.execute(delete(versions).where(versions.c.version == "0040_account_settings"))
        if conn.dialect.name == "sqlite":
            conn.exec_driver_sql("DROP TRIGGER delete_user_reminder_preferences")
            conn.exec_driver_sql("DROP TRIGGER delete_company_reminder_preferences")
        for table in (company_prefs, user_prefs, recipients):
            table.drop(conn)
        reminder_contact_index.drop(conn)
        conn.exec_driver_sql(
            "ALTER TABLE certificate_expiry_reminder_document_deliveries DROP COLUMN contact_key"
        )
        conn.exec_driver_sql("ALTER TABLE account_email_changes DROP COLUMN initiated_by_owner")
        conn.exec_driver_sql("ALTER TABLE users DROP COLUMN session_version")
        conn.exec_driver_sql("ALTER TABLE supervisors DROP COLUMN last_login_at")
    db.run_migrations(engine)
    db.run_migrations(engine)
    for owner, company in [((user_id, identity), False), ((supervisor_id, ADDRESS), True)]:
        prefs = reminders.details(owner, company=company)
        assert prefs["enabled"] and prefs["months"] is None and not prefs["recipients"]
    with engine.connect() as conn:
        assert conn.scalar(select(db.users_table.c.session_version)) == 0
        assert conn.scalar(select(db.supervisors_table.c.last_login_at)) is None
        assert conn.scalar(select(db.supervisor_connections_table.c.user_personnummer)) == identity
        assert conn.scalar(select(db.company_users_table.c.company_id)) == company_id
        assert conn.execute(select(reminder_deliveries_table.c.contact_key)).first() is None


# Copyright (c) Liam Suorsa and Mika Suorsa
