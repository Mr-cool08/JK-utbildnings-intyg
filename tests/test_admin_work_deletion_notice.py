import re
from html import unescape
from urllib.parse import parse_qs, urlsplit

import pytest
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError

from admin_test_helpers import sign_in_admin
from app import app
from functions.database import admin_audit_log_table, pending_users_table, users_table
from functions.emails import service as email_service
from functions.hashing import hash_password, hash_value
from services import admin_work_people as people


_ADDRESS = "privat@example.test"
_FORM_ADDRESS = "annan@example.test"
_SMTP_DETAIL = "Syntetiskt råsvar från SMTP"
_DELETION_ACTION = "Raderade privatkonto"
_OUTCOME_ACTION = "Utfall för raderingsbesked"


def _audit_rows(engine):
    audit = admin_audit_log_table
    query = select(audit).where(audit.c.action.in_((_DELETION_ACTION, _OUTCOME_ACTION)))
    with engine.connect() as conn:
        return conn.execute(query.order_by(audit.c.id)).mappings().all()


def _assert_request(row, *, requested):
    assert row["action"] == _DELETION_ACTION
    assert row["object_type"] == "person"
    assert row["object_id"] > 0
    if requested:
        assert row["result"] == "besked begärt"
        assert "Raderingsbesked begärdes." in row["details"]
        assert "okänt" in row["details"]
    else:
        assert row["result"] == "sparad"
        assert "Inget raderingsbesked begärdes." in row["details"]


def _assert_outcome(row, deletion, result):
    assert row["action"] == _OUTCOME_ACTION
    assert row["object_type"] == "raderingsbesked"
    assert row["object_id"] == deletion["id"]
    assert row["admin_id"] == deletion["admin_id"]
    assert row["result"] == result


def _filtered_audit_page(client, deletion):
    response = client.get("/admin/historik")
    assert response.status_code == 200
    audit_page = response.get_data(as_text=True)
    link = re.search(r'<a href="([^"]+)">Visa beskedets utfall</a>', audit_page)
    assert link
    url = unescape(link.group(1))
    assert parse_qs(urlsplit(url).query) == {
        "typ": ["raderingsbesked"], "post": [str(deletion["id"])],
    }
    response = client.get(url)
    assert response.status_code == 200
    return response.get_data(as_text=True)


def _account(engine, status, email=_ADDRESS):
    table = users_table if status == "active" else pending_users_table
    fields = {
        "username": "Syntetisk kund",
        "email": email,
        "personnummer": hash_value("9001011234"),
    }
    if status == "active":
        fields["password"] = hash_password("Syntetiskt lösenord för prov")
    with engine.begin() as conn:
        account_id = conn.execute(table.insert().values(**fields)).inserted_primary_key[0]
    return table, account_id


def _deletion_form(client, url):
    page = client.get(url)
    assert page.status_code == 200
    html = page.get_data(as_text=True)
    deletion = html.split('<input type="hidden" name="action" value="delete">', maxsplit=1)[1]
    version = re.search(r'name="version"\s+value="([^"]+)"', deletion)
    assert version
    return deletion, {
        "csrf_token": "test-token", "action": "delete",
        "version": version.group(1), "confirm": "yes",
    }


@pytest.mark.parametrize(
    ("db_fixture", "status", "smtp_code", "result", "feedback"),
    [
        pytest.param(
            "empty_db", "pending", None, "accepterat",
            "E-posttjänsten accepterade raderingsbeskedet.", id="sqlite-accepterat",
        ),
        pytest.param(
            "admin_postgres", "pending", None, "accepterat",
            "E-posttjänsten accepterade raderingsbeskedet.", id="postgresql-accepterat",
        ),
        pytest.param(
            "empty_db", "active", "smtp_mottagare_avvisad", "avvisat",
            "E-posttjänsten avvisade raderingsbeskedet.", id="mottagare-avvisad",
        ),
        pytest.param(
            "empty_db", "active", "smtp_utskicksfel", "avvisat",
            "E-posttjänsten avvisade raderingsbeskedet.", id="utskick-avvisat",
        ),
        pytest.param(
            "empty_db", "active", "smtp_anslutningsfel", "misslyckat",
            "Raderingsbeskedet kunde inte skickas.", id="anslutningsfel",
        ),
        pytest.param(
            "empty_db", "active", "smtp_osakert", "okänt",
            "Raderingsbeskedets sändningsutfall är osäkert.", id="osakert-smtp",
        ),
        pytest.param(
            "empty_db", "active", "unexpected", "okänt",
            "Raderingsbeskedets sändningsutfall är osäkert.", id="ovantat-fel",
        ),
        pytest.param(
            "empty_db", "active", None, "avstängt",
            "E-postutskick är avstängda.", id="avstangt",
        ),
        pytest.param("empty_db", "active", None, None, "", id="ej-begart"),
    ],
)
def test_admin_deletion_reports_saved_action_and_optional_notice(
    request, db_fixture, monkeypatch, caplog, status, smtp_code, result, feedback,
):
    engine = request.getfixturevalue(db_fixture)
    table, account_id = _account(engine, status)
    client = app.test_client()
    sign_in_admin(client)
    url = f"/admin/konton/{status}/{account_id}"
    calls = []

    def send(address, username=None):
        with engine.connect() as conn:
            assert conn.scalar(select(table.c.id).where(table.c.id == account_id)) is None
        deletion, = _audit_rows(engine)
        _assert_request(deletion, requested=True)
        calls.append((address, username))
        if smtp_code == "unexpected":
            raise TypeError(_SMTP_DETAIL)
        if smtp_code is not None:
            raise email_service.EmailDeliveryError(smtp_code, _SMTP_DETAIL)
        return result != "avstängt"

    monkeypatch.setattr(email_service, "should_disable_email_sending", lambda: False)
    monkeypatch.setattr(email_service, "send_account_deletion_email", send)
    details, form = _deletion_form(client, url)
    assert f"Skicka raderingsbesked till <strong>{_ADDRESS}</strong>" in details
    assert 'name="notify_deletion" value="yes">' in details
    if result is not None:
        form.update(notify_deletion="yes", email=_FORM_ADDRESS)
    response = client.post(url, data=form, follow_redirects=True)
    assert [item.status_code for item in response.history] == [303]
    body = response.get_data(as_text=True)
    assert "Privatkontot har raderats." in body
    if smtp_code == "unexpected":
        assert "Oväntat fel (TypeError) i raderingsbesked" in caplog.text
        assert _SMTP_DETAIL not in caplog.text
    if feedback:
        assert feedback in body
        assert calls == [(_ADDRESS, None)]
    else:
        assert "raderingsbeskedet" not in body
        assert calls == []

    with engine.connect() as conn:
        assert conn.scalar(select(table.c.id).where(table.c.id == account_id)) is None
    rows = _audit_rows(engine)
    _assert_request(rows[0], requested=result is not None)
    if result is None:
        assert len(rows) == 1
    else:
        assert len(rows) == 2
        _assert_outcome(rows[1], rows[0], result)
        filtered = _filtered_audit_page(client, rows[0])
        assert _DELETION_ACTION not in filtered
        assert filtered.count(_OUTCOME_ACTION) == 1
        assert f"· {result}" in filtered
    for private_value in (
        _ADDRESS, _FORM_ADDRESS, _SMTP_DETAIL, form["version"], "9001011234",
        hash_value("9001011234"), "Syntetisk kund",
    ):
        assert private_value not in repr(rows)

    assert client.post(url, data=form).status_code == 404
    assert len(calls) == int(result is not None)
    assert _audit_rows(engine) == rows


def test_admin_deletion_with_hashed_address_cannot_notify(empty_db, monkeypatch):
    _, account_id = _account(empty_db, "active", hash_value(_ADDRESS))
    client = app.test_client()
    sign_in_admin(client)
    url = f"/admin/konton/active/{account_id}"

    def send(*_args):
        pytest.fail("En hashad e-postreferens ska vara otillgänglig som mottagare.")

    monkeypatch.setattr(email_service, "send_account_deletion_email", send)
    details, form = _deletion_form(client, url)
    assert 'name="notify_deletion"' not in details
    response = client.post(url, data={
        **form, "notify_deletion": "yes", "email": _ADDRESS,
    }, follow_redirects=True)
    assert [item.status_code for item in response.history] == [303]
    body = response.get_data(as_text=True)
    assert "Privatkontot har raderats." in body
    assert (
        "Privatkontot saknade en giltig och entydigt registrerad e-postadress "
        "för raderingsbeskedet."
    ) in body
    deletion, outcome = _audit_rows(empty_db)
    _assert_request(deletion, requested=True)
    _assert_outcome(outcome, deletion, "adress saknas")
    assert hash_value(_ADDRESS) not in repr((deletion, outcome))


def test_admin_deletion_requires_fresh_confirmation_after_address_change(empty_db, monkeypatch):
    table, account_id = _account(empty_db, "active")
    client = app.test_client()
    sign_in_admin(client)
    url = f"/admin/konton/active/{account_id}"
    _, form = _deletion_form(client, url)
    with empty_db.begin() as conn:
        conn.execute(table.update().where(table.c.id == account_id).values(email="ny@example.test"))

    def send(*_args):
        pytest.fail("Bekräftelsen gäller en tidigare adress.")

    monkeypatch.setattr(email_service, "send_account_deletion_email", send)
    response = client.post(url, data={**form, "notify_deletion": "yes"})
    assert response.status_code == 409
    with empty_db.connect() as conn:
        assert conn.scalar(select(table.c.email).where(table.c.id == account_id)) == "ny@example.test"
    assert _audit_rows(empty_db) == []


@pytest.mark.parametrize("status", ["pending", "active"])
@pytest.mark.parametrize("smtp_uncertain", [False, True], ids=["accepterat", "okant"])
def test_stale_deletion_never_notifies_a_reactivated_sqlite_id(
    empty_db, monkeypatch, status, smtp_uncertain,
):
    table, account_id = _account(empty_db, status)
    generation = table.c.password if status == "active" else table.c.activation_generation
    saved_generation = select(generation).where(table.c.id == account_id)
    with empty_db.connect() as conn:
        old_generation = conn.scalar(saved_generation)
    client = app.test_client()
    sign_in_admin(client)
    url = f"/admin/konton/{status}/{account_id}"
    _, form = _deletion_form(client, url)
    form["notify_deletion"] = "yes"
    calls = []

    def send(address):
        calls.append(address)
        if smtp_uncertain:
            raise email_service.EmailDeliveryError("smtp_osakert", _SMTP_DETAIL)
        return True

    monkeypatch.setattr(email_service, "send_account_deletion_email", send)
    assert client.post(url, data=form).status_code == 303
    existing = _audit_rows(empty_db)
    deletion, outcome = existing
    _assert_outcome(outcome, deletion, "okänt" if smtp_uncertain else "accepterat")

    _, new_id = _account(empty_db, status)
    assert new_id == account_id
    with empty_db.connect() as conn:
        new_generation = conn.scalar(saved_generation)
    assert old_generation and new_generation and old_generation != new_generation
    assert client.post(url, data=form).status_code == 409
    with empty_db.connect() as conn:
        assert conn.scalar(saved_generation) == new_generation
    assert calls == [_ADDRESS]
    assert _audit_rows(empty_db) == existing


@pytest.mark.parametrize("interrupted", [True, False], ids=["smtpsession", "revisionsskrivning"])
def test_admin_deletion_never_retries_when_only_the_request_was_saved(
    empty_db, monkeypatch, interrupted,
):
    class SessionInterrupted(BaseException):
        pass

    table, account_id = _account(empty_db, "active")
    client = app.test_client()
    sign_in_admin(client)
    url = f"/admin/konton/active/{account_id}"
    original_log = people.log_admin_action
    calls = []

    def send(address):
        calls.append(address)
        if interrupted:
            raise SessionInterrupted()
        return True

    def log_action(admin, action, details, **kwargs):
        if action == _OUTCOME_ACTION:
            raise SQLAlchemyError(_SMTP_DETAIL)
        return original_log(admin, action, details, **kwargs)

    monkeypatch.setattr(email_service, "send_account_deletion_email", send)
    if not interrupted:
        monkeypatch.setattr(people, "log_admin_action", log_action)
    _, form = _deletion_form(client, url)
    form["notify_deletion"] = "yes"
    if interrupted:
        with pytest.raises(SessionInterrupted):
            client.post(url, data=form)
    else:
        response = client.post(url, data=form, follow_redirects=True)
        assert [item.status_code for item in response.history] == [303]
        assert "Privatkontot har raderats." in response.get_data(as_text=True)

    with empty_db.connect() as conn:
        assert conn.scalar(select(table.c.id).where(table.c.id == account_id)) is None
    deletion, = _audit_rows(empty_db)
    _assert_request(deletion, requested=True)
    filtered = _filtered_audit_page(client, deletion)
    assert _OUTCOME_ACTION not in filtered
    assert (
        "Det finns inget registrerat utfall för beskedet. "
        "Utfallet kan vara okänt eller försöket avbrutet."
    ) in filtered
    assert client.post(url, data=form).status_code == 404
    assert calls == [_ADDRESS]
    assert _audit_rows(empty_db) == [deletion]


# Copyright (c) Liam Suorsa and Mika Suorsa
