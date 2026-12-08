import re
from secrets import token_urlsafe

import pytest
from sqlalchemy import select

from admin_test_helpers import sign_in_admin
from app import app
from functions.database import pending_users_table, users_table
from functions.emails import service as email_service
from functions.hashing import hash_value


_ADDRESS = "privat@example.test"


def _account(engine, status, email=_ADDRESS):
    table = users_table if status == "active" else pending_users_table
    fields = {
        "username": "Syntetisk kund",
        "email": email,
        "personnummer": hash_value("9001011234"),
    }
    if status == "active":
        fields["password"] = token_urlsafe(24)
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
    ("status", "outcome", "feedback"),
    [
        ("pending", "accepted", "E-posttjänsten accepterade raderingsbeskedet."),
        ("active", "failed", "Raderingsbeskedet kunde inte skickas."),
        ("active", "uncertain", "Raderingsbeskedets sändningsutfall är osäkert."),
        ("active", "disabled", "E-postutskick är avstängda."),
        ("active", "not_requested", ""),
    ],
)
def test_admin_deletion_reports_saved_action_and_optional_notice(
    empty_db, monkeypatch, status, outcome, feedback
):
    table, account_id = _account(empty_db, status)
    client = app.test_client()
    sign_in_admin(client)
    url = f"/admin/konton/{status}/{account_id}"
    calls = []

    def send(address, username=None):
        with empty_db.connect() as conn:
            assert conn.scalar(select(table.c.id).where(table.c.id == account_id)) is None
        calls.append((address, username))
        if outcome == "failed":
            raise email_service.EmailDeliveryError("smtp_anslutningsfel", "Prov")
        if outcome == "uncertain":
            raise email_service.EmailDeliveryError("smtp_osakert", "Prov")
        return outcome != "disabled"

    monkeypatch.setattr(email_service, "should_disable_email_sending", lambda: False)
    monkeypatch.setattr(email_service, "send_account_deletion_email", send)
    details, form = _deletion_form(client, url)
    assert f"Skicka raderingsbesked till <strong>{_ADDRESS}</strong>" in details
    assert 'name="notify_deletion" value="yes">' in details
    if outcome != "not_requested":
        form.update(notify_deletion="yes", email="annan@example.test")
    response = client.post(url, data=form, follow_redirects=True)
    assert [item.status_code for item in response.history] == [303]
    body = response.get_data(as_text=True)
    assert "Privatkontot har raderats." in body
    if feedback:
        assert feedback in body
        assert [address for address, _ in calls] == [_ADDRESS]
    else:
        assert "raderingsbeskedet" not in body
        assert calls == []
    with empty_db.connect() as conn:
        assert conn.scalar(select(table.c.id).where(table.c.id == account_id)) is None
    assert client.post(url, data=form).status_code == 404
    assert len(calls) == int(outcome != "not_requested")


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
    assert "En verifierad e-postadress saknas för raderingsbeskedet." in body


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


# Copyright (c) Liam Suorsa and Mika Suorsa
