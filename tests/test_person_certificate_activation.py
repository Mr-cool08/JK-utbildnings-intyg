from datetime import datetime, timezone
from urllib.parse import urlsplit

import pytest
from sqlalchemy import select, update

import app
from admin_test_helpers import (
    PDF_CONTENT, FormInputs, certificate_upload_form, post_certificate_upload, sign_in_admin,
)
from functions import admin_create_user, outbound_mail, pending_users_table, user_pdfs_table, users_table
from functions.admin_workspace.communications import public_mail_url
from functions.emails import service as email_service


EMAIL = "aktivering-intyg-person@example.com"
PERSONNUMMER = "19900101-1239"
PERSON_NAME = "Väntande testkonto"


@pytest.fixture
def admin_client(empty_db):
    client = app.app.test_client()
    sign_in_admin(client)
    return client


def _seed_pending_activation(client, db, *, queued_only=False):
    assert admin_create_user(EMAIL, PERSON_NAME, PERSONNUMMER)
    with db.connect() as conn:
        account = conn.execute(select(pending_users_table)).one()
    form = certificate_upload_form(client, owner_id=account.id, kind="pending")
    response = post_certificate_upload(client, form, [(PDF_CONTENT, "aktiveringsintyg.pdf")])
    assert response.status_code == 200
    assert "Filen sparades." in response.get_data(as_text=True)
    with db.connect() as conn:
        certificate_owner = conn.execute(select(user_pdfs_table.c.personnummer)).scalar_one()
    assert account.email == EMAIL
    assert certificate_owner == account.personnummer
    with app.app.test_request_context():
        with db.begin() as conn:
            job_id = outbound_mail.queue_account_mail(
                conn, "private_activation", account.id, request_key="aldre-intygsaktivering",
            )
        if not queued_only:
            outbound_mail.dispatch_mail(job_id, public_mail_url)
    return account.id


def _activation_job(db, account_id):
    with db.connect() as conn:
        rows = conn.execute(select(outbound_mail.mail_deliveries_table)).all()
    assert len(rows) == 1
    (row,) = rows
    assert row.kind == "private_activation"
    assert row.account_id == row.object_id == account_id
    return row


def _activate_from_person_page(client, account_id):
    path = f"/admin/konton/pending/{account_id}"
    page = client.get(path)
    assert page.status_code == 200
    assert "Skicka aktivering" in page.get_data(as_text=True)
    form = FormInputs(page).values
    response = client.post(path, data={
        "action": "activation",
        "confirm": "yes",
        "csrf_token": form["csrf_token"],
        "mail_operation": form["mail_operation"],
        "version": form["version"],
    }, follow_redirects=True)
    assert response.status_code == 200
    assert [redirect.status_code for redirect in response.history] == [303]
    return response.get_data(as_text=True)


@pytest.mark.parametrize("outcome", ["uncertain", "running", "failed", "failed-at-cap", "accepted"])
def test_person_activation_preserves_existing_certificate_delivery(empty_db, monkeypatch, outcome, admin_client):
    sent = []

    def fake_send(recipient, link, **_kwargs):
        sent.append((recipient, link))
        if outcome == "uncertain":
            raise email_service.EmailDeliveryError("smtp_osakert", "Bekräftelsen saknas")
        if outcome in {"failed", "failed-at-cap"}:
            raise email_service.EmailDeliveryError("smtp_mottagare_avvisad", "Mottagaren avvisades")
        return True

    monkeypatch.setenv("DISABLE_EMAILS", "false")
    monkeypatch.setattr(email_service, "send_creation_email", fake_send)
    client = admin_client
    account_id = _seed_pending_activation(client, empty_db, queued_only=outcome == "running")

    job = _activation_job(empty_db, account_id)
    if outcome in {"running", "failed-at-cap"}:
        frozen_fields = (
            {"state": "running", "attempts": 1, "last_attempt_at": datetime.now(timezone.utc)}
            if outcome == "running" else {"attempts": outbound_mail.MAX_ATTEMPTS}
        )
        deliveries = outbound_mail.mail_deliveries_table
        with empty_db.begin() as conn:
            conn.execute(update(deliveries).where(deliveries.c.id == job.id).values(**frozen_fields))

    before = _activation_job(empty_db, account_id)
    expected_state = "failed" if outcome == "failed-at-cap" else outcome
    assert before.state == expected_state
    assert before.attempts == (outbound_mail.MAX_ATTEMPTS if outcome == "failed-at-cap" else 1)
    assert len(sent) == (0 if outcome == "running" else 1)
    sent_before = list(sent)

    html = _activate_from_person_page(client, account_id)

    assert sent == sent_before
    assert _activation_job(empty_db, account_id) == before
    assert outbound_mail.STATUS_LABELS[expected_state] in html
    if outcome == "failed-at-cap":
        assert f"Gränsen på {outbound_mail.MAX_ATTEMPTS} försök har nåtts" in html


def test_older_uncertain_activation_blocks_a_later_queued_duplicate(empty_db, monkeypatch, admin_client):
    sent = []

    def fake_send(recipient, link, **_kwargs):
        sent.append((recipient, link))
        raise email_service.EmailDeliveryError("smtp_osakert", "Bekräftelsen saknas")

    monkeypatch.setenv("DISABLE_EMAILS", "false")
    monkeypatch.setattr(email_service, "send_creation_email", fake_send)
    client = admin_client
    account_id = _seed_pending_activation(client, empty_db)
    original = _activation_job(empty_db, account_id)
    assert (original.state, original.attempts) == ("uncertain", 1)

    deliveries = outbound_mail.mail_deliveries_table
    with empty_db.begin() as conn:
        duplicate_id = conn.execute(deliveries.insert().values(
            kind="private_activation", object_id=account_id, account_id=account_id,
            account_binding=original.account_binding, operation_key="older-code-duplicate",
            state="queued", attempts=0,
        ).returning(deliveries.c.id)).scalar_one()

    html = _activate_from_person_page(client, account_id)

    assert len(sent) == 1
    assert "Utskickets utfall är osäkert." in html
    with empty_db.connect() as conn:
        rows = conn.execute(select(deliveries).order_by(deliveries.c.id)).all()
    assert [(row.id, row.state, row.attempts) for row in rows] == [
        (original.id, "uncertain", 1), (duplicate_id, "queued", 0),
    ]


def test_person_activation_sends_existing_queued_certificate_delivery_once(empty_db, monkeypatch, admin_client):
    sent = []

    def fake_send(recipient, link, **_kwargs):
        sent.append((recipient, link))
        return True

    monkeypatch.setenv("DISABLE_EMAILS", "false")
    monkeypatch.setattr(email_service, "send_creation_email", fake_send)
    client = admin_client
    account_id = _seed_pending_activation(client, empty_db, queued_only=True)
    queued = _activation_job(empty_db, account_id)
    assert (queued.state, queued.attempts) == ("queued", 0)
    assert sent == []

    first = _activate_from_person_page(client, account_id)
    accepted = _activation_job(empty_db, account_id)
    assert (accepted.id, accepted.state, accepted.attempts) == (queued.id, "accepted", 1)
    assert "E-posttjänsten accepterade meddelandet." in first
    assert len(sent) == 1
    recipient, link = sent[0]
    assert recipient == EMAIL
    assert urlsplit(link).query.startswith("activation_token=")
    assert client.get(link).status_code == 200

    _activate_from_person_page(client, account_id)
    assert _activation_job(empty_db, account_id) == accepted
    assert len(sent) == 1
    with empty_db.connect() as conn:
        assert conn.scalars(select(pending_users_table.c.id)).all() == [account_id]
        assert conn.scalars(select(users_table.c.id)).all() == []
        assert len(conn.scalars(select(user_pdfs_table.c.id)).all()) == 1


# Copyright (c) Liam Suorsa and Mika Suorsa
