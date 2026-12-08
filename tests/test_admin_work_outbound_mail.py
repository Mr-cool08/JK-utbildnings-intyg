from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from smtplib import SMTPServerDisconnected
from threading import Event

import pytest
from sqlalchemy import delete, func, select, update

import functions
from functions import outbound_mail
from functions.database import (
    application_requests_table,
    company_users_table,
    organization_link_requests_table,
    password_resets_table,
    pending_supervisors_table,
    supervisor_connections_table,
    users_table,
)
from functions.emails import service as email_service


CONFIRMATION_KEY = b"fixture signing key"


def _url(endpoint, **values):
    return f"https://example.test/{endpoint}/{next(iter(values.values()))}"


def _selected(job_id):
    return outbound_mail.mail_retry_candidates([job_id], confirmation_key=CONFIRMATION_KEY)[0]


def _retry(job_id, row):
    return outbound_mail.dispatch_mail(
        job_id,
        _url,
        expected_attempts=row["attempts"],
        expected_recipient=row["recipient_version"],
        confirmation_key=CONFIRMATION_KEY,
    )


def test_smtp_failure_after_approval_can_retry_only_mail(empty_db, monkeypatch):
    mailbox = "kontakt@example.test"
    monkeypatch.setenv("DISABLE_EMAILS", "false")
    app_id = functions.create_application_request(
        "foretagskonto",
        "Testföretaget",
        mailbox,
        "5569668337",
        "Testföretaget",
        None,
        invoice_address="Testgatan 1, 123 45 Testorten",
        invoice_contact="Fakturakontakt",
        invoice_reference="Testreferens",
    )
    functions.approve_application_request(app_id, "Testadmin")
    with empty_db.begin() as conn:
        job_id = outbound_mail.queue_application_mail(conn, app_id, activated_account_needed=True)
        assert job_id == outbound_mail.queue_application_mail(
            conn, app_id, activated_account_needed=True
        )

    calls = []

    def send(email, link):
        calls.append((email, link))
        if len(calls) == 1:
            raise email_service.EmailDeliveryError("smtp_anslutningsfel", "rått transportsvar")
        return True

    monkeypatch.setattr(email_service, "send_creation_email", send)
    assert outbound_mail.dispatch_mail(job_id, _url).state == "failed"
    row = _selected(job_id)
    assert row["retryable"] is True
    assert row["recipient"].startswith("k•••@e•••")
    assert mailbox not in str(row)
    assert "rått transportsvar" not in str(row)
    assert _retry(job_id, row).state == "accepted"
    assert _retry(job_id, row).state == "changed"
    assert len(calls) == 2
    assert calls[0][0] == calls[1][0] == mailbox
    with empty_db.connect() as conn:
        assert conn.scalar(select(func.count()).select_from(pending_supervisors_table)) == 1
        assert conn.scalar(select(func.count()).select_from(company_users_table)) == 1
        assert conn.scalar(select(application_requests_table.c.status)) == "approved"
        assert (
            conn.scalar(select(func.count()).select_from(outbound_mail.mail_deliveries_table)) == 1
        )


def _private_reset(engine):
    with engine.begin() as conn:
        account_id = conn.scalar(
            users_table.insert()
            .values(
                username="Test",
                email="gammal@example.test",
                password="hashed",
                personnummer="test-hash",
            )
            .returning(users_table.c.id)
        )
        job_id = outbound_mail.queue_account_mail(
            conn, "private_reset", account_id, request_key="one"
        )
    return account_id, job_id


def test_retry_rechecks_current_destination_and_builds_new_reset_link(empty_db, monkeypatch):
    monkeypatch.setenv("DISABLE_EMAILS", "false")
    account_id, job_id = _private_reset(empty_db)
    messages = []

    def send(email, link):
        messages.append((email, link))
        if len(messages) == 1:
            raise email_service.EmailDeliveryError("smtp_utskicksfel", "avvisat")
        return True

    monkeypatch.setattr(email_service, "send_password_reset_email", send)
    assert outbound_mail.dispatch_mail(job_id, _url).state == "failed"
    before_change = _selected(job_id)

    with empty_db.begin() as conn:
        conn.execute(
            update(users_table)
            .where(users_table.c.id == account_id)
            .values(email="ny@example.test")
        )
    assert _retry(job_id, before_change).state == "changed"
    assert len(messages) == 1
    after_change = _selected(job_id)
    assert after_change["attempts"] == 1
    assert _retry(job_id, after_change).state == "accepted"
    assert messages[1][0] == "ny@example.test"
    assert messages[0][1] != messages[1][1]
    with empty_db.connect() as conn:
        assert conn.scalar(select(func.count()).select_from(password_resets_table)) == 2


def test_aged_reset_cannot_reissue_a_link(empty_db, monkeypatch):
    monkeypatch.setenv("DISABLE_EMAILS", "false")
    _account_id, job_id = _private_reset(empty_db)
    with empty_db.begin() as conn:
        conn.execute(
            update(outbound_mail.mail_deliveries_table).values(
                created_at=datetime.now(timezone.utc) - timedelta(days=3)
            )
        )

    assert _selected(job_id)["retryable"] is False
    assert outbound_mail.dispatch_mail(job_id, _url).error_code == "reset_expired"
    with empty_db.connect() as conn:
        assert conn.scalar(select(func.count()).select_from(password_resets_table)) == 0


def test_concurrent_click_and_uncertain_smtp_do_not_repeat_send(empty_db, monkeypatch):
    monkeypatch.setenv("DISABLE_EMAILS", "false")
    _account_id, job_id = _private_reset(empty_db)
    sending = Event()
    release = Event()

    def send(_email, _link):
        sending.set()
        assert release.wait(5)
        raise email_service.EmailDeliveryError("smtp_osakert", "transportsvar saknas")

    monkeypatch.setattr(email_service, "send_password_reset_email", send)
    with ThreadPoolExecutor(max_workers=2) as pool:
        original = pool.submit(outbound_mail.dispatch_mail, job_id, _url)
        assert sending.wait(5)
        try:
            assert (
                pool.submit(outbound_mail.dispatch_mail, job_id, _url).result(timeout=5).state
                == "running"
            )
        finally:
            release.set()
        assert original.result(timeout=5).state == "uncertain"
    row = _selected(job_id)
    assert row["retryable"] is False
    assert _retry(job_id, row).state == "changed"
    assert row["attempts"] == 1


def test_disabled_mail_creates_neither_link_nor_accepted_outcome(empty_db, monkeypatch):
    monkeypatch.setenv("DISABLE_EMAILS", "true")
    _account_id, job_id = _private_reset(empty_db)
    assert outbound_mail.dispatch_mail(job_id, _url).state == "disabled"
    assert _selected(job_id)["status"] == "disabled"
    with empty_db.connect() as conn:
        assert conn.scalar(select(func.count()).select_from(password_resets_table)) == 0


def test_approval_mail_cannot_be_retried_after_company_link_is_removed(empty_db, monkeypatch):
    monkeypatch.setenv("DISABLE_EMAILS", "false")
    person = "test-hash"
    manager = "foretag@example.test"
    with empty_db.begin() as conn:
        conn.execute(
            users_table.insert().values(
                username="Test",
                email="test@example.test",
                password="hashed",
                personnummer=person,
            )
        )
        request_id = conn.scalar(
            organization_link_requests_table.insert()
            .values(
                orgnr_normalized="5569668337",
                user_personnummer=person,
                user_name="Test",
                user_email="test@example.test",
                status="approved",
                handled_by_supervisor_email=manager,
            )
            .returning(organization_link_requests_table.c.id)
        )
        conn.execute(
            supervisor_connections_table.insert().values(
                user_personnummer=person,
                supervisor_email=manager,
            )
        )
        job_id = outbound_mail.queue_organization_link_mail(conn, request_id, approved=True)

    calls = []

    def refuse(email, company):
        calls.append((email, company))
        raise email_service.EmailDeliveryError("smtp_mottagare_avvisad", "avvisat")

    monkeypatch.setattr(email_service, "send_organization_link_approved_email", refuse)
    assert outbound_mail.dispatch_mail(job_id, _url).state == "failed"
    row = _selected(job_id)
    assert row["retryable"] is True
    with empty_db.begin() as conn:
        conn.execute(delete(supervisor_connections_table))
    assert _retry(job_id, row).state == "changed"
    assert not _selected(job_id)["retryable"]
    assert len(calls) == 1


def test_abandoned_running_mail_is_reported_as_uncertain(empty_db):
    _account_id, job_id = _private_reset(empty_db)
    with empty_db.begin() as conn:
        conn.execute(
            update(outbound_mail.mail_deliveries_table).values(
                state="running",
                attempts=1,
                last_attempt_at=datetime.now(timezone.utc) - timedelta(hours=1),
            )
        )
    rows, total = outbound_mail.list_mail_history(failed_only=True)
    assert total == 1
    assert rows[0]["status"] == "uncertain"
    assert not rows[0]["retryable"]
    assert outbound_mail.dispatch_mail(job_id, _url).state == "uncertain"


@pytest.mark.parametrize(
    ("during_send", "code"),
    [
        (False, "smtp_anslutningsfel"),
        (True, "smtp_osakert"),
    ],
)
def test_smtp_transport_disconnect_depends_on_delivery_phase(monkeypatch, during_send, code):
    class Transport:
        def ehlo(self):
            pass

        def login(self, _user, _password):
            if not during_send:
                raise SMTPServerDisconnected("anslutningen bröts före sändning")

        def send_message(self, _message, **_kwargs):
            raise SMTPServerDisconnected("anslutningen bröts under sändning")

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

    monkeypatch.setattr(email_service, "open_smtp_connection", lambda *_args: Transport())
    settings = email_service.SMTPSettings(
        "smtp.example.test", 465, "me", "test", 10, "me@example.test"
    )

    with pytest.raises(email_service.EmailDeliveryError) as error:
        email_service.send_email_message(EmailMessage(), "to@example.test", settings)
    assert error.value.code == code
    assert error.value.retryable is not during_send


def test_smtp_log_omits_subject_and_recipient(monkeypatch):
    mailbox = "privat@example.test"
    subject = "Uppgift från ansökan"
    messages = []
    settings = email_service.SMTPSettings(
        "smtp.example.test", 465, "me", "test", 10, "me@example.test"
    )
    monkeypatch.setenv("DISABLE_EMAILS", "false")
    monkeypatch.setattr(email_service, "load_smtp_settings", lambda: settings)
    monkeypatch.setattr(email_service, "send_email_message", lambda *_args: None)
    monkeypatch.setattr(
        email_service.logger, "info", lambda text, *args: messages.append(text % args)
    )

    assert email_service.send_email(mailbox, subject, "Innehåll") is True
    log = " ".join(messages)
    assert "accepterad av SMTP" in log
    assert mailbox not in log
    assert subject not in log


# Copyright (c) Liam Suorsa and Mika Suorsa
