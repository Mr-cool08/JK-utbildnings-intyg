from conftest import bind_test_admin_session
from concurrent.futures import ThreadPoolExecutor
from datetime import date, timedelta
from threading import Event

import pytest
from sqlalchemy import select

import app
import functions
from course_categories import COURSE_CATEGORIES
from functions.database import (
    admin_audit_log_table,
    expiry_reminder_deliveries_table,
    user_pdfs_table,
)
from functions.expiry_reminder_management import get_reminder_override, last_reminder_run
from functions.security import CSRF_SESSION_KEY
from scripts import send_expiry_reminders


def _client():
    client = app.app.test_client()
    client.environ_base["HTTP_X_CSRF_TOKEN"] = "test-reminder-csrf-token"
    with client.session_transaction() as session:
        bind_test_admin_session(session, "Påminnelsetest")
        session[CSRF_SESSION_KEY] = "test-reminder-csrf-token"
    return client


def _certificate(personnummer, email, filename, days=14):
    owner = functions.hash_value(functions.normalize_personnummer(personnummer))
    with functions.get_engine().begin() as conn:
        conn.execute(
            functions.users_table.insert().values(
                username="Syntetisk mottagare",
                email=email,
                personnummer=owner,
                password=functions.hash_password("Bara testlösenord 1"),
            )
        )
    pdf_id = functions.store_pdf_blob(
        owner,
        filename,
        b"%PDF-1.4 test",
        [COURSE_CATEGORIES[0][0]],
        expires_on=date.today() + timedelta(days=days),
    )
    return pdf_id, owner


@pytest.fixture
def fake_reminder_delivery(monkeypatch):
    emails = []
    monkeypatch.setenv("CERTIFICATE_EXPIRY_REMINDERS_ENABLED", "true")
    monkeypatch.setenv("DISABLE_EMAILS", "false")
    monkeypatch.setattr(send_expiry_reminders, "_send_admin_issue_report", lambda *_a, **_kw: None)
    monkeypatch.setattr(
        send_expiry_reminders.email_service,
        "send_certificate_expiry_summary_email",
        lambda address, *_args, **_kwargs: emails.append(address),
    )
    return emails


def test_admin_reminder_respects_target_confirmation_and_month_guard(
    empty_db, fake_reminder_delivery
):
    current, _ = _certificate("19900101-0001", "target@example.invalid", "Valt intyg.pdf")
    other, _ = _certificate("19900101-0002", "other@example.invalid", "Annat intyg.pdf")
    with _client() as client:
        initial = client.get("/admin/paminnelser")
        assert initial.status_code == 200
        assert b"Valt intyg.pdf" in initial.data
        assert b"Annat intyg.pdf" in initial.data
        target = f"/admin/paminnelser/{current}/skicka"
        unconfirmed = client.post(target, follow_redirects=True)
        assert "Bekräfta att påminnelsen ska skickas." in unconfirmed.get_data(as_text=True)
        assert fake_reminder_delivery == []
        first = client.post(target, data={"bekrafta": "ja"}, follow_redirects=True)
        assert "godkänts av e-postservern" in first.get_data(as_text=True)
        repeated = client.post(target, data={"bekrafta": "ja"}, follow_redirects=True)
        assert "redan en aktuell påminnelse" in repeated.get_data(as_text=True)
    assert fake_reminder_delivery == ["target@example.invalid"]
    assert last_reminder_run().pdf_id == current
    with empty_db.connect() as conn:
        rows = conn.execute(select(user_pdfs_table).order_by(user_pdfs_table.c.id)).all()
        assert rows[0].last_expiry_reminder_month == date.today().strftime("%Y-%m")
        assert rows[1].id == other and rows[1].last_expiry_reminder_month is None
        assert all("@" not in item.details for item in conn.execute(select(admin_audit_log_table)))


def test_reminder_settings_pause_worker_and_validation_is_audited(empty_db, fake_reminder_delivery):
    _certificate("19900101-0001", "paused@example.invalid", "Pausat intyg.pdf")
    with _client() as client:
        client.post("/admin/paminnelser/installningar", data={"manader": "0", "pausad": "ja"})
        assert get_reminder_override() is None
        client.post("/admin/paminnelser/installningar", data={"manader": "2", "pausad": "ja"})
        page = client.get("/admin/paminnelser")
        assert "Repetitionspåminnelser är pausade." in page.get_data(as_text=True)
    settings = get_reminder_override()
    assert settings is not None and settings.paused and settings.months == 2
    assert send_expiry_reminders.run_expiry_reminder_job().paused
    assert fake_reminder_delivery == []
    with empty_db.connect() as conn:
        assert (
            conn.execute(select(admin_audit_log_table.c.action)).scalar_one()
            == "ändrade repetitionspåminnelser"
        )


def test_retry_sends_only_to_recipients_unaccepted_by_smtp(
    empty_db, fake_reminder_delivery, monkeypatch
):
    pdf_id, owner = _certificate("19900101-0001", "target@example.invalid", "Valt intyg.pdf")
    company_email = "company@example.invalid"
    with empty_db.begin() as conn:
        company = conn.execute(
            functions.companies_table.insert().values(name="Syntetiskt AB", orgnr="5560000028")
        )
        conn.execute(
            functions.company_users_table.insert().values(
                company_id=company.inserted_primary_key[0],
                role="foretagskonto",
                name="Kontakt",
                email=company_email,
            )
        )
        conn.execute(
            functions.supervisor_connections_table.insert().values(
                supervisor_email=company_email,
                user_personnummer=owner,
            )
        )

    supervisor_calls = []

    def supervisor_attempt(address, *_args, **_kwargs):
        supervisor_calls.append(address)
        if len(supervisor_calls) == 1:
            raise RuntimeError("Syntetiskt SMTP-fel")

    monkeypatch.setattr(
        send_expiry_reminders.email_service,
        "send_supervisor_expiry_summary_email",
        supervisor_attempt,
    )
    first = send_expiry_reminders.run_expiry_reminder_job(certificate_id=pdf_id)
    assert first.sent_private_emails == 1 and first.failed_emails == 1
    assert first.updated_certificates == 0
    second = send_expiry_reminders.run_expiry_reminder_job(certificate_id=pdf_id)
    assert second.sent_private_emails == 0 and second.sent_supervisor_emails == 1
    assert second.updated_certificates == 1
    assert fake_reminder_delivery == ["target@example.invalid"]
    assert supervisor_calls == [company_email, company_email]
    with empty_db.connect() as conn:
        assert len(conn.execute(select(expiry_reminder_deliveries_table)).all()) == 2


def test_reminders_skip_blocked_recipients_with_legacy_links(
    empty_db, fake_reminder_delivery, monkeypatch
):
    pdf_id, owner = _certificate("19900101-0001", "target@example.invalid", "Valt intyg.pdf")
    company_email = "blocked@example.invalid"
    company_hash = functions.hash_value(company_email)
    with empty_db.begin() as conn:
        company = conn.execute(
            functions.companies_table.insert().values(name="Syntetiskt AB", orgnr="5560000028")
        )
        conn.execute(
            functions.company_users_table.insert().values(
                company_id=company.inserted_primary_key[0],
                role="foretagskonto",
                name="Kontakt",
                email=company_email,
            )
        )
        conn.execute(
            functions.supervisors_table.insert().values(
                name="Spärrat konto",
                email=company_hash,
                password=functions.hash_password("Bara testlösenord 2"),
                blocked=True,
            )
        )
        conn.execute(
            functions.supervisor_connections_table.insert().values(
                supervisor_email=company_hash,
                user_personnummer=owner,
            )
        )
    supervisor_calls = []
    monkeypatch.setattr(
        send_expiry_reminders.email_service,
        "send_supervisor_expiry_summary_email",
        lambda address, *_args, **_kwargs: supervisor_calls.append(address),
    )
    result = send_expiry_reminders.run_expiry_reminder_job(certificate_id=pdf_id)
    assert result.updated_certificates == 1
    assert fake_reminder_delivery == ["target@example.invalid"]
    assert supervisor_calls == []


def test_scheduled_and_manual_reminders_share_a_postgres_job_lock(
    postgres_admin_db, monkeypatch, fake_reminder_delivery
):
    pdf_id, _ = _certificate("19900101-0001", "target@example.invalid", "Valt intyg.pdf")
    in_smtp, release_smtp = Event(), Event()

    def pause_mail(address, *_args, **_kwargs):
        fake_reminder_delivery.append(address)
        in_smtp.set()
        assert release_smtp.wait(timeout=10)

    monkeypatch.setattr(
        send_expiry_reminders.email_service, "send_certificate_expiry_summary_email", pause_mail
    )
    with ThreadPoolExecutor(max_workers=1) as workers:
        scheduled = workers.submit(send_expiry_reminders.run_expiry_reminder_job)
        try:
            assert in_smtp.wait(timeout=10)
            manual = send_expiry_reminders.run_expiry_reminder_job(certificate_id=pdf_id)
            assert manual.busy
            with _client() as client:
                delete = client.post(
                    f"/admin/intyg/{pdf_id}", data={"atgard": "radera", "bekrafta": "ja"}
                )
            assert delete.status_code == 409
        finally:
            release_smtp.set()
        assert scheduled.result(timeout=10).updated_certificates == 1
    assert fake_reminder_delivery == ["target@example.invalid"]


# Copyright (c) Liam Suorsa and Mika Suorsa
