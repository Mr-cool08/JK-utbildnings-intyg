from datetime import date, datetime, timedelta, timezone

import pytest
from sqlalchemy import delete, select, update

from functions import company_users_table, supervisor_connections_table, user_pdfs_table
from functions import users_table
from functions.reminder_tracking import claim_deliveries, reminder_deliveries_table
from functions.reminder_tracking import latest_expiry_reminder_run, reminder_runs_table, start_expiry_reminder_run
from scripts import send_expiry_reminders as reminders


TODAY = date(2026, 12, 8)
NOW = datetime(2026, 12, 8, 8, tzinfo=timezone.utc)
KEY = b"test-only-reminder-confirmation-key"


@pytest.fixture
def configured_reminders(monkeypatch):
    monkeypatch.setenv("CERTIFICATE_EXPIRY_REMINDERS_ENABLED", "true")
    monkeypatch.setenv("CERTIFICATE_EXPIRY_REMINDER_MONTHS", "6")
    monkeypatch.setenv("CERTIFICATE_EXPIRY_REMINDER_DUPLICATE_GUARD_MINUTES", "60")
    monkeypatch.setenv("DISABLE_EMAILS", "false")
    monkeypatch.delenv("ADMIN_EMAIL", raising=False)
    calls = []

    def private(email, *_args, **_kwargs):
        calls.append(("private", email))

    def supervisor(email, *_args, **_kwargs):
        calls.append(("supervisor", email))

    monkeypatch.setattr(reminders.email_service, "send_certificate_expiry_summary_email", private)
    monkeypatch.setattr(reminders.email_service, "send_supervisor_expiry_summary_email", supervisor)
    return calls


def _insert_certificate(db, *, suffix=1, with_company=False):
    with db.begin() as conn:
        owner = f"owner-{suffix}"
        conn.execute(users_table.insert().values(
            username="Testperson", email=f"person{suffix}@example.com",
            password="test", personnummer=owner,
        ))
        pdf_id = conn.execute(user_pdfs_table.insert().values(
            personnummer=owner, filename="Provintyg.pdf", content=b"test",
            expires_on=date(2027, 2, 1),
        ).returning(user_pdfs_table.c.id)).scalar_one()
        if with_company:
            conn.execute(company_users_table.insert().values(
                role="foretagskonto", email="foretag@example.com", name="Testbolaget",
            ))
            conn.execute(supervisor_connections_table.insert().values(
                supervisor_email="foretag@example.com", user_personnummer=owner,
            ))
    return pdf_id


def _preview():
    return reminders.preview_expiry_reminder_job(confirmation_key=KEY, today=TODAY, now=NOW)


def _schedule():
    return reminders.run_expiry_reminder_job(today=TODAY, now=NOW)


def _confirm(confirmation):
    return reminders.run_expiry_reminder_job(
        today=TODAY, now=NOW, confirmation_key=KEY,
        expected_confirmation=confirmation, actor_id=7,
    )


def _certificate_month(db, pdf_id):
    with db.connect() as conn:
        return conn.execute(select(user_pdfs_table.c.last_expiry_reminder_month).where(
            user_pdfs_table.c.id == pdf_id,
        )).scalar_one()


def test_preview_is_read_only_and_manual_execution_shares_the_period_guard(
    empty_db, configured_reminders,
):
    pdf_id = _insert_certificate(empty_db, with_company=True)
    preview = _preview()

    assert preview.confirmation
    assert preview.candidate_certificates == 1
    assert preview.total_recipients == 2
    assert {row.certificates[0].id for row in preview.recipients} == {pdf_id}
    assert {row.masked_email for row in preview.recipients} == {"p***@example.com", "f***@example.com"}
    assert not configured_reminders
    assert _certificate_month(empty_db, pdf_id) is None
    with empty_db.connect() as conn:
        assert conn.execute(select(reminder_runs_table)).first() is None
        assert conn.execute(select(reminder_deliveries_table)).first() is None

    result = _confirm(preview.confirmation)
    assert result.sent_private_emails == result.sent_supervisor_emails == 1
    assert _certificate_month(empty_db, pdf_id) == "2026-12"
    latest = latest_expiry_reminder_run()
    assert latest["source"] == "manual"
    assert latest["actor_id"] == 7
    assert latest["status"] == "complete"
    assert latest["result"]["updated_certificates"] == 1

    with pytest.raises(reminders.ReminderSelectionChanged):
        _confirm(preview.confirmation)
    result = _schedule()
    assert result.skipped_current_month == 1
    assert len(configured_reminders) == 2


def test_confirmation_rejects_changed_current_email_without_sending(
    empty_db, configured_reminders,
):
    _insert_certificate(empty_db)
    preview = _preview()
    with empty_db.begin() as conn:
        conn.execute(update(users_table).values(email="person-andrad@example.com"))

    with pytest.raises(reminders.ReminderSelectionChanged):
        _confirm(preview.confirmation)

    assert not configured_reminders
    assert latest_expiry_reminder_run() is None
    new_preview = _preview()
    # The masked addresses match; the confirmation still detects the full change.
    assert new_preview.recipients[0].masked_email == preview.recipients[0].masked_email
    assert new_preview.confirmation != preview.confirmation
    _confirm(new_preview.confirmation)
    assert configured_reminders == [("private", "person-andrad@example.com")]


def test_known_smtp_failure_retries_only_the_unsent_recipient(
    empty_db, configured_reminders, monkeypatch,
):
    pdf_id = _insert_certificate(empty_db, with_company=True)
    successful_company_send = reminders.email_service.send_supervisor_expiry_summary_email

    def failed(*_args, **_kwargs):
        raise reminders.email_service.EmailDeliveryError(
            "smtp_mottagare_avvisad", "hemlig SMTP-detalj", retryable=True,
        )

    monkeypatch.setattr(reminders.email_service, "send_supervisor_expiry_summary_email", failed)
    failed_result = _schedule()
    assert failed_result.failed_emails == 1
    assert failed_result.error_codes == ("smtp_mottagare_avvisad",)
    assert _certificate_month(empty_db, pdf_id) is None
    first_run = latest_expiry_reminder_run()
    assert first_run["result"]["error_codes"] == ["smtp_mottagare_avvisad"]
    assert "hemlig SMTP-detalj" not in str(first_run["result"])

    monkeypatch.setattr(
        reminders.email_service, "send_supervisor_expiry_summary_email", successful_company_send,
    )
    selection = _preview()
    statuses = {row.recipient_type: row.status for row in selection.recipients}
    assert statuses == {"private": "accepted", "supervisor": "ready"}
    result = _confirm(selection.confirmation)
    assert result.sent_private_emails == 0
    assert result.sent_supervisor_emails == 1
    assert _certificate_month(empty_db, pdf_id) == "2026-12"
    assert configured_reminders == [
        ("private", "person1@example.com"), ("supervisor", "foretag@example.com"),
    ]


def test_uncertain_smtp_outcome_and_concurrent_claim_do_not_resend(
    empty_db, configured_reminders, monkeypatch,
):
    pdf_id = _insert_certificate(empty_db)
    concurrent_runs = []

    def uncertain(email, *_args, **_kwargs):
        configured_reminders.append(("private", email))
        concurrent_runs.append(_schedule())
        raise reminders.email_service.EmailDeliveryError("smtp_osakert", "tappad anslutning")

    monkeypatch.setattr(reminders.email_service, "send_certificate_expiry_summary_email", uncertain)
    assert _schedule().uncertain_emails == 1
    assert _schedule().uncertain_emails == 1
    assert _certificate_month(empty_db, pdf_id) is None
    assert _preview().confirmation is None
    assert _preview().recipients[0].status == "uncertain"
    assert configured_reminders == [("private", "person1@example.com")]
    assert len(concurrent_runs) == 1
    assert concurrent_runs[0].sent_private_emails == 0
    assert concurrent_runs[0].uncertain_emails == 1


def test_same_confirmation_cannot_repeat_a_definite_failure(empty_db, configured_reminders, monkeypatch):
    _insert_certificate(empty_db)

    def failed(email, *_args, **_kwargs):
        configured_reminders.append(("private", email))
        raise reminders.email_service.EmailDeliveryError("smtp_anslutningsfel", "tillfälligt fel")

    monkeypatch.setattr(reminders.email_service, "send_certificate_expiry_summary_email", failed)
    first = _preview().confirmation
    assert _confirm(first).failed_emails == 1
    with pytest.raises(reminders.ReminderSelectionChanged):
        _confirm(first)
    assert len(configured_reminders) == 1

    assert _confirm(_preview().confirmation).failed_emails == 1
    assert _confirm(_preview().confirmation).failed_emails == 1
    final = _preview()
    assert final.confirmation is None
    assert final.recipients[0].status == "exhausted"
    assert _schedule().exhausted_recipients == 1
    assert len(configured_reminders) == 3


def test_company_access_is_rechecked_before_its_email(empty_db, configured_reminders, monkeypatch):
    _insert_certificate(empty_db, with_company=True)
    private = reminders.email_service.send_certificate_expiry_summary_email

    def send_private(*args, **kwargs):
        private(*args, **kwargs)
        with empty_db.begin() as conn:
            conn.execute(delete(supervisor_connections_table))

    monkeypatch.setattr(reminders.email_service, "send_certificate_expiry_summary_email", send_private)
    result = _confirm(_preview().confirmation)
    assert result.skipped_changed == 1
    assert result.sent_supervisor_emails == 0
    assert configured_reminders == [("private", "person1@example.com")]


def test_manual_limit_preserves_scheduled_selection(empty_db, configured_reminders):
    for suffix in range(reminders.MAX_MANUAL_RECIPIENTS + 1):
        _insert_certificate(empty_db, suffix=suffix)
    preview = _preview()
    assert preview.confirmation is None
    assert "för stort" in preview.manual_block_reason
    assert not configured_reminders
    assert _schedule().sent_private_emails == reminders.MAX_MANUAL_RECIPIENTS + 1


def test_suppressed_smtp_does_not_consume_a_recipient_attempt(
    empty_db, configured_reminders, monkeypatch,
):
    pdf_id = _insert_certificate(empty_db)
    monkeypatch.setenv("DISABLE_EMAILS", "true")
    monkeypatch.setattr(
        reminders.email_service, "send_certificate_expiry_summary_email",
        lambda *_args, **_kwargs: False,
    )
    assert _preview().confirmation is None
    assert _schedule().suppressed_emails == 1
    assert _certificate_month(empty_db, pdf_id) is None
    with empty_db.connect() as conn:
        assert conn.execute(select(reminder_deliveries_table.c.attempts)).scalar_one() == 0


def test_recurring_reminder_still_runs_after_the_guard_window(empty_db, configured_reminders):
    pdf_id = _insert_certificate(empty_db)
    midnight = datetime(2027, 1, 1, tzinfo=timezone.utc)
    previous = midnight - timedelta(minutes=10)
    assert reminders.run_expiry_reminder_job(
        today=previous.date(), now=previous,
    ).sent_private_emails == 1
    assert reminders.run_expiry_reminder_job(
        today=midnight.date(), now=midnight,
    ).skipped_duplicate_guard == 1
    assert reminders.run_expiry_reminder_job(
        today=midnight.date(), now=midnight + timedelta(hours=2),
    ).sent_private_emails == 1
    assert _certificate_month(empty_db, pdf_id) == "2027-01"
    assert len(configured_reminders) == 2


def test_stale_claim_across_month_boundary_checks_previous_reservation(empty_db):
    pdf_id = _insert_certificate(empty_db)
    jan = datetime(2027, 1, 1, tzinfo=timezone.utc)
    dec = jan - timedelta(minutes=5)
    first = start_expiry_reminder_run(dec, manual=False, actor_id=None)
    second = start_expiry_reminder_run(jan, manual=True, actor_id=7)

    assert claim_deliveries(
        "2026-12", {pdf_id: 0}, "private", 1, first, dec,
        guard_since=dec - timedelta(hours=1),
    )
    assert not claim_deliveries(
        "2027-01", {pdf_id: 0}, "private", 1, second, jan,
        guard_since=jan - timedelta(hours=1),
    )
    with empty_db.connect() as conn:
        assert conn.execute(select(reminder_deliveries_table.c.period)).scalar_one() == "2026-12"


def test_invalid_scheduled_configuration_is_recorded(empty_db, configured_reminders, monkeypatch):
    monkeypatch.setenv("CERTIFICATE_EXPIRY_REMINDER_MONTHS", "x")
    with pytest.raises(reminders.ReminderConfigurationError):
        _schedule()

    run = latest_expiry_reminder_run()
    assert run["status"] == "failed"
    assert run["result"]["error_codes"] == ["ogiltig_konfiguration"]
    assert not configured_reminders


# Copyright (c) Liam Suorsa and Mika Suorsa
