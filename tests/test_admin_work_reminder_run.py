import re
from datetime import date, datetime, timedelta, timezone
from functools import partial
from pathlib import Path

import pytest
from sqlalchemy import MetaData, Table, delete, event, inspect, select, update
from sqlalchemy.exc import OperationalError

from admin_test_helpers import FormInputs, sign_in_admin
from app import app
from functions import companies_table, company_users_table, supervisor_connections_table
from functions import user_pdfs_table, users_table
from functions.admin_workspace import communications
from functions.database import (
    admin_audit_log_table,
    company_reminder_preferences_table,
    company_reminder_recipients_table,
    pending_supervisors_table,
    pending_users_table,
    supervisors_table,
    user_reminder_preferences_table,
)
from functions.hashing import hash_value
from functions.reminder_tracking import claim_deliveries, reminder_deliveries_table
from functions.reminder_tracking import latest_expiry_reminder_run, reminder_runs_table, start_expiry_reminder_run
from functions.supervisors import get_supervisor_login_details_for_orgnr, supervisor_has_access
from scripts import send_expiry_reminders as reminders
from services.account_reminders import merge_primary_address


TODAY = date(2026, 12, 8)
NOW = datetime(2026, 12, 8, 8, tzinfo=timezone.utc)
KEY = b"test-only-reminder-confirmation-key"


@pytest.fixture
def reminder_environment(monkeypatch):
    monkeypatch.setenv("CERTIFICATE_EXPIRY_REMINDERS_ENABLED", "true")
    monkeypatch.setenv("CERTIFICATE_EXPIRY_REMINDER_MONTHS", "6")
    monkeypatch.setenv("CERTIFICATE_EXPIRY_REMINDER_DUPLICATE_GUARD_MINUTES", "60")
    monkeypatch.setenv("DISABLE_EMAILS", "false")
    monkeypatch.delenv("ADMIN_EMAIL", raising=False)


@pytest.fixture
def configured_reminders(monkeypatch, reminder_environment):
    calls = []

    def private(email, *_args, delivery_guard, **_kwargs):
        with delivery_guard:
            calls.append(("private", email))

    def notice(email):
        calls.append(("supervisor", email))

    def supervisor(email, *_args, delivery_guard, **_kwargs):
        with delivery_guard:
            notice(email)

    monkeypatch.setattr(reminders.email_service, "send_certificate_expiry_summary_email", private)
    monkeypatch.setattr(reminders.email_service, "send_supervisor_expiry_notice", notice)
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


def test_confirmation_rejects_new_company_owner_with_same_name_and_email(
    empty_db, configured_reminders,
):
    _insert_certificate(empty_db, with_company=True)
    with empty_db.begin() as conn:
        conn.execute(companies_table.insert(), [
            {"id": 1, "name": "Testbolaget", "orgnr": "5569668337"},
            {"id": 2, "name": "Testbolaget", "orgnr": "5560160680"},
        ])
        conn.execute(update(company_users_table).values(company_id=1))
    preview = _preview()
    assert preview.confirmation and preview.total_recipients == 2
    with empty_db.begin() as conn:
        conn.execute(update(company_users_table).values(company_id=2))

    with pytest.raises(reminders.ReminderSelectionChanged):
        _confirm(preview.confirmation)

    assert not configured_reminders
    assert latest_expiry_reminder_run() is None
    current = _preview()
    assert current.recipients == preview.recipients
    assert current.confirmation and current.confirmation != preview.confirmation


def test_known_smtp_failure_retries_only_the_unsent_recipient(
    empty_db, configured_reminders, monkeypatch,
):
    pdf_id = _insert_certificate(empty_db, with_company=True)
    successful_company_send = reminders.email_service.send_supervisor_expiry_notice

    def failed(*_args, **_kwargs):
        raise reminders.email_service.EmailDeliveryError(
            "smtp_mottagare_avvisad", "hemlig SMTP-detalj", retryable=True,
        )

    monkeypatch.setattr(reminders.email_service, "send_supervisor_expiry_notice", failed)
    failed_result = _schedule()
    assert failed_result.failed_emails == 1
    assert failed_result.error_codes == ("smtp_mottagare_avvisad",)
    assert _certificate_month(empty_db, pdf_id) is None
    first_run = latest_expiry_reminder_run()
    assert first_run["result"]["error_codes"] == ["smtp_mottagare_avvisad"]
    assert "hemlig SMTP-detalj" not in str(first_run["result"])

    monkeypatch.setattr(
        reminders.email_service, "send_supervisor_expiry_notice", successful_company_send,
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


def test_private_reminder_holds_account_and_certificate_until_handoff(
    admin_postgres, reminder_environment, monkeypatch,
):
    _insert_certificate(admin_postgres)
    lock_queries = [
        select(table.c.id).with_for_update(nowait=True) for table in (users_table, user_pdfs_table)
    ]

    def deliver(_email, _subject, _body, *, delivery_guard):
        with delivery_guard:
            for query in lock_queries:
                with pytest.raises(OperationalError) as conflict, admin_postgres.begin() as editor:
                    editor.execute(query)
                error = conflict.value.orig
                assert getattr(error, "sqlstate", getattr(error, "pgcode", None)) == "55P03"
        return True

    monkeypatch.setattr(reminders.email_service, "send_email", deliver)
    assert _confirm(_preview().confirmation).sent_private_emails == 1
    with admin_postgres.begin() as editor:
        for query in lock_queries:
            assert editor.scalar(query) is not None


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


def _insert_portal_login(conn, company_id, reference, *, pending=False):
    conn.execute(company_users_table.insert().values(
        company_id=company_id, role="foretagskonto", email=reference, name="Testbolaget",
    ))
    table = pending_supervisors_table if pending else supervisors_table
    fields = {} if pending else {"password": "test"}
    conn.execute(table.insert().values(email=reference, name="Testkontakt", **fields))


def test_preview_batches_direct_portal_links_without_granting_pending_access(
    empty_db, configured_reminders,
):
    pdf_id = _insert_certificate(empty_db)
    person = hash_value("9001011234")
    with empty_db.begin() as conn:
        conn.execute(update(users_table).values(personnummer=person))
        conn.execute(update(user_pdfs_table).values(personnummer=person))

    def add_company(orgnr):
        email = f"foretag{orgnr}@example.com"
        with empty_db.begin() as conn:
            company_id = conn.scalar(companies_table.insert().values(
                name="Testbolaget", orgnr=orgnr,
            ).returning(companies_table.c.id))
            _insert_portal_login(conn, company_id, email)
            conn.execute(supervisor_connections_table.insert().values(
                supervisor_email=email, user_personnummer=person,
            ))

    def measure():
        statements = []

        def capture(_conn, _cursor, statement, *_args):
            statements.append(statement)

        event.listen(empty_db, "before_cursor_execute", capture)
        try:
            preview = _preview()
        finally:
            event.remove(empty_db, "before_cursor_execute", capture)
        return len(statements), [
            item.id for row in preview.recipients if row.recipient_type == "supervisor"
            for item in row.certificates
        ]

    add_company("5569668337")
    count, certificates = measure()
    assert certificates == [pdf_id]
    add_company("5560160680")
    add_company("5560125790")
    assert measure() == (count, [pdf_id] * 3)
    with empty_db.begin() as conn:
        conn.execute(pending_users_table.insert().values(
            username="Annan person", email="annan@example.com", personnummer=person,
        ))
    assert measure()[1] == []
    assert not configured_reminders


@pytest.mark.parametrize("manual", [False, True], ids=["scheduled", "manual"])
@pytest.mark.parametrize("db_fixture", ["empty_db", "admin_postgres"])
def test_company_reminders_disclose_no_details_if_access_changes_at_delivery(
    request, db_fixture, reminder_environment, monkeypatch, manual,
):
    db = request.getfixturevalue(db_fixture)
    pdf_id = _insert_certificate(db)
    person = hash_value("9001011234")
    revoked = "a@example.com"
    retained = "b@example.com"
    with db.begin() as conn:
        conn.execute(update(users_table).values(personnummer=person))
        conn.execute(update(user_pdfs_table).values(personnummer=person))
        for email, orgnr in [(revoked, "5569668337"), (retained, "5560160680")]:
            company_id = conn.scalar(companies_table.insert().values(
                name="Testbolaget", orgnr=orgnr,
            ).returning(companies_table.c.id))
            _insert_portal_login(conn, company_id, email)
            conn.execute(supervisor_connections_table.insert().values(
                supervisor_email=email, user_personnummer=person,
            ))

    messages = {}

    def capture(email, subject, body, *, delivery_guard):
        # Återkalla en koppling efter sista kontrollen när mejlet lämnas till transporten.
        if email == revoked:
            with db.begin() as conn:
                conn.execute(delete(supervisor_connections_table).where(
                    supervisor_connections_table.c.supervisor_email == revoked,
                ))
        with delivery_guard:
            messages[email] = subject, body
        return True

    monkeypatch.setattr(reminders.email_service, "send_email", capture)
    result = _confirm(_preview().confirmation) if manual else _schedule()
    assert result.sent_private_emails == 1
    assert result.sent_supervisor_emails == 1
    assert result.skipped_changed == 1
    assert _certificate_month(db, pdf_id) is None
    assert not supervisor_has_access(revoked, person, "5569668337")
    assert supervisor_has_access(retained, person, "5560160680")
    assert "Provintyg.pdf" in messages["person1@example.com"][1]
    assert revoked not in messages
    subject, body = messages[retained]
    assert subject == "Påminnelse om att kontrollera intyg"
    assert re.findall(r"href='([^']+)'", body) == [
        reminders.email_service.build_app_url("/foretagskonto"),
    ]
    for detail in ("Testbolaget", "Testperson", "Provintyg.pdf", "2027-02-01"):
        assert detail in body
    for detail in ("Testkontakt", person, "@example.com", "5569668337", "5560160680"):
        assert detail not in body


def _linked_account(db, *, private=True, main=True, private_months=None, company_months=None):
    pdf_id = _insert_certificate(db)
    owner = hash_value("9001011234")
    email = "foretag@example.com"
    with db.begin() as conn:
        person_id = conn.scalar(
            update(users_table).values(personnummer=owner).returning(users_table.c.id)
        )
        conn.execute(update(user_pdfs_table).values(personnummer=owner))
        company_id = conn.scalar(companies_table.insert().values(
            name="Testbolaget", orgnr="5569668337",
        ).returning(companies_table.c.id))
        _insert_portal_login(conn, company_id, email)
        conn.execute(supervisor_connections_table.insert().values(
            supervisor_email=hash_value(email), user_personnummer=owner,
        ))
        conn.execute(user_reminder_preferences_table.insert().values(
            user_id=person_id, enabled=private, months=private_months,
        ))
        conn.execute(company_reminder_preferences_table.insert().values(
            company_id=company_id, enabled=main, months=company_months,
        ))
    return pdf_id, company_id


@pytest.mark.parametrize("months", [1, None])
@pytest.mark.parametrize("today,boundary", [
    (date(2027, 1, 1), date(2027, 2, 1)),
    (date(2027, 1, 31), date(2027, 2, 28)),
    (date(2028, 1, 31), date(2028, 2, 29)),
])
def test_inclusive_calendar_month_for_both_roles(
    empty_db, configured_reminders, monkeypatch, today, boundary, months,
):
    if months is None:
        monkeypatch.setenv("CERTIFICATE_EXPIRY_REMINDER_MONTHS", "1")
    pdf_id, _ = _linked_account(empty_db, private_months=months, company_months=months)
    with empty_db.begin() as conn:
        conn.execute(update(user_pdfs_table).values(expires_on=boundary))
        conn.execute(user_pdfs_table.insert(), [
            {
                "personnummer": hash_value("9001011234"), "filename": str(day), "content": b"test",
                "expires_on": day,
            }
            for day in (today - timedelta(days=1), today, boundary + timedelta(days=1))
        ])
    now = datetime.combine(today, NOW.timetz())
    preview = reminders.preview_expiry_reminder_job(confirmation_key=KEY, today=today, now=now)
    assert preview.candidate_certificates == 2
    assert preview.total_recipients == 2
    for recipient in preview.recipients:
        assert [item.expires_on for item in recipient.certificates] == [
            today.isoformat(), boundary.isoformat(),
        ]
        assert recipient.certificates[1].id == pdf_id
    result = reminders.run_expiry_reminder_job(
        today=today, now=now, confirmation_key=KEY, expected_confirmation=preview.confirmation,
    )
    assert result.updated_certificates == 2
    assert result.sent_private_emails == result.sent_supervisor_emails == 1


def test_company_can_receive_earlier_than_person_and_other_company(
    empty_db, configured_reminders, monkeypatch,
):
    pdf_id, _ = _linked_account(empty_db, private_months=1, company_months=24)
    with empty_db.begin() as conn:
        conn.execute(update(user_pdfs_table).values(expires_on=date(2028, 12, 8)))
        other = conn.scalar(companies_table.insert().values(
            name="Annat bolag", orgnr="5560160680",
        ).returning(companies_table.c.id))
        _insert_portal_login(conn, other, "annat@example.com")
        conn.execute(supervisor_connections_table.insert().values(
            supervisor_email="annat@example.com", user_personnummer=hash_value("9001011234"),
        ))
    preview = _preview()
    assert preview.candidate_certificates == preview.total_recipients == 1
    diagnostic = reminders.diagnose_expiry_reminder_certificate(pdf_id, today=TODAY, now=NOW)
    assert diagnostic.recipients == preview.recipients
    assert _schedule().sent_supervisor_emails == 1
    assert configured_reminders == [("supervisor", "foretag@example.com")]

    monkeypatch.setenv("CERTIFICATE_EXPIRY_REMINDER_MONTHS", "30")
    with empty_db.begin() as conn:
        conn.execute(update(user_pdfs_table).values(expires_on=date(2029, 3, 8)))
    result = reminders.run_expiry_reminder_job(today=date(2027, 1, 8), now=NOW + timedelta(days=31))
    assert result.sent_supervisor_emails == 1
    assert configured_reminders[-1] == ("supervisor", "annat@example.com")


@pytest.mark.parametrize("db_fixture", ["empty_db", "admin_postgres"])
def test_pausable_recipients_get_same_details_as_primary_at_handoff(
    request, db_fixture, reminder_environment, monkeypatch,
):
    db = request.getfixturevalue(db_fixture)
    _, company_id = _linked_account(db, private=False)
    extra = company_reminder_recipients_table
    with db.begin() as conn:
        conn.execute(extra.insert(), [
            {"company_id": company_id, "email": email, "status": "active"}
            for email in ("hr@example.com", "chef@example.com")
        ])
    messages = {}

    def capture(email, subject, body, *, delivery_guard):
        if email == "chef@example.com":
            with db.begin() as conn:
                conn.execute(update(extra).where(extra.c.email == email).values(status="paused"))
        with delivery_guard:
            messages[email] = body
        return True

    monkeypatch.setattr(reminders.email_service, "send_email", capture)
    result = _schedule()
    assert result.sent_supervisor_emails == 2
    assert result.skipped_changed == 1
    assert set(messages) == {"foretag@example.com", "hr@example.com"}
    assert messages["hr@example.com"] == messages["foretag@example.com"]
    assert "Testperson" in messages["hr@example.com"]
    assert "Provintyg.pdf" in messages["hr@example.com"]
    assert "2027-02-01" in messages["hr@example.com"]


def test_extra_without_portal_cannot_fall_back_to_a_neutral_notice(
    empty_db, configured_reminders, monkeypatch,
):
    pdf_id, company_id = _linked_account(empty_db, private=False, main=False)
    with empty_db.begin() as conn:
        conn.execute(company_reminder_recipients_table.insert().values(
            company_id=company_id, email="hr@example.com", status="active",
        ))
    original = reminders._owner_recipients

    def unbound(*args, **kwargs):
        recipients = original(*args, **kwargs)
        for recipient in recipients:
            recipient.portal_login_id = None
        return recipients

    with monkeypatch.context() as patch:
        patch.setattr(reminders, "_owner_recipients", unbound)
        result = _schedule()
    assert result.skipped_changed == 1
    assert result.sent_supervisor_emails == 0
    assert not configured_reminders
    assert _certificate_month(empty_db, pdf_id) is None
    assert _schedule().sent_supervisor_emails == 1
    assert configured_reminders == [("supervisor", "hr@example.com")]


def test_no_active_addresses_then_only_verified_extra(empty_db, configured_reminders):
    pdf_id, company_id = _linked_account(empty_db, private=False, main=False)
    extra = company_reminder_recipients_table
    with empty_db.begin() as conn:
        conn.execute(extra.insert(), [
            {"company_id": company_id, "email": email, "status": status}
            for email, status in (
                ("hr@example.com", "paused"), ("chef@example.com", "pending"),
                ("FORETAG@example.com", "active"),
            )
        ])
    preview = _preview()
    assert preview.confirmation is None
    assert preview.total_recipients == preview.candidate_certificates == 0
    result = _schedule()
    assert not result.partial
    assert _certificate_month(empty_db, pdf_id) is None
    assert not configured_reminders
    with empty_db.begin() as conn:
        conn.execute(update(extra).where(extra.c.email == "hr@example.com").values(status="active"))
    assert _confirm(_preview().confirmation).sent_supervisor_emails == 1
    assert configured_reminders == [("supervisor", "hr@example.com")]
    with empty_db.begin() as conn:
        chef = extra.c.email == "chef@example.com"
        conn.execute(update(extra).where(chef).values(status="active"))
    assert _schedule().sent_supervisor_emails == 0
    later = reminders.run_expiry_reminder_job(today=date(2027, 1, 8), now=NOW + timedelta(days=31))
    assert later.sent_supervisor_emails == 2


@pytest.mark.parametrize("change", ["pause", "disconnect", "remove", "shorten"])
def test_extra_rechecked_for_manual_confirmation_and_before_sending(
    empty_db, configured_reminders, monkeypatch, change,
):
    _, company_id = _linked_account(empty_db, main=False)
    extra = company_reminder_recipients_table
    old = _preview()
    with empty_db.begin() as conn:
        conn.execute(extra.insert().values(
            company_id=company_id, email="hr@example.com", status="active",
        ))
    with pytest.raises(reminders.ReminderSelectionChanged):
        _confirm(old.confirmation)
    private = reminders.email_service.send_certificate_expiry_summary_email

    def change_after_private(*args, **kwargs):
        private(*args, **kwargs)
        with empty_db.begin() as conn:
            if change == "pause":
                conn.execute(update(extra).values(status="paused"))
            elif change == "disconnect":
                conn.execute(delete(supervisor_connections_table))
            elif change == "remove":
                conn.execute(delete(extra))
            else:
                conn.execute(update(company_reminder_preferences_table).values(months=1))

    monkeypatch.setattr(
        reminders.email_service, "send_certificate_expiry_summary_email", change_after_private,
    )
    assert _confirm(_preview().confirmation).skipped_changed == 1
    assert configured_reminders == [("private", "person1@example.com")]
    assert _schedule().sent_supervisor_emails == 0


@pytest.mark.parametrize("db_fixture", ["empty_db", "admin_postgres"])
@pytest.mark.parametrize("promote", [None, "hr@example.com", "chef@example.com"])
def test_extra_receipts_survive_reinvitation_and_promotion(
    request, db_fixture, configured_reminders, monkeypatch, promote,
):
    db = request.getfixturevalue(db_fixture)
    main = promote != "hr@example.com"
    pdf_id, company_id = _linked_account(db, private=False, main=main)
    extra = company_reminder_recipients_table
    emails = ["hr@example.com", "chef@example.com"]
    if not main:
        emails.insert(0, "kontor@example.com")
    with db.begin() as conn:
        conn.execute(extra.insert(), [
            {"company_id": company_id, "email": email, "status": "active"}
            for email in emails
        ])
    sent = []

    def deliver(email, name, users, *, months, delivery_guard):
        with delivery_guard:
            sent.append((email, name, users, months))
            if email == "chef@example.com" and len(sent) == 3:
                raise reminders.email_service.EmailDeliveryError(
                    "smtp_mottagare_avvisad", "Fel i test", retryable=True,
                )
        return True

    monkeypatch.setattr(reminders.email_service, "send_supervisor_expiry_summary_email", deliver)
    first = _schedule()
    assert first.sent_supervisor_emails == 2
    assert first.failed_emails == 1
    assert _certificate_month(db, pdf_id) is None
    assert [item[0] for item in sent] == (["foretag@example.com", *emails] if main else emails)
    assert sent[0][1:] == sent[1][1:] == sent[2][1:]
    assert sent[0][2][0]["user_name"] == "Testperson"
    assert sent[0][2][0]["certificates"] == [
        {"display_name": "Provintyg.pdf", "expires_on": "2027-02-01"},
    ]
    old = _preview()
    with db.begin() as conn:
        conn.execute(delete(extra))
        conn.execute(extra.insert(), [
            {"company_id": company_id, "email": email, "status": "active"}
            for email in emails
        ])
    with pytest.raises(reminders.ReminderSelectionChanged):
        _confirm(old.confirmation)
    if promote:
        with db.begin() as conn:
            login_id = conn.scalar(select(company_users_table.c.id))
            merge_primary_address(conn, company_id, login_id, "foretag@example.com", promote)
            conn.execute(update(company_users_table).values(email=promote))
            conn.execute(update(supervisors_table).values(email=promote))
            conn.execute(update(supervisor_connections_table).values(supervisor_email=promote))
    result = _confirm(_preview().confirmation)
    assert result.sent_supervisor_emails == 1
    assert _certificate_month(db, pdf_id) == "2026-12"
    assert len(sent) == 4 and sent[-1][0] == "chef@example.com"
    with db.connect() as conn:
        receipt = reminder_deliveries_table.c
        assert conn.scalar(select(receipt.attempts).where(
            receipt.recipient_type == ("supervisor" if promote == "chef@example.com" else "extra"),
            receipt.status == "accepted", receipt.attempts == 2,
        )) == 2


@pytest.mark.parametrize("db_fixture", ["empty_db", "admin_postgres"])
@pytest.mark.parametrize("hashed", [False, True])
@pytest.mark.parametrize("existing", [False, True])
def test_previous_primary_reinvited_as_extra_does_not_repeat_a_delivery(
    request, db_fixture, configured_reminders, monkeypatch, hashed, existing,
):
    db = request.getfixturevalue(db_fixture)
    pdf_id, company_id = _linked_account(db, private=False)
    extra = company_reminder_recipients_table
    old = "foretag@example.com"
    new = "ny@example.com"
    failed = "hr@example.com"
    with db.begin() as conn:
        for email in ([new, failed] if existing else [failed]):
            conn.execute(extra.insert().values(company_id=company_id, email=email, status="active"))

    send = reminders.email_service.send_supervisor_expiry_summary_email

    def fail_hr(email, *args, **kwargs):
        if email == failed:
            raise reminders.email_service.EmailDeliveryError(
                "smtp_mottagare_avvisad", "Fel i test", retryable=True,
            )
        return send(email, *args, **kwargs)

    with monkeypatch.context() as first:
        first.setattr(reminders.email_service, "send_supervisor_expiry_summary_email", fail_hr)
        assert _schedule().failed_emails == 1
    assert _certificate_month(db, pdf_id) is None
    with db.begin() as conn:
        receipt = reminder_deliveries_table.c
        previous = conn.execute(
            select(receipt.contact_key).where(receipt.recipient_type == "supervisor")
        ).scalar_one()
        assert previous is None
        login_id = conn.scalar(select(company_users_table.c.id))
        merge_primary_address(conn, company_id, login_id, hash_value(old) if hashed else old, new)
        conn.execute(update(company_users_table).values(email=new))
        conn.execute(update(supervisors_table).values(email=new))
        conn.execute(update(supervisor_connections_table).values(supervisor_email=new))
        conn.execute(extra.insert().values(
            company_id=company_id, email=old.upper(), status="active",
        ))
    assert _confirm(_preview().confirmation).sent_supervisor_emails == 1
    assert configured_reminders.count(("supervisor", old)) == 1
    assert configured_reminders[-1] == ("supervisor", failed)
    assert _certificate_month(db, pdf_id) == "2026-12"


@pytest.mark.parametrize("hashed_membership", [False, True])
def test_detached_pending_login_cannot_receive_reminders(
    empty_db, configured_reminders, hashed_membership,
):
    _insert_certificate(empty_db, with_company=True)
    email = "foretag@example.com"
    with empty_db.begin() as conn:
        if hashed_membership:
            conn.execute(update(company_users_table).values(email=hash_value(email)))
        conn.execute(pending_supervisors_table.insert().values(
            name="Testkontakt", email=email,
        ))

    assert _preview().total_recipients == 1
    assert _schedule().sent_supervisor_emails == 0
    assert configured_reminders == [("private", "person1@example.com")]


@pytest.mark.parametrize("db_fixture", ["empty_db", "admin_postgres"], ids=["sqlite", "postgresql"])
@pytest.mark.parametrize("case", [
    "active", "hash_link", "historical", "dormant", "conflict", "pending", "changed", "removed",
])
def test_reminders_respect_portal_access(
    request, db_fixture, configured_reminders, monkeypatch, case,
):
    db = request.getfixturevalue(db_fixture)
    _insert_certificate(db)
    person = hash_value("9001011234")
    email = "foretag@example.com"
    orgnr = "5569668337"
    with db.begin() as conn:
        conn.execute(update(users_table).values(personnummer=person))
        conn.execute(update(user_pdfs_table).values(personnummer=person))
        company_id = conn.scalar(companies_table.insert().values(
            name="Testbolaget", orgnr=orgnr,
        ).returning(companies_table.c.id))
        reference = hash_value(email) if case == "dormant" else email
        _insert_portal_login(conn, company_id, reference, pending=case == "pending")
        if case == "historical":
            _insert_portal_login(conn, company_id, "ny@example.com")
        if case == "conflict":
            conn.execute(pending_users_table.insert().values(
                username="Annan person", email="annan@example.com", personnummer=person,
            ))
        conn.execute(supervisor_connections_table.insert().values(
            supervisor_email=hash_value(email) if case == "hash_link" else email,
            user_personnummer=person,
        ))

    portal = get_supervisor_login_details_for_orgnr(orgnr)
    authorized = case in {"active", "hash_link", "changed", "removed"}
    assert (portal is not None) == (case != "pending")
    if portal:
        assert supervisor_has_access(portal["email_hash"], person, orgnr) == authorized
    preview = _preview()
    offered = any(row.recipient_type == "supervisor" for row in preview.confirmation_recipients)
    assert offered == authorized
    if case in {"changed", "removed"}:
        private = reminders.email_service.send_certificate_expiry_summary_email

        def change_portal(*args, **kwargs):
            private(*args, **kwargs)
            with db.begin() as conn:
                if case == "removed":
                    conn.execute(delete(supervisors_table))
                else:
                    _insert_portal_login(conn, company_id, "ny@example.com")

        monkeypatch.setattr(
            reminders.email_service, "send_certificate_expiry_summary_email", change_portal,
        )

    result = _schedule()
    should_send = case in {"active", "hash_link"}
    assert result.sent_supervisor_emails == int(should_send)
    assert (("supervisor", email) in configured_reminders) == should_send


def _insert_hash_linked_certificate(db):
    pdf_id = _insert_certificate(db, suffix=2)
    with db.begin() as conn:
        conn.execute(supervisor_connections_table.insert().values(
            supervisor_email=hash_value("foretag@example.com"), user_personnummer="owner-2",
        ))
        conn.execute(update(user_pdfs_table).where(user_pdfs_table.c.id == pdf_id).values(
            filename="Andra intyget.pdf",
        ))
    return pdf_id


@pytest.mark.parametrize("db_fixture", ["empty_db", "admin_postgres"], ids=["sqlite", "postgresql"])
def test_hashed_login_only_uses_the_same_owners_deliverable_alias(
    request, db_fixture, configured_reminders,
):
    db = request.getfixturevalue(db_fixture)
    first = _insert_certificate(db, with_company=True)
    email = "foretag@example.com"
    digest = hash_value(email)
    with db.begin() as conn:
        conn.execute(update(company_users_table).values(email=digest))
        conn.execute(supervisor_connections_table.insert().values(
            supervisor_email=digest, user_personnummer="owner-1",
        ))

    preview = _preview()
    assert preview.total_recipients == 2
    assert {row.status for row in preview.recipients} == {"ready"}
    result = _confirm(preview.confirmation)
    assert result.unresolved_supervisor_recipients == 0
    assert result.updated_certificates == 1
    assert _certificate_month(db, first) == "2026-12"
    assert configured_reminders == [("private", "person1@example.com"), ("supervisor", email)]
    assert _schedule().skipped_current_month == 1
    assert len(configured_reminders) == 2


def test_hashed_login_does_not_borrow_another_persons_address(empty_db, configured_reminders):
    first = _insert_certificate(empty_db, with_company=True)
    second = _insert_hash_linked_certificate(empty_db)
    email = "foretag@example.com"
    with empty_db.begin() as conn:
        conn.execute(update(company_users_table).values(email=hash_value(email)))
    companies = [row for row in _preview().recipients if row.recipient_type == "supervisor"]
    assert {(row.status, tuple(item.id for item in row.certificates)) for row in companies} == {
        ("ready", (first,)), ("unresolved", (second,)),
    }
    result = _schedule()
    assert result.unresolved_supervisor_recipients == result.updated_certificates == 1
    assert _certificate_month(empty_db, first) == "2026-12"
    assert _certificate_month(empty_db, second) is None
    assert configured_reminders.count(("supervisor", email)) == 1


def test_company_retry_with_only_hash_linked_certificate_left(
    empty_db, configured_reminders, monkeypatch,
):
    first = _insert_certificate(empty_db, with_company=True)

    def reject_private(*_args, **_kwargs):
        raise reminders.email_service.EmailDeliveryError("smtp_mottagare_avvisad", "Testfel")

    # Företaget fick det första intyget men privatpersonen behöver ett nytt försök.
    with monkeypatch.context() as patch:
        patch.setattr(
            reminders.email_service, "send_certificate_expiry_summary_email", reject_private,
        )
        initial = _schedule()
    assert initial.failed_emails == initial.sent_supervisor_emails == 1
    assert configured_reminders == [("supervisor", "foretag@example.com")]
    assert _certificate_month(empty_db, first) is None
    second = _insert_hash_linked_certificate(empty_db)
    preview = _preview()
    company, = [row for row in preview.recipients if row.recipient_type == "supervisor"]
    assert {item.id: item.status for item in company.certificates} == {
        first: "accepted", second: "ready",
    }

    sent = []
    monkeypatch.setattr(reminders.email_service, "send_supervisor_expiry_notice", sent.append)
    result = _confirm(preview.confirmation)
    assert result.sent_supervisor_emails == 1
    assert result.updated_certificates == 2
    assert result.skipped_changed == 0
    assert result.error_codes == ()
    assert sent == ["foretag@example.com"]
    with empty_db.connect() as conn:
        receipts = reminder_deliveries_table.c
        assert dict(conn.execute(select(receipts.pdf_id, receipts.attempts).where(
            receipts.recipient_type == "supervisor", receipts.status == "accepted",
        )).all()) == {first: 1, second: 1}
    assert _certificate_month(empty_db, first) == _certificate_month(empty_db, second) == "2026-12"


@pytest.mark.parametrize("db_fixture", ["empty_db", "admin_postgres"], ids=["sqlite", "postgresql"])
def test_hash_only_connection_matches_in_diagnostic_and_scheduled_job(
    request, db_fixture, configured_reminders,
):
    db = request.getfixturevalue(db_fixture)
    with db.begin() as conn:
        conn.execute(company_users_table.insert().values(
            role="foretagskonto", email="foretag@example.com", name="Testbolaget",
        ))
    pdf_id = _insert_hash_linked_certificate(db)
    diagnostic = reminders.diagnose_expiry_reminder_certificate(pdf_id, today=TODAY, now=NOW)
    company, = [row for row in diagnostic.recipients if row.recipient_type == "supervisor"]
    assert company.masked_email == "f***@example.com"
    assert company.status == "ready"
    assert not configured_reminders
    result = _schedule()
    assert result.sent_supervisor_emails == result.updated_certificates == 1
    assert configured_reminders == [
        ("private", "person2@example.com"), ("supervisor", "foretag@example.com"),
    ]


@pytest.mark.parametrize("change", ["address", "removed", "replaced", "owner", "ambiguous"])
def test_mixed_company_references_still_reject_changes_before_delivery(
    empty_db, configured_reminders, monkeypatch, change,
):
    _insert_certificate(empty_db, with_company=True)
    _insert_hash_linked_certificate(empty_db)
    preview = _preview()
    company, = [row for row in preview.recipients if row.recipient_type == "supervisor"]
    assert company.certificate_count == 2
    private = reminders.email_service.send_certificate_expiry_summary_email
    email = "foretag@example.com"

    def change_login(address, *args, **kwargs):
        private(address, *args, **kwargs)
        if address != "person1@example.com":
            return
        with empty_db.begin() as conn:
            if change == "address":
                conn.execute(update(company_users_table).values(email="annan@example.com"))
            elif change == "removed":
                conn.execute(delete(supervisor_connections_table).where(
                    supervisor_connections_table.c.supervisor_email == hash_value(email),
                ))
            elif change == "owner":
                # Samma visningsnamn men en annan ägare till företagsinloggningen.
                new_id = conn.scalar(companies_table.insert().values(
                    name="Testbolaget", orgnr="5569668337",
                ).returning(companies_table.c.id))
                conn.execute(update(company_users_table).values(company_id=new_id))
            else:
                if change == "replaced":
                    conn.execute(delete(company_users_table))
                conn.execute(company_users_table.insert().values(
                    id=42, role="foretagskonto", name="Testbolaget",
                    email=email if change == "replaced" else hash_value(email),
                ))

    monkeypatch.setattr(
        reminders.email_service, "send_certificate_expiry_summary_email", change_login,
    )
    result = _confirm(preview.confirmation)
    assert result.skipped_changed == 1
    assert result.error_codes == ("urval_andrat",)
    assert result.sent_supervisor_emails == result.updated_certificates == 0
    assert configured_reminders == [
        ("private", "person1@example.com"), ("private", "person2@example.com"),
    ]
    if change == "ambiguous":
        assert _preview().confirmation is None


@pytest.mark.parametrize("change", ["none", "login", "link"])
def test_hash_only_link_diagnostic_and_delivery_recheck(
    empty_db, configured_reminders, monkeypatch, change,
):
    pdf_id = _insert_certificate(empty_db, with_company=True)
    with empty_db.begin() as conn:
        conn.execute(update(supervisor_connections_table).values(
            supervisor_email=hash_value("foretag@example.com"),
        ))

    diagnostic = reminders.diagnose_expiry_reminder_certificate(pdf_id, today=TODAY, now=NOW)
    company = next(row for row in diagnostic.recipients if row.recipient_type == "supervisor")
    assert company.masked_email == "f***@example.com"
    assert company.status == "ready"
    preview = _preview()
    assert company in preview.recipients

    private = reminders.email_service.send_certificate_expiry_summary_email

    def send_private(*args, **kwargs):
        private(*args, **kwargs)
        with empty_db.begin() as conn:
            if change == "login":
                conn.execute(update(company_users_table).values(email="annan@example.com"))
            elif change == "link":
                conn.execute(update(supervisor_connections_table).values(
                    supervisor_email=hash_value("annan@example.com"),
                ))

    monkeypatch.setattr(reminders.email_service, "send_certificate_expiry_summary_email", send_private)
    result = _confirm(preview.confirmation)
    if change == "none":
        assert result.updated_certificates == 1
        assert configured_reminders[-1] == ("supervisor", "foretag@example.com")
    else:
        assert result.error_codes == ("urval_andrat",)
        assert result.updated_certificates == 0
        assert configured_reminders == [("private", "person1@example.com")]


def test_manual_limit_preserves_scheduled_selection(empty_db, configured_reminders):
    for suffix in range(reminders.MAX_MANUAL_RECIPIENTS + 1):
        _insert_certificate(empty_db, suffix=suffix)
    preview = _preview()
    assert preview.confirmation is None
    assert "för stort" in preview.manual_block_reason
    assert not configured_reminders
    assert _schedule().sent_private_emails == reminders.MAX_MANUAL_RECIPIENTS + 1


def test_admin_only_limits_manual_reminder_preview_and_delivery(
    empty_db, configured_reminders, monkeypatch,
):
    _insert_certificate(empty_db, with_company=True)
    monkeypatch.setenv("EMAILS_ADMIN_ONLY", "true")
    monkeypatch.setenv("ADMIN_EMAIL", "foretag@example.com")

    preview = _preview()
    assert [row.recipient_type for row in preview.confirmation_recipients] == ["supervisor"]
    _confirm(preview.confirmation)
    assert configured_reminders == [("supervisor", "foretag@example.com")]
    assert _preview().confirmation is None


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
    with empty_db.connect() as conn:
        certificate_key = conn.scalar(select(user_pdfs_table.c.reminder_key).where(
            user_pdfs_table.c.id == pdf_id,
        ))
    expected = {certificate_key: (pdf_id, 0)}

    assert claim_deliveries(
        "2026-12", expected, "private", 1, first, dec,
        guard_since=dec - timedelta(hours=1),
    )
    assert not claim_deliveries(
        "2027-01", expected, "private", 1, second, jan,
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


def _reupload_same_certificate_id(db, pdf_id):
    certificates = user_pdfs_table.c
    original_fields = (
        certificates.id, certificates.personnummer, certificates.filename,
        certificates.content, certificates.categories, certificates.note,
        certificates.expires_on, certificates.uploaded_at,
    )
    with db.begin() as conn:
        old = conn.execute(select(*original_fields).where(certificates.id == pdf_id)).mappings().one()
        conn.execute(delete(user_pdfs_table).where(certificates.id == pdf_id))
        replaced_id = conn.execute(
            user_pdfs_table.insert().values(**old).returning(certificates.id)
        ).scalar_one()
    # SQLite can reuse the deleted row ID and database timestamps have second precision.
    assert replaced_id == pdf_id


def test_reuploaded_same_certificate_id_does_not_inherit_accepted_delivery(
    empty_db, configured_reminders,
):
    pdf_id = _insert_certificate(empty_db)
    assert _schedule().sent_private_emails == 1
    assert _certificate_month(empty_db, pdf_id) == "2026-12"

    _reupload_same_certificate_id(empty_db, pdf_id)
    assert _certificate_month(empty_db, pdf_id) is None
    assert _preview().recipients[0].certificates[0].status == "ready"

    assert _schedule().sent_private_emails == 1
    assert _certificate_month(empty_db, pdf_id) == "2026-12"
    assert configured_reminders == [("private", "person1@example.com")] * 2


@pytest.mark.parametrize("before_handoff", [True, False])
def test_in_flight_delivery_cannot_mark_reuploaded_certificate_as_reminded(
    empty_db, configured_reminders, monkeypatch, before_handoff,
):
    pdf_id = _insert_certificate(empty_db)
    sender = reminders.email_service.send_certificate_expiry_summary_email

    def send_while_certificate_is_replaced(*args, **kwargs):
        if before_handoff:
            _reupload_same_certificate_id(empty_db, pdf_id)
            return sender(*args, **kwargs)
        sender(*args, **kwargs)
        _reupload_same_certificate_id(empty_db, pdf_id)

    with monkeypatch.context() as sending:
        sending.setattr(
            reminders.email_service, "send_certificate_expiry_summary_email",
            send_while_certificate_is_replaced,
        )
        result = _schedule()

    assert result.skipped_changed == int(before_handoff)
    assert result.sent_private_emails == int(not before_handoff)
    assert result.updated_certificates == 0
    assert _certificate_month(empty_db, pdf_id) is None

    assert _schedule().sent_private_emails == 1
    assert _certificate_month(empty_db, pdf_id) == "2026-12"
    assert configured_reminders == [("private", "person1@example.com")] * (1 if before_handoff else 2)


def _reminder_http_client(monkeypatch):
    # Freeze the date at the route boundary while keeping the real selector and runner.
    monkeypatch.setattr(
        communications, "preview_expiry_reminder_job",
        partial(reminders.preview_expiry_reminder_job, today=TODAY, now=NOW),
    )
    monkeypatch.setattr(
        communications, "run_expiry_reminder_job",
        partial(reminders.run_expiry_reminder_job, today=TODAY, now=NOW),
    )
    client = app.test_client()
    sign_in_admin(client)
    return client


@pytest.mark.parametrize(("revoke_access", "run_status", "audit_result"), [
    (False, "complete", "sparad"),
    (True, "partial", "delvis_sparad"),
])
def test_reminder_audit_matches_run_when_company_access_changes(
    empty_db, configured_reminders, monkeypatch, revoke_access, run_status, audit_result,
):
    _insert_certificate(empty_db, with_company=True)
    client = _reminder_http_client(monkeypatch)
    fields = FormInputs(client.get("/admin/paminnelser")).values
    private = reminders.email_service.send_certificate_expiry_summary_email

    def send_private(*args, **kwargs):
        private(*args, **kwargs)
        if revoke_access:
            with empty_db.begin() as conn:
                conn.execute(delete(supervisor_connections_table))

    monkeypatch.setattr(reminders.email_service, "send_certificate_expiry_summary_email", send_private)
    response = client.post("/admin/paminnelser/kor", data={
        "csrf_token": fields["csrf_token"], "confirmation": fields["confirmation"],
    })
    assert response.status_code == 200
    run = latest_expiry_reminder_run()
    assert run["status"] == run_status
    assert run["result"]["failed_emails"] == 0
    assert run["result"]["skipped_changed"] == int(revoke_access)
    assert run["result"]["sent_supervisor_emails"] == int(not revoke_access)
    with empty_db.connect() as conn:
        audit = conn.execute(select(admin_audit_log_table)).one()
    assert audit.result == audit_result


def test_reminder_months_change_preview_and_delivery_without_sending_on_save(
    empty_db, configured_reminders, monkeypatch,
):
    _insert_certificate(empty_db)
    later = _insert_certificate(empty_db, suffix=2)
    with empty_db.begin() as conn:
        conn.execute(update(user_pdfs_table).where(user_pdfs_table.c.id == later).values(
            expires_on=date(2027, 4, 1),
        ))
    client = _reminder_http_client(monkeypatch)
    initial = FormInputs(client.get("/admin/paminnelser")).values
    assert initial["reminder_months"] == "6"
    assert _preview().candidate_certificates == 2

    url = "/admin/paminnelser/installningar"
    response = client.post(url, data={
        "csrf_token": initial["csrf_token"], "reminder_months": "3",
    }, follow_redirects=True)
    assert response.history and response.status_code == 200
    assert FormInputs(response).values["reminder_months"] == "3"
    assert "2027-03-08" in response.text
    assert _preview().candidate_certificates == 1
    with empty_db.connect() as conn:
        audit = conn.execute(select(admin_audit_log_table)).one()
        assert audit.admin == "testadmin" and audit.result == "sparad"
    stale = client.post("/admin/paminnelser/kor", data={
        "csrf_token": initial["csrf_token"], "confirmation": initial["confirmation"],
    })
    assert stale.status_code == 409
    assert latest_expiry_reminder_run() is None
    assert not configured_reminders
    assert _schedule().sent_private_emails == 1
    assert configured_reminders == [("private", "person1@example.com")]

    response = client.post(url, data={
        "csrf_token": initial["csrf_token"], "reminder_months": "5",
    }, follow_redirects=True)
    updated = FormInputs(response).values
    assert updated["reminder_months"] == "5"
    result = client.post("/admin/paminnelser/kor", data={
        "csrf_token": updated["csrf_token"], "confirmation": updated["confirmation"],
    })
    assert result.status_code == 200
    assert configured_reminders == [
        ("private", "person1@example.com"), ("private", "person2@example.com"),
    ]


def test_reminder_months_require_admin_csrf_and_positive_integer(
    empty_db, configured_reminders, monkeypatch,
):
    url = "/admin/paminnelser/installningar"
    assert app.test_client().post(url, data={"reminder_months": "3"}).status_code == 302
    client = _reminder_http_client(monkeypatch)
    assert client.post(url, data={"reminder_months": "3"}).status_code == 400
    for value in ("", "0", "-1", "1.5", "tre", "9999999999"):
        response = client.post(url, data={"csrf_token": "test-token", "reminder_months": value})
        assert response.status_code == 400
    assert _preview().reminder_months == 6
    assert not configured_reminders
    with empty_db.connect() as conn:
        assert conn.execute(select(admin_audit_log_table)).first() is None


def test_manual_reminder_http_preview_shows_aggregate_only_and_does_not_write(
    empty_db, configured_reminders, monkeypatch,
):
    first = _insert_certificate(empty_db)
    filenames = {f"Komplett förhandsintyg {index:02}.pdf" for index in range(1, 32)}
    with empty_db.begin() as conn:
        conn.execute(update(user_pdfs_table).where(user_pdfs_table.c.id == first).values(
            filename="Komplett förhandsintyg 01.pdf",
        ))
        conn.execute(user_pdfs_table.insert(), [
            {
                "personnummer": "owner-1", "filename": filename, "content": b"test",
                "expires_on": date(2027, 2, 1),
            }
            for filename in sorted(filenames - {"Komplett förhandsintyg 01.pdf"})
        ])

    sent_certificate_names = []

    def send(_email, _name, certificates, **_kwargs):
        sent_certificate_names.append({item["display_name"] for item in certificates})
        return True

    monkeypatch.setattr(reminders.email_service, "send_certificate_expiry_summary_email", send)
    client = _reminder_http_client(monkeypatch)
    response = client.get("/admin/paminnelser")

    assert response.status_code == 200
    assert all(filename not in response.text for filename in filenames)
    assert "<dd>31</dd>" in response.text
    assert sent_certificate_names == []
    with empty_db.connect() as conn:
        assert conn.execute(select(reminder_runs_table)).first() is None
        assert conn.execute(select(reminder_deliveries_table)).first() is None

    confirmation = re.search(r'name="confirmation" value="([^"]+)"', response.text)
    assert confirmation
    result = client.post("/admin/paminnelser/kor", data={
        "csrf_token": "test-token", "confirmation": confirmation.group(1),
    })
    assert result.status_code == 200
    assert sent_certificate_names == [filenames]


def test_run_separates_new_definite_new_uncertain_and_previous_uncertain(
    empty_db, configured_reminders, monkeypatch,
):
    _insert_certificate(empty_db)

    def send(email, *_args, **_kwargs):
        configured_reminders.append(("private", email))
        if email == "person2@example.com":
            raise reminders.email_service.EmailDeliveryError("smtp_mottagare_avvisad", "testfel")
        raise reminders.email_service.EmailDeliveryError("smtp_osakert", "testfel")

    monkeypatch.setattr(reminders.email_service, "send_certificate_expiry_summary_email", send)
    assert _schedule().new_uncertain_emails == 1
    _insert_certificate(empty_db, suffix=2)
    _insert_certificate(empty_db, suffix=3)

    result = _schedule()

    assert result.failed_emails == 2
    assert result.new_uncertain_emails == 1
    assert result.previous_uncertain_emails == 1
    assert result.uncertain_emails == 2
    assert configured_reminders == [
        ("private", "person1@example.com"),
        ("private", "person2@example.com"),
        ("private", "person3@example.com"),
    ]
    latest = latest_expiry_reminder_run()
    assert latest["status"] == "partial"
    assert latest["result"]["new_uncertain_emails"] == 1
    assert latest["result"]["previous_uncertain_emails"] == 1
    assert latest["result"]["failed_emails"] - latest["result"]["new_uncertain_emails"] == 1

    html = _reminder_http_client(monkeypatch).get("/admin/paminnelser").text
    assert "1 utskicksförsök misslyckades under körningen" in html
    assert "1 utskicksförsök fick osäkert utfall under körningen" in html
    assert "1 mottagare hade redan utskick med osäkert utfall" in html


@pytest.mark.parametrize("at_cutoff", [False, True], ids=["utan-datum", "vid-gransen"])
def test_scoped_reminder_diagnostic_is_retired_without_writing(
    empty_db, configured_reminders, monkeypatch, at_cutoff,
):
    target_id = _insert_certificate(empty_db)
    another_id = _insert_certificate(empty_db, suffix=2)
    target_name = "Valt intyg i påminnelsediagnosen.pdf"
    other_name = "Orelaterat intyg i påminnelsediagnosen.pdf"
    cutoff = reminders._add_months_to_date(date.today(), 6)
    with empty_db.begin() as conn:
        conn.execute(update(user_pdfs_table).where(user_pdfs_table.c.id == target_id).values(
            filename=target_name, expires_on=cutoff if at_cutoff else None,
        ))
        conn.execute(update(user_pdfs_table).where(user_pdfs_table.c.id == another_id).values(
            filename=other_name, expires_on=None,
        ))

    client = _reminder_http_client(monkeypatch)
    response = client.get("/admin/paminnelser", query_string={"certificate_id": target_id})

    assert response.status_code == 410
    assert target_name not in response.text
    assert other_name not in response.text
    assert not configured_reminders
    with empty_db.connect() as conn:
        assert conn.execute(select(reminder_runs_table)).first() is None
        assert conn.execute(select(reminder_deliveries_table)).first() is None


@pytest.mark.parametrize("db_fixture", ["empty_db", "admin_postgres"], ids=["sqlite", "postgresql"])
def test_document_key_migration_only_rebinds_unambiguous_legacy_receipts(
    request, db_fixture, tmp_path,
):
    from functions.database import run_migrations, schema_migrations_table
    from functions.reminder_tracking import legacy_reminder_deliveries_table

    db = request.getfixturevalue(db_fixture)
    if db.dialect.name == "sqlite":
        assert Path(db.url.database).resolve() == (tmp_path / "test.db").resolve()
    else:
        assert db.dialect.name == "postgresql"
        assert re.fullmatch(r"jkadmin_[0-9a-f]{32}", db.url.database or "")
        assert db.url.host in {"127.0.0.1", "::1"}

    migration_version = "0031_expiry_reminder_document_keys"
    applied_version = select(schema_migrations_table.c.version).where(
        schema_migrations_table.c.version == migration_version,
    )
    started_at = NOW if db.dialect.name == "postgresql" else NOW.replace(microsecond=250_000)
    changed_at = started_at + timedelta(minutes=5)
    same_upload_time = started_at.replace(microsecond=0)
    run_id = start_expiry_reminder_run(started_at, manual=False, actor_id=None)
    missing_run_id = run_id + 10_000
    with db.begin() as conn:
        assert conn.execute(select(reminder_deliveries_table)).first() is None
        reminder_deliveries_table.drop(conn)
        if db.dialect.name == "sqlite":
            conn.exec_driver_sql("DROP TRIGGER trg_user_pdfs_reminder_key")
        conn.exec_driver_sql("DROP INDEX ix_user_pdfs_reminder_key")
        conn.exec_driver_sql("ALTER TABLE user_pdfs DROP COLUMN reminder_key")
        conn.execute(delete(schema_migrations_table).where(
            schema_migrations_table.c.version == migration_version,
        ))
        old_certificates = Table(user_pdfs_table.name, MetaData(), autoload_with=conn)
        assert "reminder_key" not in old_certificates.c
        assert not inspect(conn).has_table(reminder_deliveries_table.name)
        assert conn.execute(applied_version).first() is None

        prior_rows = []
        # SQLite's whole-second upload time cannot show whether it preceded this run.
        for index, uploaded_at in enumerate((
            started_at - timedelta(minutes=1), same_upload_time,
            started_at + timedelta(minutes=1), changed_at + timedelta(minutes=1),
            started_at - timedelta(minutes=1), started_at - timedelta(minutes=1),
        ), start=1):
            owner = f"upgrade-owner-{index}"
            recipient_id = conn.execute(
                users_table.insert().values(
                    username="Testperson", email=f"upgrade{index}@example.com",
                    password="test", personnummer=owner,
                ).returning(users_table.c.id)
            ).scalar_one()
            pdf_id = conn.execute(
                old_certificates.insert().values(
                    personnummer=owner, filename="Äldre testintyg.pdf", content=b"test",
                    uploaded_at=uploaded_at, expires_on=date(2027, 2, 1),
                    last_expiry_reminder_month="2026-12", last_expiry_reminder_sent_at=changed_at,
                ).returning(old_certificates.c.id)
            ).scalar_one()
            prior_rows.append((pdf_id, recipient_id))
        older, equal, replacement, newer, missing_run, gone = (
            pdf_id for pdf_id, _ in prior_rows
        )
        marker_only = conn.scalar(
            old_certificates.insert().values(
                personnummer="upgrade-owner-1", filename="Intyg med äldre månadsmarkör.pdf",
                content=b"test", uploaded_at=same_upload_time, expires_on=date(2027, 2, 1),
                last_expiry_reminder_month="2026-12", last_expiry_reminder_sent_at=changed_at,
            ).returning(old_certificates.c.id)
        )
        conn.execute(delete(old_certificates).where(old_certificates.c.id == gone))
        conn.execute(legacy_reminder_deliveries_table.insert(), [
            {
                "period": "2026-12", "pdf_id": pdf_id, "recipient_type": "private",
                "recipient_id": recipient_id, "attempts": 1, "status": "accepted",
                "changed_at": changed_at,
                "run_id": missing_run_id if pdf_id == missing_run else run_id,
            }
            for pdf_id, recipient_id in prior_rows
        ])
        archive_query = select(legacy_reminder_deliveries_table).order_by(
            legacy_reminder_deliveries_table.c.pdf_id,
        )
        archived_before = conn.execute(archive_query).all()

    run_migrations(db)
    with db.begin() as conn:
        assert conn.execute(applied_version).scalar_one() == migration_version
        upgraded_certificates = Table(user_pdfs_table.name, MetaData(), autoload_with=conn)
        reminder_keys = conn.execute(select(
            upgraded_certificates.c.id, upgraded_certificates.c.reminder_key,
        )).tuples().all()
        live_keys = dict(reminder_keys)
        assert set(live_keys) == {older, equal, replacement, newer, missing_run, marker_only}
        assert all(key and len(key) == 32 for key in live_keys.values())
        assert len(set(live_keys.values())) == len(live_keys)
        markers = {
            row.id: (row.last_expiry_reminder_month, row.last_expiry_reminder_sent_at)
            for row in conn.execute(select(
                upgraded_certificates.c.id, upgraded_certificates.c.last_expiry_reminder_month,
                upgraded_certificates.c.last_expiry_reminder_sent_at,
            ))
        }
        stored_changed_at = changed_at if db.dialect.name == "postgresql" else changed_at.replace(tzinfo=None)
        assert markers == {
            older: ("2026-12", stored_changed_at),
            equal: (None, None),
            replacement: (None, None),
            newer: (None, None),
            missing_run: (None, None),
            marker_only: ("2026-12", stored_changed_at),
        }

        # A reflected insert has no Python-side key default and exercises the DB default/trigger.
        fresh_id = conn.execute(
            upgraded_certificates.insert().values(
                personnummer="upgrade-owner-1", filename="Nytt testintyg.pdf", content=b"test",
                expires_on=date(2027, 2, 1),
            ).returning(upgraded_certificates.c.id)
        ).scalar_one()
        fresh_key = conn.scalar(select(upgraded_certificates.c.reminder_key).where(
            upgraded_certificates.c.id == fresh_id,
        ))
        assert fresh_key and len(fresh_key) == 32 and fresh_key not in live_keys.values()

    run_migrations(db)
    with db.connect() as conn:
        assert conn.execute(applied_version).scalar_one() == migration_version
        assert conn.execute(archive_query).all() == archived_before
        active = conn.execute(select(reminder_deliveries_table)).one()
        persisted_keys = conn.execute(select(
            user_pdfs_table.c.id, user_pdfs_table.c.reminder_key,
        )).tuples().all()
    assert dict(persisted_keys) == {**live_keys, fresh_id: fresh_key}
    assert (active.pdf_id, active.certificate_key, active.status, active.attempts) == (
        older, live_keys[older], "accepted", 1,
    )


@pytest.mark.parametrize("manual", [False, True], ids=["scheduled-uncertain", "manual-accepted"])
def test_slow_delivery_starts_duplicate_guard_at_completion(
    empty_db, configured_reminders, monkeypatch, manual,
):
    _insert_certificate(empty_db)
    midnight = datetime(2027, 1, 1, tzinfo=timezone.utc)
    started = midnight - timedelta(minutes=90)
    completed = midnight - timedelta(minutes=10)
    elapsed = 0.0
    monkeypatch.setattr(reminders, "monotonic", lambda: elapsed)
    send = reminders.email_service.send_certificate_expiry_summary_email

    def slow_send(*args, **kwargs):
        nonlocal elapsed
        send(*args, **kwargs)
        elapsed += (completed - started).total_seconds()
        if not manual:
            raise reminders.email_service.EmailDeliveryError("smtp_osakert", "Okänt utfall")

    monkeypatch.setattr(reminders.email_service, "send_certificate_expiry_summary_email", slow_send)
    options = {}
    if manual:
        preview = reminders.preview_expiry_reminder_job(
            confirmation_key=KEY, today=started.date(), now=started,
        )
        options = {"confirmation_key": KEY, "expected_confirmation": preview.confirmation}
    reminders.run_expiry_reminder_job(today=started.date(), now=started, **options)

    with empty_db.connect() as conn:
        receipt = conn.execute(select(reminder_deliveries_table)).one()
        marker = conn.scalar(select(user_pdfs_table.c.last_expiry_reminder_sent_at))
    assert receipt.status == ("accepted" if manual else "uncertain")
    assert receipt.changed_at.replace(tzinfo=timezone.utc) == completed
    if manual:
        assert marker.replace(tzinfo=timezone.utc) == completed
    else:
        assert marker is None

    reminders.run_expiry_reminder_job(today=midnight.date(), now=midnight)
    assert configured_reminders == [("private", "person1@example.com")]


# Copyright (c) Liam Suorsa and Mika Suorsa
