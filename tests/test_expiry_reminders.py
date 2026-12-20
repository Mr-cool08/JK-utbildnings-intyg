# Copyright (c) Liam Suorsa and Mika Suorsa
from __future__ import annotations

from contextlib import nullcontext
from dataclasses import replace
from datetime import date, datetime, timedelta, timezone
from unittest.mock import Mock

import pytest
from sqlalchemy import select, update

from app import app
from course_categories import COURSE_CATEGORIES
import functions
from functions.database import run_migrations, schema_migrations_table
from functions.reminder_tracking import reminder_settings_table, save_reminder_months
from scripts import send_expiry_reminders as expiry_reminders
from services import account_email_changes, account_reminders


def _set_reminder_config(monkeypatch, *, enabled: bool, months: str = "6") -> None:
    monkeypatch.setenv(
        "CERTIFICATE_EXPIRY_REMINDERS_ENABLED",
        "true" if enabled else "false",
    )
    monkeypatch.setenv("CERTIFICATE_EXPIRY_REMINDER_MONTHS", months)


def _personnummer_hash(personnummer: str) -> str:
    return functions.hash_value(functions.normalize_personnummer(personnummer))


@pytest.mark.parametrize(
    ("counts", "expected"),
    [
        ({}, 0),
        ({"skipped_duplicate_guard": 1}, 0),
        ({"failed_emails": 1}, 1),
        ({"suppressed_emails": 1}, 1),
        ({"uncertain_emails": 1}, 1),
        ({"exhausted_recipients": 1}, 1),
        ({"unresolved_private_recipients": 1}, 1),
        ({"unresolved_supervisor_recipients": 1}, 1),
        ({"skipped_concurrent": 1}, 1),
        ({"skipped_changed": 1}, 1),
    ],
)
def test_job_exit_code_matches_run_status(monkeypatch, counts, expected):
    _set_reminder_config(monkeypatch, enabled=True)
    complete = expiry_reminders.ReminderJobResult(1, 0, 0, 0, 0, 0, 0, 0)
    monkeypatch.setattr(expiry_reminders, "create_database", lambda: None)
    monkeypatch.setattr(
        expiry_reminders, "run_expiry_reminder_job", lambda: replace(complete, **counts),
    )
    assert expiry_reminders.main() == expected


def test_reminders_enabled_accepts_uppercase_value(monkeypatch):
    monkeypatch.setenv("CERTIFICATE_EXPIRY_REMINDERS_ENABLED", " True ")

    assert expiry_reminders._reminders_enabled() is True


@pytest.mark.parametrize("engine_fixture", ["empty_db", "admin_postgres"])
def test_reminder_months_survive_restart_and_migrations(request, engine_fixture, monkeypatch):
    engine = request.getfixturevalue(engine_fixture)
    with engine.begin() as conn:
        reminder_settings_table.drop(conn)
        conn.execute(schema_migrations_table.delete().where(
            schema_migrations_table.c.version == "0037_expiry_reminder_settings",
        ))
    run_migrations(engine)

    monkeypatch.delenv("CERTIFICATE_EXPIRY_REMINDER_MONTHS", raising=False)
    assert expiry_reminders._get_reminder_months() == 6
    monkeypatch.setenv("CERTIFICATE_EXPIRY_REMINDER_MONTHS", "4")
    assert expiry_reminders._get_reminder_months() == 4
    with engine.begin() as conn:
        save_reminder_months(conn, 2)
        save_reminder_months(conn, 3)

    functions.reset_engine()
    functions.create_database()
    run_migrations(functions.get_engine())
    assert expiry_reminders._get_reminder_months() == 3
    with functions.get_engine().connect() as conn:
        assert conn.scalars(select(reminder_settings_table.c.reminder_months)).all() == [3]


def test_duplicate_guard_minutes_rejects_negative_value(monkeypatch):
    monkeypatch.setenv("CERTIFICATE_EXPIRY_REMINDER_DUPLICATE_GUARD_MINUTES", "-1")

    with pytest.raises(ValueError, match="får inte vara negativ"):
        expiry_reminders._get_duplicate_guard_minutes()


def _create_active_user(
    empty_db,
    *,
    personnummer: str,
    email: str,
    username: str,
) -> str:
    personnummer_hash = _personnummer_hash(personnummer)
    with empty_db.begin() as conn:
        conn.execute(
            functions.users_table.insert().values(
                username=username,
                email=functions.normalize_email(email),
                password=functions.hash_password("StarktLosen123"),
                personnummer=personnummer_hash,
            )
        )
    return personnummer_hash


def _create_active_user_with_raw_email(
    empty_db,
    *,
    personnummer: str,
    email: str,
    username: str,
) -> str:
    personnummer_hash = _personnummer_hash(personnummer)
    with empty_db.begin() as conn:
        conn.execute(
            functions.users_table.insert().values(
                username=username,
                email=email,
                password=functions.hash_password("StarktLosen123"),
                personnummer=personnummer_hash,
            )
        )
    return personnummer_hash


def _create_company_account(
    empty_db,
    *,
    email: str,
    company_name: str,
    orgnr: str = "5569668337",
) -> str:
    normalized_email = functions.normalize_email(email)
    normalized_orgnr = functions.validate_orgnr(orgnr)
    with empty_db.begin() as conn:
        company_id = conn.execute(
            functions.companies_table.insert().values(
                name=company_name,
                orgnr=normalized_orgnr,
            )
        ).inserted_primary_key[0]
        conn.execute(
            functions.company_users_table.insert().values(
                company_id=company_id,
                role="foretagskonto",
                name=company_name,
                email=normalized_email,
            )
        )
        conn.execute(
            functions.supervisors_table.insert().values(
                name=company_name,
                email=normalized_email,
                password=functions.hash_password("StarktLosen123"),
            )
        )
    return normalized_email


def _create_company_account_with_raw_email(
    empty_db,
    *,
    email: str,
    company_name: str,
    orgnr: str = "5569668337",
) -> str:
    normalized_orgnr = functions.validate_orgnr(orgnr)
    with empty_db.begin() as conn:
        company_id = conn.execute(
            functions.companies_table.insert().values(
                name=company_name,
                orgnr=normalized_orgnr,
            )
        ).inserted_primary_key[0]
        conn.execute(
            functions.company_users_table.insert().values(
                company_id=company_id,
                role="foretagskonto",
                name=company_name,
                email=email,
            )
        )
    return email


def _connect_company_account(empty_db, *, supervisor_reference: str, personnummer_hash: str) -> None:
    with empty_db.begin() as conn:
        conn.execute(
            functions.supervisor_connections_table.insert().values(
                supervisor_email=supervisor_reference,
                user_personnummer=personnummer_hash,
            )
        )


def _store_certificate(
    empty_db,
    *,
    personnummer_hash: str,
    filename: str,
    expires_on: date | None,
    categories: list[str] | None = None,
    last_reminder_month: str | None = None,
    last_reminder_sent_at: datetime | None = None,
) -> int:
    pdf_id = functions.store_pdf_blob(
        personnummer_hash,
        filename,
        b"%PDF-1.4 test",
        categories or [],
        expires_on=expires_on,
    )
    if last_reminder_month is not None or last_reminder_sent_at is not None:
        with empty_db.begin() as conn:
            conn.execute(
                update(functions.user_pdfs_table)
                .where(functions.user_pdfs_table.c.id == pdf_id)
                .values(
                    last_expiry_reminder_month=last_reminder_month,
                    last_expiry_reminder_sent_at=last_reminder_sent_at,
                )
            )
    return pdf_id


def _capture_email_calls(monkeypatch):
    private_calls = []
    supervisor_calls = []

    def _fake_private_email(
        to_email, recipient_name, expiring_certificates, *, months=6, delivery_guard,
    ):
        with delivery_guard:
            private_calls.append(
                {
                    "to_email": to_email,
                    "recipient_name": recipient_name,
                    "expiring_certificates": expiring_certificates,
                    "months": months,
                }
            )

    def _fake_supervisor_email(
        to_email, company_name, expiring_by_user, *, months=6, delivery_guard,
    ):
        with delivery_guard:
            supervisor_calls.append(
                {
                    "to_email": to_email,
                    "company_name": company_name,
                    "expiring_by_user": expiring_by_user,
                    "months": months,
                }
            )

    monkeypatch.setattr(
        expiry_reminders.email_service,
        "send_certificate_expiry_summary_email",
        _fake_private_email,
    )
    monkeypatch.setattr(
        expiry_reminders.email_service,
        "send_supervisor_expiry_summary_email",
        _fake_supervisor_email,
    )
    return private_calls, supervisor_calls


def _capture_error_logs(monkeypatch):
    errors = []

    def _fake_error(message, *args, **kwargs):
        del kwargs
        errors.append(message % args if args else message)

    monkeypatch.setattr(expiry_reminders.logger, "error", _fake_error)
    return errors


def _capture_warning_logs(monkeypatch):
    warnings = []

    def _fake_warning(message, *args, **kwargs):
        del kwargs
        warnings.append(message % args if args else message)

    monkeypatch.setattr(expiry_reminders.logger, "warning", _fake_warning)
    return warnings


def _capture_admin_report_emails(monkeypatch):
    admin_calls = []

    def _fake_send_email(recipient, subject, body, attachments=None):
        del attachments
        admin_calls.append(
            {
                "recipient": recipient,
                "subject": subject,
                "body": body,
            }
        )

    monkeypatch.setenv("ADMIN_EMAIL", "admin@example.com")
    monkeypatch.setattr(expiry_reminders.email_service, "send_email", _fake_send_email)
    return admin_calls


def test_expiry_reminders_include_certificates_with_less_than_six_months_left(
    empty_db,
    monkeypatch,
):
    _set_reminder_config(monkeypatch, enabled=True)
    private_calls, supervisor_calls = _capture_email_calls(monkeypatch)
    today = date(2026, 5, 27)
    personnummer_hash = _create_active_user(
        empty_db,
        personnummer="19900101-1234",
        email="anna@example.com",
        username="Anna",
    )
    _store_certificate(
        empty_db,
        personnummer_hash=personnummer_hash,
        filename="truckkort.pdf",
        expires_on=date(2026, 8, 10),
        categories=[COURSE_CATEGORIES[0][0]],
    )

    result = expiry_reminders.run_expiry_reminder_job(today=today, reminder_months=6)

    assert result.candidate_certificates == 1
    assert len(private_calls) == 1
    assert supervisor_calls == []
    assert private_calls[0]["expiring_certificates"] == [
        {
            "display_name": COURSE_CATEGORIES[0][1],
            "expires_on": "2026-08-10",
        }
    ]


def test_expiry_reminders_exclude_certificates_with_more_than_six_months_left(
    empty_db,
    monkeypatch,
):
    _set_reminder_config(monkeypatch, enabled=True)
    private_calls, _ = _capture_email_calls(monkeypatch)
    today = date(2026, 5, 27)
    personnummer_hash = _create_active_user(
        empty_db,
        personnummer="19900202-1234",
        email="erik@example.com",
        username="Erik",
    )
    _store_certificate(
        empty_db,
        personnummer_hash=personnummer_hash,
        filename="framtid.pdf",
        expires_on=date(2026, 12, 1),
    )

    result = expiry_reminders.run_expiry_reminder_job(today=today, reminder_months=6)

    assert result.candidate_certificates == 0
    assert private_calls == []


def test_expiry_reminders_exclude_certificates_without_expiry_date(empty_db, monkeypatch):
    _set_reminder_config(monkeypatch, enabled=True)
    private_calls, _ = _capture_email_calls(monkeypatch)
    today = date(2026, 5, 27)
    personnummer_hash = _create_active_user(
        empty_db,
        personnummer="19900303-1234",
        email="lisa@example.com",
        username="Lisa",
    )
    _store_certificate(
        empty_db,
        personnummer_hash=personnummer_hash,
        filename="utan-datum.pdf",
        expires_on=None,
    )

    result = expiry_reminders.run_expiry_reminder_job(today=today, reminder_months=6)

    assert result.candidate_certificates == 0
    assert private_calls == []


def test_expiry_reminders_exclude_already_expired_certificates(empty_db, monkeypatch):
    _set_reminder_config(monkeypatch, enabled=True)
    private_calls, supervisor_calls = _capture_email_calls(monkeypatch)
    today = date(2026, 5, 27)
    personnummer_hash = _create_active_user(
        empty_db,
        personnummer="19900304-1234",
        email="otto@example.com",
        username="Otto",
    )
    _store_certificate(
        empty_db,
        personnummer_hash=personnummer_hash,
        filename="utgatt.pdf",
        expires_on=date(2026, 5, 26),
    )

    result = expiry_reminders.run_expiry_reminder_job(today=today, reminder_months=6)

    assert result.candidate_certificates == 0
    assert private_calls == []
    assert supervisor_calls == []


def test_expiry_reminders_do_not_repeat_same_certificate_in_same_month(
    empty_db,
    monkeypatch,
):
    _set_reminder_config(monkeypatch, enabled=True)
    private_calls, _ = _capture_email_calls(monkeypatch)
    today = date(2026, 5, 27)
    personnummer_hash = _create_active_user(
        empty_db,
        personnummer="19900404-1234",
        email="maria@example.com",
        username="Maria",
    )
    _store_certificate(
        empty_db,
        personnummer_hash=personnummer_hash,
        filename="redan-pamind.pdf",
        expires_on=date(2026, 8, 10),
        last_reminder_month="2026-05",
    )

    result = expiry_reminders.run_expiry_reminder_job(today=today, reminder_months=6)

    assert result.candidate_certificates == 0
    assert result.skipped_current_month == 1
    assert private_calls == []


def test_expiry_reminders_skip_recently_sent_certificates_with_duplicate_guard(
    empty_db,
    monkeypatch,
):
    _set_reminder_config(monkeypatch, enabled=True)
    private_calls, _ = _capture_email_calls(monkeypatch)
    today = date(2026, 5, 27)
    now = datetime(2026, 5, 27, 9, 0, tzinfo=timezone.utc)
    personnummer_hash = _create_active_user(
        empty_db,
        personnummer="19900405-1234",
        email="elin@example.com",
        username="Elin",
    )
    _store_certificate(
        empty_db,
        personnummer_hash=personnummer_hash,
        filename="nyss-pamind.pdf",
        expires_on=date(2026, 8, 10),
        last_reminder_sent_at=now - timedelta(minutes=30),
    )

    result = expiry_reminders.run_expiry_reminder_job(
        today=today,
        reminder_months=6,
        duplicate_guard_minutes=60,
        now=now,
    )

    assert result.candidate_certificates == 0
    assert result.skipped_duplicate_guard == 1
    assert private_calls == []


def test_expiry_reminders_send_single_private_summary_email(empty_db, monkeypatch):
    _set_reminder_config(monkeypatch, enabled=True)
    private_calls, _ = _capture_email_calls(monkeypatch)
    today = date(2026, 5, 27)
    personnummer_hash = _create_active_user(
        empty_db,
        personnummer="19900505-1234",
        email="olle@example.com",
        username="Olle",
    )
    first_pdf_id = _store_certificate(
        empty_db,
        personnummer_hash=personnummer_hash,
        filename="forsta.pdf",
        expires_on=date(2026, 8, 10),
    )
    second_pdf_id = _store_certificate(
        empty_db,
        personnummer_hash=personnummer_hash,
        filename="andra.pdf",
        expires_on=date(2026, 9, 1),
    )

    result = expiry_reminders.run_expiry_reminder_job(today=today, reminder_months=6)

    assert result.sent_private_emails == 1
    assert len(private_calls) == 1
    assert len(private_calls[0]["expiring_certificates"]) == 2

    with empty_db.connect() as conn:
        rows = conn.execute(
            select(
                functions.user_pdfs_table.c.id,
                functions.user_pdfs_table.c.last_expiry_reminder_month,
                functions.user_pdfs_table.c.last_expiry_reminder_sent_at,
            ).where(functions.user_pdfs_table.c.id.in_((first_pdf_id, second_pdf_id)))
        ).fetchall()

    assert {row.id for row in rows} == {first_pdf_id, second_pdf_id}
    assert {row.last_expiry_reminder_month for row in rows} == {"2026-05"}
    assert all(row.last_expiry_reminder_sent_at is not None for row in rows)


@pytest.mark.parametrize("backend", ["empty_db", "admin_postgres"])
@pytest.mark.parametrize("change", ["address", "disable"])
def test_private_reminder_rechecks_settings_at_smtp_handoff(request, backend, monkeypatch, change):
    engine = request.getfixturevalue(backend)
    _set_reminder_config(monkeypatch, enabled=True)
    identity = _create_active_user(
        engine, personnummer="19900505-1234", email="olle@example.com", username="Olle",
    )
    _store_certificate(
        engine, personnummer_hash=identity, filename="truckkort.pdf", expires_on=date(2026, 8, 10),
    )
    with engine.connect() as conn:
        user = functions.users_table.c
        account = conn.execute(select(user.id, user.password)).one()
    owner = (account.id, identity)
    mail = expiry_reminders.email_service
    smtp = Mock()
    smtp.send_message.return_value = {}
    settings = mail.SMTPSettings("smtp.example.test", 465, "test", "test", 10, "me@example.test")
    monkeypatch.setattr(mail, "email_delivery_mode", lambda address: "smtp")
    monkeypatch.setattr(mail, "load_smtp_settings", lambda: settings)
    monkeypatch.setattr(mail, "open_smtp_connection", lambda *_: nullcontext(smtp))

    def set_enabled(enabled):
        account_reminders.save_preferences(
            owner, company=False, period="default", months="", enabled=enabled,
        )

    def run():
        return expiry_reminders.run_expiry_reminder_job(today=date(2026, 5, 27), reminder_months=6)

    with app.app_context():
        if change == "address":
            notices = Mock(return_value=True)
            monkeypatch.setattr(account_email_changes, "_send", notices)
            account_email_changes.request_for_owner(
                "private", owner, "ny@example.com", account.password,
            )
            token = next(call.args[1] for call in notices.call_args_list if not call.kwargs["owner"])
            smtp.login.side_effect = lambda *_: account_email_changes.confirm_link(token)
        else:
            smtp.login.side_effect = lambda *_: set_enabled(False)
        result = run()

    smtp.send_message.assert_not_called()
    assert result.skipped_changed == 1
    assert result.sent_private_emails == result.updated_certificates == 0
    smtp.login.side_effect = None
    if change == "disable":
        assert run().sent_private_emails == 0
        set_enabled(True)
    assert run().sent_private_emails == 1
    assert run().sent_private_emails == 0
    smtp.send_message.assert_called_once()
    expected = "ny@example.com" if change == "address" else "olle@example.com"
    assert smtp.send_message.call_args.kwargs["to_addrs"] == [expected]


@pytest.mark.parametrize("revoke_at_handoff", [False, True])
def test_expiry_reminders_send_single_company_summary_email_for_connected_users(
    empty_db, monkeypatch, revoke_at_handoff,
):
    _set_reminder_config(monkeypatch, enabled=True)
    _, supervisor_calls = _capture_email_calls(monkeypatch)
    today = date(2026, 5, 27)

    anna_hash = _create_active_user(
        empty_db,
        personnummer="19900606-1234",
        email="anna.foretag@example.com",
        username="Anna Andersson",
    )
    erik_hash = _create_active_user(
        empty_db,
        personnummer="19900707-1234",
        email="erik.foretag@example.com",
        username="Erik Eriksson",
    )
    supervisor_reference = _create_company_account(
        empty_db,
        email="foretag@example.com",
        company_name="Företag AB",
    )
    _connect_company_account(
        empty_db,
        supervisor_reference=supervisor_reference,
        personnummer_hash=anna_hash,
    )
    _connect_company_account(
        empty_db,
        supervisor_reference=supervisor_reference,
        personnummer_hash=erik_hash,
    )
    _store_certificate(
        empty_db,
        personnummer_hash=anna_hash,
        filename="anna.pdf",
        expires_on=date(2026, 8, 10),
    )
    _store_certificate(
        empty_db,
        personnummer_hash=erik_hash,
        filename="erik.pdf",
        expires_on=date(2026, 9, 15),
    )
    if revoke_at_handoff:
        send = expiry_reminders.email_service.send_supervisor_expiry_summary_email

        def revoke(*args, **kwargs):
            links = functions.supervisor_connections_table
            with empty_db.begin() as conn:
                conn.execute(links.delete().where(links.c.user_personnummer == erik_hash))
            return send(*args, **kwargs)

        monkeypatch.setattr(
            expiry_reminders.email_service, "send_supervisor_expiry_summary_email", revoke,
        )

    result = expiry_reminders.run_expiry_reminder_job(today=today, reminder_months=6)

    if revoke_at_handoff:
        assert result.skipped_changed == 1
        assert result.sent_supervisor_emails == 0
        assert not supervisor_calls
        return
    assert result.sent_supervisor_emails == 1
    assert len(supervisor_calls) == 1
    assert supervisor_calls[0]["company_name"] == "Företag AB"
    assert {entry["user_name"] for entry in supervisor_calls[0]["expiring_by_user"]} == {
        "Anna Andersson",
        "Erik Eriksson",
    }


def test_expiry_reminders_do_not_send_when_disabled(empty_db, monkeypatch):
    _set_reminder_config(monkeypatch, enabled=False)
    private_calls, supervisor_calls = _capture_email_calls(monkeypatch)
    today = date(2026, 5, 27)
    personnummer_hash = _create_active_user(
        empty_db,
        personnummer="19900808-1234",
        email="stina@example.com",
        username="Stina",
    )
    _store_certificate(
        empty_db,
        personnummer_hash=personnummer_hash,
        filename="disabled.pdf",
        expires_on=date(2026, 8, 10),
    )

    result = expiry_reminders.run_expiry_reminder_job(today=today, reminder_months=6)

    assert result == expiry_reminders.ReminderJobResult(0, 0, 0, 0, 0, 0, 0, 0)
    assert private_calls == []
    assert supervisor_calls == []


def test_expiry_reminders_report_invalid_private_email_reference(empty_db, monkeypatch):
    _set_reminder_config(monkeypatch, enabled=True)
    private_calls, supervisor_calls = _capture_email_calls(monkeypatch)
    errors = _capture_error_logs(monkeypatch)
    admin_calls = _capture_admin_report_emails(monkeypatch)
    today = date(2026, 5, 27)
    personnummer_hash = _create_active_user_with_raw_email(
        empty_db,
        personnummer="19901010-1234",
        email="fel@invalid",
        username="Felicia",
    )
    _store_certificate(
        empty_db,
        personnummer_hash=personnummer_hash,
        filename="felaktig-epost.pdf",
        expires_on=date(2026, 8, 10),
    )

    result = expiry_reminders.run_expiry_reminder_job(today=today, reminder_months=6)

    assert result.candidate_certificates == 1
    assert result.sent_private_emails == 0
    assert result.unresolved_private_recipients == 1
    assert private_calls == []
    assert supervisor_calls == []
    assert len(errors) == 1
    assert "Ogiltiga e-postadresser upptäcktes i utgångspåminnelsejobbet" in errors[0]
    assert "privatkonto" in errors[0]
    assert "f***@invalid" in errors[0]
    assert len(admin_calls) == 1
    assert admin_calls[0]["recipient"] == "admin@example.com"
    assert "Manuell uppfoljning" in admin_calls[0]["subject"]
    assert personnummer_hash in admin_calls[0]["body"]
    assert "fel@invalid" in admin_calls[0]["body"]
    assert "Felicia" in admin_calls[0]["body"]
    assert "felaktig-epost.pdf" in admin_calls[0]["body"]


def test_expiry_reminders_report_invalid_supervisor_email_reference(
    empty_db,
    monkeypatch,
):
    _set_reminder_config(monkeypatch, enabled=True)
    private_calls, supervisor_calls = _capture_email_calls(monkeypatch)
    errors = _capture_error_logs(monkeypatch)
    today = date(2026, 5, 27)
    personnummer_hash = _create_active_user(
        empty_db,
        personnummer="19901111-1234",
        email="giltig@example.com",
        username="Gillis",
    )
    supervisor_reference = _create_company_account_with_raw_email(
        empty_db,
        email="bolag@invalid",
        company_name="Bolag AB",
    )
    _connect_company_account(
        empty_db,
        supervisor_reference=supervisor_reference,
        personnummer_hash=personnummer_hash,
    )
    _store_certificate(
        empty_db,
        personnummer_hash=personnummer_hash,
        filename="foretag-fel.pdf",
        expires_on=date(2026, 8, 10),
    )

    result = expiry_reminders.run_expiry_reminder_job(today=today, reminder_months=6)

    assert result.candidate_certificates == 1
    assert result.sent_private_emails == 1
    assert result.sent_supervisor_emails == 0
    assert result.unresolved_supervisor_recipients == 1
    assert len(private_calls) == 1
    assert supervisor_calls == []
    assert len(errors) == 1
    assert "Ogiltiga e-postadresser upptäcktes i utgångspåminnelsejobbet" in errors[0]
    assert "företagskonto" in errors[0]
    assert "b***@invalid" in errors[0]


def test_normalize_admin_recipients_masks_invalid_logged_addresses(monkeypatch):
    monkeypatch.setenv("ADMIN_EMAIL", "admin@example.com, felicia@invalid")
    warnings = _capture_warning_logs(monkeypatch)

    recipients = expiry_reminders._normalize_admin_recipients()

    assert recipients == ["admin@example.com"]
    assert warnings == [
        "ADMIN_EMAIL innehaller en ogiltig adress som hoppas over: f***@invalid"
    ]
    assert "felicia@invalid" not in warnings[0]


def test_expiry_reminders_only_mark_month_after_all_recipients_succeed(
    empty_db,
    monkeypatch,
):
    _set_reminder_config(monkeypatch, enabled=True)
    private_calls, _ = _capture_email_calls(monkeypatch)
    today = date(2026, 5, 27)
    personnummer_hash = _create_active_user(
        empty_db,
        personnummer="19900909-1234",
        email="sam@example.com",
        username="Sam",
    )
    supervisor_reference = _create_company_account(
        empty_db,
        email="sam.foretag@example.com",
        company_name="Sam AB",
    )
    _connect_company_account(
        empty_db,
        supervisor_reference=supervisor_reference,
        personnummer_hash=personnummer_hash,
    )
    pdf_id = _store_certificate(
        empty_db,
        personnummer_hash=personnummer_hash,
        filename="sam.pdf",
        expires_on=date(2026, 8, 10),
    )

    def _failing_supervisor_email(*_args, **_kwargs):
        raise RuntimeError("smtp-fel")

    monkeypatch.setattr(
        expiry_reminders.email_service,
        "send_supervisor_expiry_summary_email",
        _failing_supervisor_email,
    )

    result = expiry_reminders.run_expiry_reminder_job(today=today, reminder_months=6)

    with empty_db.connect() as conn:
        row = conn.execute(
            select(functions.user_pdfs_table.c.last_expiry_reminder_month).where(
                functions.user_pdfs_table.c.id == pdf_id
            )
        ).first()

    assert len(private_calls) == 1
    assert result.failed_emails == 1
    assert row is not None
    assert row.last_expiry_reminder_month is None


def test_expiry_reminders_admin_report_resolves_hashed_company_email_lookup(
    empty_db,
    monkeypatch,
):
    _set_reminder_config(monkeypatch, enabled=True)
    admin_calls = _capture_admin_report_emails(monkeypatch)
    today = date(2026, 5, 27)
    personnummer_hash = _create_active_user(
        empty_db,
        personnummer="19900606-1234",
        email="tove@example.com",
        username="Tove",
    )
    supervisor_reference = "hashbolag@example.com"
    company_email = _create_company_account_with_raw_email(
        empty_db,
        email=functions.hash_value(supervisor_reference),
        company_name="Hashbolag AB",
    )
    _connect_company_account(
        empty_db,
        supervisor_reference=supervisor_reference,
        personnummer_hash=personnummer_hash,
    )
    _store_certificate(
        empty_db,
        personnummer_hash=personnummer_hash,
        filename="hashbolag.pdf",
        expires_on=date(2026, 8, 10),
    )

    _capture_email_calls(monkeypatch)

    def _failing_supervisor_email(*_args, **_kwargs):
        raise RuntimeError("smtp-fel")

    monkeypatch.setattr(
        expiry_reminders.email_service,
        "send_supervisor_expiry_notice",
        _failing_supervisor_email,
    )

    result = expiry_reminders.run_expiry_reminder_job(today=today, reminder_months=6)

    assert result.failed_emails == 1
    assert result.sent_supervisor_emails == 0
    assert len(admin_calls) == 1
    assert "Hashbolag AB" in admin_calls[0]["body"]
    assert company_email in admin_calls[0]["body"]
    assert "kunde inte hittas" not in admin_calls[0]["body"]


def test_expiry_reminders_send_admin_report_when_private_email_delivery_fails(
    empty_db,
    monkeypatch,
):
    _set_reminder_config(monkeypatch, enabled=True)
    admin_calls = _capture_admin_report_emails(monkeypatch)
    today = date(2026, 5, 27)
    personnummer_hash = _create_active_user(
        empty_db,
        personnummer="19901212-1234",
        email="nora@example.com",
        username="Nora",
    )
    _store_certificate(
        empty_db,
        personnummer_hash=personnummer_hash,
        filename="nora.pdf",
        expires_on=date(2026, 8, 10),
    )

    def _failing_private_email(*_args, delivery_guard, **_kwargs):
        with delivery_guard:
            raise RuntimeError("smtp-fel")

    monkeypatch.setattr(
        expiry_reminders.email_service,
        "send_certificate_expiry_summary_email",
        _failing_private_email,
    )
    monkeypatch.setattr(
        expiry_reminders.email_service,
        "send_supervisor_expiry_summary_email",
        lambda *_args, **_kwargs: None,
    )

    result = expiry_reminders.run_expiry_reminder_job(today=today, reminder_months=6)

    assert result.failed_emails == 1
    assert result.sent_private_emails == 0
    assert len(admin_calls) == 1
    assert admin_calls[0]["recipient"] == "admin@example.com"
    assert "RuntimeError: smtp-fel" in admin_calls[0]["body"]
    assert personnummer_hash in admin_calls[0]["body"]
    assert "Nora" in admin_calls[0]["body"]
    assert "nora@example.com" in admin_calls[0]["body"]
    assert "nora.pdf" in admin_calls[0]["body"]


# Copyright (c) Liam Suorsa and Mika Suorsa
