from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from queue import Queue
from smtplib import SMTPServerDisconnected
from threading import Event, local

import pytest
from sqlalchemy import delete, event, func, select, update

from sqlalchemy.exc import OperationalError

import functions
from functions import database, outbound_mail
from functions.database import (
    application_requests_table,
    companies_table,
    company_users_table,
    organization_link_requests_table,
    password_resets_table,
    pending_supervisors_table,
    pending_users_table,
    supervisor_connections_table,
    supervisors_table,
    users_table,
)
from functions.emails import service as email_service
from functions.internal_activation import queue_activation
from functions.users import admin_update_user_account_by_hash
from functions.hashing import hash_value
from services import admin_work_companies
from test_organization_link_decision_locking import (
    _POSTGRES_LOCK_HOLD_SECONDS,
    _wait_for_postgres_lock,
)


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


def _approved_company_application(engine, mailbox, *, active_login=False, legacy_login=False):
    if active_login or legacy_login:
        account_table = supervisors_table if active_login else pending_supervisors_table
        account_email = hash_value(mailbox) if legacy_login else mailbox
        values = {"name": "Äldre kontakt", "email": account_email}
        if active_login:
            values["password"] = "hashed"
        with engine.begin() as conn:
            conn.execute(account_table.insert().values(**values))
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
    with engine.begin() as conn:
        job_id = outbound_mail.queue_application_mail(
            conn, app_id, activated_account_needed=not active_login
        )
        assert job_id == outbound_mail.queue_application_mail(
            conn, app_id, activated_account_needed=not active_login
        )
    return app_id, job_id


@pytest.mark.parametrize("legacy_login", [False, True])
def test_smtp_failure_after_approval_can_retry_only_mail(empty_db, monkeypatch, legacy_login):
    mailbox = "kontakt@example.test"
    monkeypatch.setenv("DISABLE_EMAILS", "false")
    _app_id, job_id = _approved_company_application(empty_db, mailbox, legacy_login=legacy_login)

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


@pytest.mark.parametrize("invalid_relation", ["removed", "moved", "changed_address"])
@pytest.mark.parametrize("active_login", [False, True])
def test_company_application_retry_requires_the_original_login_and_company(
    empty_db, monkeypatch, invalid_relation, active_login
):
    mailbox = "kontakt@example.test"
    monkeypatch.setenv("DISABLE_EMAILS", "false")
    app_id, job_id = _approved_company_application(empty_db, mailbox, active_login=active_login)
    calls = []

    def refuse(email, _link):
        calls.append(email)
        raise email_service.EmailDeliveryError("smtp_mottagare_avvisad", "avvisat")

    send_method = "send_password_reset_email" if active_login else "send_creation_email"
    monkeypatch.setattr(email_service, send_method, refuse)
    assert outbound_mail.dispatch_mail(job_id, _url).state == "failed"
    row = _selected(job_id)
    assert row["retryable"] is True

    company_login = company_users_table.c.created_via_application_id == app_id
    with empty_db.begin() as conn:
        if invalid_relation == "removed":
            conn.execute(delete(company_users_table).where(company_login))
        elif invalid_relation == "moved":
            other_company_id = conn.scalar(
                companies_table.insert()
                .values(orgnr="5560160680", name="Annat företag")
                .returning(companies_table.c.id)
            )
            conn.execute(
                update(company_users_table)
                .where(company_login)
                .values(company_id=other_company_id)
            )
        else:
            conn.execute(
                update(company_users_table).where(company_login).values(email="ny@example.test")
            )

    assert _retry(job_id, row).state == "changed"
    new_preflight = _selected(job_id)
    assert new_preflight["status"] == "obsolete"
    assert new_preflight["retryable"] is False
    assert new_preflight["attempts"] == 1
    assert calls == [mailbox]


def test_approved_application_email_checks_the_selected_active_login(
    empty_db, monkeypatch,
):
    monkeypatch.setenv("DISABLE_EMAILS", "false")
    mailbox = "kontakt@example.test"
    app_id, job_id = _approved_company_application(empty_db, mailbox, active_login=True)
    current_address = "senare.kontakt@example.test"
    with empty_db.begin() as conn:
        login = company_users_table.c
        company_id = conn.scalar(
            select(login.company_id).where(login.created_via_application_id == app_id)
        )
        conn.execute(supervisors_table.insert().values(
            email=hash_value(current_address), name="Senare inloggning", password="hashed",
        ))
        conn.execute(company_users_table.insert().values(
            company_id=company_id, email=current_address, role="foretagskonto",
            name="Senare inloggning",
        ))
    calls = []

    def send(email, link):
        calls.append((email, link))
        return True

    monkeypatch.setattr(email_service, "send_password_reset_email", send)
    assert outbound_mail.dispatch_mail(job_id, _url).state == "obsolete"
    assert not calls


@pytest.mark.parametrize("remove_login", [False, True], ids=["correct-address", "delete-login"])
@pytest.mark.parametrize("active_login", [False, True], ids=["activation", "reset"])
@pytest.mark.parametrize("database_fixture", ["empty_db", "admin_postgres"], ids=["sqlite", "postgres"])
def test_company_application_retry_serializes_company_login_change(
    request, monkeypatch, database_fixture, remove_login, active_login,
):
    engine = request.getfixturevalue(database_fixture)
    postgres = engine.dialect.name == "postgresql"
    mailbox = "kontakt@example.test"
    corrected = "rattad@example.test"
    unrelated_address = "andra.rattad@example.test"
    app_id, job_id = _approved_company_application(engine, mailbox, active_login=active_login)
    memberships = company_users_table.c
    with engine.connect() as conn:
        company_id = conn.scalar(select(memberships.company_id).where(
            memberships.created_via_application_id == app_id,
        ))
    company = admin_work_companies.get_company(company_id)
    assert company is not None
    (login,) = company["logins"]
    unrelated_id = admin_work_companies.create_company({
        "orgnr": "5560160680", "name": "Annat företag", "login_name": "Testkontakt",
        "email": "andra@example.test", "invoice_address": "Testgatan 2",
        "invoice_contact": "Testkontakt", "invoice_reference": "Testreferens",
    }, actor=1)
    unrelated = admin_work_companies.get_company(unrelated_id)
    assert unrelated is not None
    (unrelated_login,) = unrelated["logins"]

    sending = Event()
    release = Event()
    calls = []

    def smtp(email, _link):
        calls.append(email)
        if len(calls) == 2:
            sending.set()
            assert release.wait(timeout=_POSTGRES_LOCK_HOLD_SECONDS if postgres else 20)
        raise email_service.EmailDeliveryError("smtp_mottagare_avvisad", "Syntetiskt avvisat")

    def block_real_transport(*_args, **_kwargs):
        pytest.fail("Testet får inte öppna en SMTP-anslutning.")

    monkeypatch.setenv("DISABLE_EMAILS", "false")
    send_method = "send_password_reset_email" if active_login else "send_creation_email"
    monkeypatch.setattr(email_service, send_method, smtp)
    monkeypatch.setattr(email_service, "open_smtp_connection", block_real_transport)
    assert outbound_mail.dispatch_mail(job_id, _url).state == "failed"
    preview = _selected(job_id)
    assert preview["retryable"] is True

    editor = local()
    editor_backend = Queue()
    lock_companies = admin_work_companies._lock_companies

    def record_editor_backend(conn, *ids):
        if getattr(editor, "observe_lock", False):
            editor_backend.put(conn.scalar(select(func.pg_backend_pid())))
        return lock_companies(conn, *ids)

    if postgres:
        monkeypatch.setattr(admin_work_companies, "_lock_companies", record_editor_backend)

    def edit_affected_company():
        editor.observe_lock = True
        if remove_login:
            admin_work_companies.delete_login(
                company_id, login["id"], actor=1, version=login["version"],
            )
        else:
            admin_work_companies.update_login(
                company_id, login["id"], {"name": login["name"], "email": corrected},
                actor=1, version=login["version"],
            )

    with ThreadPoolExecutor(max_workers=3) as pool:
        send = pool.submit(_retry, job_id, preview)
        try:
            assert sending.wait(timeout=5)
            edit = pool.submit(edit_affected_company)
            if postgres:
                backend_pid = editor_backend.get(timeout=5)
                assert _wait_for_postgres_lock(engine, backend_pid, lock_type=None, decision=edit)
            else:
                with pytest.raises(admin_work_companies.CompanyError) as rejected:
                    edit.result(timeout=5)
                assert rejected.value.status == 409
            other_edit = pool.submit(
                admin_work_companies.update_login,
                unrelated_id, unrelated_login["id"],
                {"name": unrelated_login["name"], "email": unrelated_address},
                actor=1, version=unrelated_login["version"],
            )
            other_edit.result(timeout=5)
            if postgres:
                assert not edit.done()
        finally:
            release.set()
        assert send.result(timeout=5).state == "failed"
        if postgres:
            edit.result(timeout=5)
        else:
            pool.submit(edit_affected_company).result(timeout=5)

    with engine.connect() as conn:
        assert conn.scalar(select(memberships.email).where(memberships.id == login["id"])) == (
            None if remove_login else corrected
        )
        assert conn.scalar(select(memberships.email).where(
            memberships.id == unrelated_login["id"],
        )) == unrelated_address
        assert conn.scalar(select(application_requests_table.c.status).where(
            application_requests_table.c.id == app_id,
        )) == "approved"

    after_edit = _selected(job_id)
    assert after_edit["status"] == "obsolete"
    assert after_edit["retryable"] is False
    assert after_edit["attempts"] == 2
    assert _retry(job_id, {**preview, "attempts": after_edit["attempts"]}).state == "changed"
    assert calls == [mailbox, mailbox]


def test_postgres_company_mail_does_not_send_when_a_change_owns_a_required_row(
    admin_postgres, monkeypatch,
):
    mailbox = "kontakt@example.test"
    app_id, job_id = _approved_company_application(admin_postgres, mailbox)
    lock_target = outbound_mail._lock_company_application_target
    observed_codes = []

    def lock_during_correction(conn, row):
        # Låt ändringen äga kopplingsraden precis när utskicket ska ta låset.
        with admin_postgres.begin() as editor:
            editor.execute(
                update(company_users_table)
                .where(company_users_table.c.created_via_application_id == app_id)
                .values(email="rattad@example.test")
            )
            with pytest.raises(OperationalError) as conflict:
                lock_target(conn, row)
            error = conflict.value
            observed_codes.append(getattr(error.orig, "sqlstate", getattr(error.orig, "pgcode", None)))
        raise error

    def unexpected_send(*_args, **_kwargs):
        pytest.fail("En pågående rättning måste stoppa SMTP-anropet.")

    monkeypatch.setenv("DISABLE_EMAILS", "false")
    monkeypatch.setattr(email_service, "send_creation_email", unexpected_send)
    monkeypatch.setattr(email_service, "open_smtp_connection", unexpected_send)
    monkeypatch.setattr(outbound_mail, "_lock_company_application_target", lock_during_correction)
    assert outbound_mail.dispatch_mail(job_id, _url).state == "failed"
    assert observed_codes == ["55P03"]
    assert _selected(job_id)["status"] == "obsolete"


def test_expired_sqlite_company_claim_is_uncertain_without_sending(empty_db, monkeypatch):
    _app_id, job_id = _approved_company_application(empty_db, "kontakt@example.test")
    prepare_link = outbound_mail._prepare_link

    def prepare_with_expired_claim(conn, row, target, url):
        deliveries = outbound_mail.mail_deliveries_table
        before_lease = datetime.now(timezone.utc) - 2 * outbound_mail.RUNNING_TIMEOUT
        conn.execute(update(deliveries).where(deliveries.c.id == row.id).values(
            last_attempt_at=before_lease,
        ))
        return prepare_link(conn, row, target, url)

    def unexpected_send(*_args, **_kwargs):
        pytest.fail("Ett passerat sändningsanspråk måste stoppa SMTP-anropet.")

    monkeypatch.setenv("DISABLE_EMAILS", "false")
    monkeypatch.setattr(email_service, "send_creation_email", unexpected_send)
    monkeypatch.setattr(email_service, "open_smtp_connection", unexpected_send)
    monkeypatch.setattr(outbound_mail, "_prepare_link", prepare_with_expired_claim)
    assert outbound_mail.dispatch_mail(job_id, _url).state == "uncertain"
    assert not _selected(job_id)["retryable"]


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


@pytest.mark.parametrize("disabled, admin_only", [("true", "false"), ("false", "true")])
def test_disabled_mail_creates_neither_link_nor_accepted_outcome(
    empty_db, monkeypatch, disabled, admin_only,
):
    monkeypatch.setenv("DISABLE_EMAILS", disabled)
    monkeypatch.setenv("EMAILS_ADMIN_ONLY", admin_only)
    monkeypatch.setenv("ADMIN_EMAIL", "admin@example.test")
    _account_id, job_id = _private_reset(empty_db)
    assert outbound_mail.dispatch_mail(job_id, _url).state == "disabled"
    assert _selected(job_id)["status"] == "disabled"
    with empty_db.connect() as conn:
        assert conn.scalar(select(func.count()).select_from(password_resets_table)) == 0


@pytest.mark.parametrize("database_fixture", ["empty_db", "admin_postgres"], ids=["sqlite", "postgres"])
def test_corrected_address_can_use_new_job_after_failed_attempts_are_exhausted(request, database_fixture):
    engine = request.getfixturevalue(database_fixture)
    original_email = "forsta@example.test"
    assert functions.admin_create_user(original_email, "Testperson", "9001011234")
    with engine.begin() as conn:
        account = conn.execute(select(pending_users_table)).one()
        old_job = outbound_mail.queue_account_mail(
            conn, "private_activation", account.id, request_key="previous",
        )
        deliveries = outbound_mail.mail_deliveries_table
        conn.execute(update(deliveries).where(deliveries.c.id == old_job).values(
            state="failed", attempts=outbound_mail.MAX_ATTEMPTS,
        ))

    changed, _, _ = admin_update_user_account_by_hash(
        account.personnummer, "korrigerad@example.test", account.username,
    )
    assert changed
    with engine.begin() as conn:
        new_job = outbound_mail.queue_account_mail(
            conn, "private_activation", account.id, request_key="corrected",
        )

    assert new_job != old_job
    assert _selected(old_job)["status"] == "obsolete"
    assert _selected(new_job)["status"] == "queued"
    assert _selected(new_job)["attempts"] == 0


def _organization_link_request(engine, *, approved=False, legacy_connection=False):
    person = hash_value("9001011234")
    manager = "foretag@example.test"
    manager_reference = hash_value(manager)
    with engine.begin() as conn:
        company_id = conn.scalar(
            companies_table.insert()
            .values(orgnr="5569668337", name="Testföretaget")
            .returning(companies_table.c.id)
        )
        conn.execute(
            company_users_table.insert().values(
                company_id=company_id, role="foretagskonto", name="Testföretaget", email=manager
            )
        )
        conn.execute(
            supervisors_table.insert().values(
                name="Testföretaget", email=manager_reference, password="hashed"
            )
        )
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
                status="approved" if approved else "pending",
                handled_by_supervisor_email=manager_reference if approved else None,
            )
            .returning(organization_link_requests_table.c.id)
        )
        if approved:
            conn.execute(
                supervisor_connections_table.insert().values(
                    user_personnummer=person,
                    supervisor_email=manager if legacy_connection else manager_reference,
                )
            )
    return company_id, request_id


def _approved_organization_link(engine, *, legacy_connection=False):
    _company_id, request_id = _organization_link_request(
        engine, approved=True, legacy_connection=legacy_connection,
    )
    with engine.begin() as conn:
        return outbound_mail.queue_organization_link_mail(conn, request_id, approved=True)


@pytest.mark.parametrize(
    ("decide", "status"),
    [
        (functions.approve_organization_link_request, "approved"),
        (functions.reject_organization_link_request, "rejected"),
    ],
)
@pytest.mark.parametrize("first_failed", [False, True])
def test_reused_organization_request_id_gets_a_separate_decision_mail(
    empty_db, monkeypatch, decide, status, first_failed,
):
    monkeypatch.setenv("DISABLE_EMAILS", "false")
    _, request_id = _organization_link_request(empty_db)
    messages = []

    def send(email, _company):
        messages.append(email)
        if first_failed and len(messages) == 1:
            raise email_service.EmailDeliveryError("smtp_mottagare_avvisad", "avvisat")
        return True

    def decide_and_queue():
        success, result, outcome = decide(
            request_id, hash_value("foretag@example.test"), "5569668337",
            queue_mail=outbound_mail.queue_organization_link_mail,
        )
        assert success and outcome == status
        with empty_db.begin() as conn:
            assert result["mail_id"] == outbound_mail.queue_organization_link_mail(
                conn, request_id, approved=status == "approved",
            )
        return result["mail_id"]

    monkeypatch.setattr(email_service, f"send_organization_link_{status}_email", send)
    old_job = decide_and_queue()
    assert outbound_mail.dispatch_mail(old_job, _url).state == (
        "failed" if first_failed else "accepted"
    )
    preview = _selected(old_job)
    assert functions.admin_delete_user_account("9001011234")[0]
    functions.register_standard_account("Ny person", "ny@example.test", "9001011235", "5569668337")
    with empty_db.connect() as conn:
        assert conn.scalar(select(organization_link_requests_table.c.id)) == request_id

    new_job = decide_and_queue()
    assert new_job != old_job
    assert _selected(old_job)["recipient"] is None
    if first_failed:
        assert _retry(old_job, preview).state == "changed"
        assert _selected(old_job)["status"] == "obsolete"
    assert outbound_mail.dispatch_mail(new_job, _url).state == "accepted"
    assert messages == ["test@example.test", "ny@example.test"]


@pytest.mark.parametrize("engine_fixture", ["empty_db", "admin_postgres"])
def test_link_decision_upgrade_never_retargets_legacy_jobs(request, engine_fixture):
    engine = request.getfixturevalue(engine_fixture)
    _, request_id = _organization_link_request(engine, approved=True)
    versions = database.schema_migrations_table
    with engine.begin() as conn:
        conn.exec_driver_sql("ALTER TABLE organization_link_requests DROP COLUMN request_generation")
        conn.execute(delete(versions).where(
            versions.c.version == "0036_organization_request_generation",
        ))
        old_job = outbound_mail._insert_job(conn, "organization_link_approved", request_id, "decision")

    database.run_migrations(engine)
    assert _selected(old_job)["status"] == "obsolete"
    with engine.begin() as conn:
        new_job = outbound_mail.queue_organization_link_mail(conn, request_id, approved=True)
    database.run_migrations(engine)
    assert _selected(old_job)["recipient"] is None
    assert _selected(new_job)["retryable"] is True


def test_approval_mail_requires_a_relation_the_selected_portal_can_read(
    empty_db, monkeypatch,
):
    monkeypatch.setenv("DISABLE_EMAILS", "false")
    job_id = _approved_organization_link(empty_db, legacy_connection=True)
    calls = []

    def send(email, company):
        calls.append((email, company))
        return True

    monkeypatch.setattr(email_service, "send_organization_link_approved_email", send)
    assert outbound_mail.dispatch_mail(job_id, _url).state == "obsolete"
    assert not calls


@pytest.mark.parametrize("removed_relation", ["connection", "company_login", "supervisor"])
def test_approval_mail_cannot_be_retried_after_company_link_is_invalidated(
    empty_db, monkeypatch, removed_relation
):
    monkeypatch.setenv("DISABLE_EMAILS", "false")
    job_id = _approved_organization_link(empty_db)
    calls = []

    def refuse(email, company):
        calls.append((email, company))
        raise email_service.EmailDeliveryError("smtp_mottagare_avvisad", "avvisat")

    monkeypatch.setattr(email_service, "send_organization_link_approved_email", refuse)
    assert outbound_mail.dispatch_mail(job_id, _url).state == "failed"
    row = _selected(job_id)
    assert row["retryable"] is True
    table = {
        "connection": supervisor_connections_table,
        "company_login": company_users_table,
        "supervisor": supervisors_table,
    }[removed_relation]
    with empty_db.begin() as conn:
        conn.execute(delete(table))
    assert _retry(job_id, row).state == "changed"
    new_preflight = _selected(job_id)
    assert new_preflight["status"] == "obsolete"
    assert new_preflight["retryable"] is False
    assert new_preflight["attempts"] == 1
    assert calls == [("test@example.test", "Testföretaget")]


def test_organization_link_retry_requires_confirmation_of_new_private_address(
    empty_db, monkeypatch
):
    monkeypatch.setenv("DISABLE_EMAILS", "false")
    job_id = _approved_organization_link(empty_db)
    messages = []

    def send(email, _company):
        messages.append(email)
        if len(messages) == 1:
            raise email_service.EmailDeliveryError("smtp_mottagare_avvisad", "avvisat")
        return True

    monkeypatch.setattr(email_service, "send_organization_link_approved_email", send)
    assert outbound_mail.dispatch_mail(job_id, _url).state == "failed"
    old_preflight = _selected(job_id)
    with empty_db.begin() as conn:
        conn.execute(update(users_table).values(email="ny@example.test"))

    assert _retry(job_id, old_preflight).state == "changed"
    new_preflight = _selected(job_id)
    assert new_preflight["attempts"] == 1
    assert new_preflight["recipient_version"] != old_preflight["recipient_version"]
    assert _retry(job_id, new_preflight).state == "accepted"
    assert messages == ["test@example.test", "ny@example.test"]


def test_mail_for_legacy_request_remains_valid_until_request_is_replaced(empty_db, monkeypatch):
    monkeypatch.setenv("DISABLE_EMAILS", "false")
    sent_to = []

    def send(email, _company):
        sent_to.append(email)
        if len(sent_to) == 1:
            raise email_service.EmailDeliveryError("smtp_mottagare_avvisad", "avvisat")
        return True

    monkeypatch.setattr(email_service, "send_organization_link_rejected_email", send)
    _, request_id = _organization_link_request(empty_db)
    requests = organization_link_requests_table
    kind = "organization_link_rejected"
    with empty_db.begin() as conn:
        conn.execute(
            requests.update().where(requests.c.id == request_id)
            .values(status="rejected", request_generation=None)
        )
        # Återskapa ett köat mejl med samma nyckel som före migreringen.
        unbound = conn.execute(outbound_mail.mail_deliveries_table.insert().values(
            kind=kind, object_id=request_id, account_binding=None, state="queued", attempts=0,
            operation_key=hash_value(f"outbound-mail:{kind}:{request_id}:decision"),
        )).inserted_primary_key[0]
        old_job = outbound_mail.queue_organization_link_mail(conn, request_id, approved=False)
        assert old_job != unbound
        assert old_job == outbound_mail.queue_organization_link_mail(
            conn, request_id, approved=False,
        )

    assert _selected(unbound)["status"] == "obsolete"
    assert _selected(unbound)["recipient"] is None
    assert not _selected(unbound)["retryable"]
    database.run_migrations(empty_db)
    assert outbound_mail.dispatch_mail(old_job, _url).state == "failed"
    previous = _selected(old_job)
    assert previous["retryable"]
    with empty_db.begin() as conn:
        conn.execute(
            requests.update().where(requests.c.id == request_id)
            .values(request_generation="b" * 32, updated_at=requests.c.updated_at)
        )
        new_job = outbound_mail.queue_organization_link_mail(conn, request_id, approved=False)
    assert new_job != old_job
    assert _retry(old_job, previous).state == "changed"
    assert _selected(old_job)["status"] == "obsolete"
    assert outbound_mail.dispatch_mail(new_job, _url).state == "accepted"
    assert sent_to == ["test@example.test", "test@example.test"]


@pytest.mark.parametrize("accepted", [False, True])
def test_link_mail_follows_the_request_when_sqlite_reuses_an_id(
    empty_db, monkeypatch, accepted,
):
    monkeypatch.setenv("DISABLE_EMAILS", "false")
    sent_to = []

    def send(email, _company):
        sent_to.append(email)
        if not accepted and len(sent_to) == 1:
            raise email_service.EmailDeliveryError("smtp_mottagare_avvisad", "avvisat")
        return True

    monkeypatch.setattr(email_service, "send_organization_link_rejected_email", send)
    table = organization_link_requests_table

    def queue(name, email):
        with empty_db.begin() as conn:
            conn.execute(users_table.insert().values(
                username=name, email=email, password="testhash", personnummer=name,
            ))
            request_id = conn.execute(table.insert().values(
                orgnr_normalized="5569668337", user_personnummer=name, user_name=name,
                user_email=email, status="rejected",
            )).inserted_primary_key[0]
            job_id = outbound_mail.queue_organization_link_mail(conn, request_id, approved=False)
            assert job_id == outbound_mail.queue_organization_link_mail(
                conn, request_id, approved=False,
            )
        return request_id, job_id

    first, old_job = queue("Anna", "anna@example.test")
    result = outbound_mail.dispatch_mail(old_job, _url)
    assert result.state == ("accepted" if accepted else "failed")
    previous = _selected(old_job)
    with empty_db.begin() as conn:
        conn.execute(delete(table).where(table.c.id == first))
    second, new_job = queue("Bo", "bo@example.test")
    assert second == first
    assert old_job != new_job
    assert _selected(old_job)["recipient"] is None
    if not accepted:
        assert _retry(old_job, previous).state == "changed"
        assert not _selected(old_job)["retryable"]
    assert outbound_mail.dispatch_mail(new_job, _url).state == "accepted"
    assert outbound_mail.dispatch_mail(new_job, _url).state == "accepted"
    assert sent_to == ["anna@example.test", "bo@example.test"]


def test_admin_organization_link_mail_requires_the_matching_approval_event(empty_db, monkeypatch):
    monkeypatch.setenv("DISABLE_EMAILS", "false")
    company_id, request_id = _organization_link_request(empty_db)
    job_id = admin_work_companies.resolve_request(
        company_id,
        "person",
        request_id,
        actor=5,
        decision="approve",
        reason="Dokumenterat godkännande",
        queue_mail=outbound_mail.queue_organization_link_mail,
    )
    assert job_id is not None
    calls = []

    def refuse(email, company):
        calls.append((email, company))
        raise email_service.EmailDeliveryError("smtp_mottagare_avvisad", "avvisat")

    monkeypatch.setattr(email_service, "send_organization_link_approved_email", refuse)
    assert outbound_mail.dispatch_mail(job_id, _url).state == "failed"
    preview = _selected(job_id)
    assert preview["retryable"] is True

    request = organization_link_requests_table.c
    with empty_db.begin() as conn:
        handled = conn.execute(
            select(request.status, request.handled_by_supervisor_email, request.handled_at)
            .where(request.id == request_id)
        ).one()
        assert handled.status == "approved"
        assert handled.handled_by_supervisor_email is None
        assert handled.handled_at is not None
        conn.execute(
            update(organization_link_requests_table)
            .where(request.id == request_id)
            .values(handled_at=handled.handled_at + timedelta(seconds=1))
        )

    assert _retry(job_id, preview).state == "changed"
    new_preview = _selected(job_id)
    assert new_preview["status"] == "obsolete"
    assert new_preview["retryable"] is False
    assert new_preview["attempts"] == 1
    assert calls == [("test@example.test", "Testföretaget")]


@pytest.mark.parametrize("db_fixture", ["empty_db", "admin_postgres"], ids=["sqlite", "postgresql"])
def test_history_batches_account_and_application_queries(request, db_fixture):
    db = request.getfixturevalue(db_fixture)
    _private_reset(db)
    with db.begin() as conn:
        for index in range(10):
            address = f"kund{index}@example.test"
            account_id = conn.scalar(pending_users_table.insert().values(
                username="Kund", personnummer=hash_value(str(index)), email=address,
            ).returning(pending_users_table.c.id))
            outbound_mail.queue_account_mail(
                conn, "private_activation", account_id, request_key=f"test-{index}",
            )
            if index == 0:
                queue_activation(conn, account_id)
            elif index == 1:
                conn.execute(delete(pending_users_table).where(pending_users_table.c.id == account_id))
            application_id = conn.scalar(application_requests_table.insert().values(
                account_type="foretagskonto", name="Kontakt", email=address,
                orgnr_normalized=f"556000000{index}", company_name="Testföretaget",
            ).returning(application_requests_table.c.id))
            outbound_mail.queue_application_received_mail(conn, application_id)

    queries = []

    def record_query(_conn, _cursor, statement, *_args):
        queries.append(statement)

    event.listen(db, "before_cursor_execute", record_query)
    try:
        rows, total = outbound_mail.list_mail_history()
    finally:
        event.remove(db, "before_cursor_execute", record_query)

    # Antal, sida, ansökningar och de två berörda kontotabellerna.
    assert len(queries) <= 5
    assert total == len(rows) == 21
    assert sum(row["status"] == "obsolete" for row in rows) == 2
    for row in rows:
        current = _selected(row["id"])
        for field in ("recipient", "status", "retryable", "error"):
            assert row[field] == current[field]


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
