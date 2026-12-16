from concurrent.futures import ThreadPoolExecutor
from datetime import date, timedelta
from secrets import token_hex
from threading import Barrier

import pytest
from sqlalchemy import delete, func, insert, inspect, select, update

from functions import database as db
from functions import debug_data
from functions.admin_workspace.identity import authenticate
from functions.dates import add_months_to_date
from functions.hashing import hash_value
from functions.internal_activation import get_activation_status
from functions.organization_links import list_pending_organization_link_requests
from functions.outbound_mail import mail_deliveries_table, mail_problem_count_query
from functions.pdf_storage import get_user_pdfs
from functions.reminder_tracking import latest_expiry_reminder_run
from functions.supervisors import (
    get_supervisor_login_details_for_orgnr,
    list_user_link_requests,
    supervisor_has_access,
    verify_supervisor_credentials,
)
from functions.users import check_personnummer_password
from services.admin_work_companies import missing_billing_count_query
from services.admin_work_people import list_notes


def test_logins_permissions_and_certificates(debug_db, monkeypatch):
    class FixedDate(date):
        @classmethod
        def today(cls):
            return cls(2025, 8, 31)

    today = FixedDate.today()
    monkeypatch.setattr(debug_data, "date", FixedDate)
    assert debug_data.ensure_debug_data()
    password = debug_data.debug_start_password()
    assert password
    assert authenticate("debugadmin", password).display_name == "Alva Lind"
    assert authenticate("vilande", password) is None
    assert authenticate("test_admin", "test_password_123") is None
    logins = {endpoint: accounts for _, endpoint, accounts in debug_data.DEBUG_LOGINS}
    assert set(logins) == {"login", "supervisor_login", "login_admin"}
    for _, number in logins["login"]:
        assert check_personnummer_password(number, password)

    nora = hash_value("9001010017")
    johan = hash_value("8503050026")
    maja = hash_value("9406190034")
    elias = hash_value("9207120040")
    linn = hash_value("7810100052")
    for orgnr, allowed in (("5599900015", nora), ("5599900023", johan)):
        details = get_supervisor_login_details_for_orgnr(orgnr)
        assert details and verify_supervisor_credentials(details["email"], password)
        for person in (nora, johan, maja, elias, linn):
            assert supervisor_has_access(details["email_hash"], person, orgnr) == (
                person == allowed
            )
    [request] = list_pending_organization_link_requests("5599900015")
    assert request["user_personnummer"] == maja
    assert len(list_user_link_requests(elias)) == 1
    assert get_user_pdfs(linn) == []
    assert {pdf["filename"]: pdf["expires_on"] for pdf in get_user_pdfs(nora)} == {
        "Arbetsmiljö grund.pdf": add_months_to_date(today, 6),
        "HLR vuxen.pdf": today + timedelta(days=14),
        "HLR barn.pdf": today - timedelta(days=30),
        "Säkra lyft.pdf": None,
    }
    with debug_db.connect() as conn:
        documents = db.user_pdfs_table.c
        for content in conn.scalars(select(documents.content)):
            assert content.startswith(b"%PDF-")
            assert content.rstrip().endswith(b"%%EOF")
        imported = db.certificate_imports_table.c
        assert conn.scalar(
            select(documents.filename).where(
                documents.personnummer == johan,
                imported.id == documents.internal_import_id,
                imported.pdf_id == documents.id,
            )
        ) == "Fallskydd.pdf"


def test_admin_worklists_and_decisions(debug_db):
    debug_data.ensure_debug_data()
    with debug_db.connect() as conn:
        applications = db.application_requests_table.c
        assert set(conn.execute(select(applications.account_type, applications.status))) == {
            ("standard", "pending"), ("standard", "approved"),
            ("foretagskonto", "pending"), ("foretagskonto", "approved"),
            ("foretagskonto", "rejected"),
        }
        assert set(conn.scalars(select(db.pending_users_table.c.email))) == {
            "iris.ny@example.test", "amin.dahl@example.test",
        }
        imports = db.certificate_imports_table.c
        activation_id = conn.scalar(
            select(imports.activation_id).where(imports.activation_id.is_not(None))
        )
        assert get_activation_status(conn, activation_id) == (
            "misslyckat", "smtp_mottagare_avvisad",
        )
        operations = db.certificate_import_operations_table
        assert conn.scalar(select(func.count()).select_from(operations)) == 2
        assert conn.scalar(select(db.pending_supervisors_table.c.activation_token))
        assert conn.scalar(missing_billing_count_query()) == 1
        assert conn.scalar(mail_problem_count_query()) == 1
        assert set(conn.scalars(select(mail_deliveries_table.c.state))) == {"failed", "accepted"}
        assert conn.scalar(select(db.admin_audit_log_table.c.admin)) == "Alva Lind"
        companies = db.companies_table.c
        company_id = conn.scalar(select(companies.id).where(companies.orgnr == "5599900023"))
    [note] = list_notes("company", company_id)
    assert note["follow_up"] and "fakturareferens" in note["body"]
    assert latest_expiry_reminder_run(scheduled_only=True)["status"] == "failed"


def test_concurrent_start_and_restart_preserve_local_changes(debug_db):
    barrier = Barrier(2)

    def initialize():
        barrier.wait()
        return debug_data.ensure_debug_data()

    with ThreadPoolExecutor(max_workers=2) as threads:
        results = [threads.submit(initialize) for _ in range(2)]
        assert sorted(job.result() for job in results) == [False, True]

    secret = debug_data.debug_secret_key()
    assert len(secret) == 64
    password = debug_data.debug_start_password()
    assert password and password != secret
    users = db.users_table
    pdfs = db.user_pdfs_table
    with debug_db.begin() as conn:
        assert conn.scalar(select(func.count()).select_from(users)) == 5
        conn.execute(update(users).where(users.c.username == "Nora Ek").values(username="Nora Ås"))
        conn.execute(delete(pdfs).where(pdfs.c.filename == "HLR barn.pdf"))
        before = {
            table.name: conn.scalar(select(func.count()).select_from(table))
            for table in db.metadata.sorted_tables
        }
    db.reset_engine()
    db.create_database()
    assert not debug_data.ensure_debug_data()
    assert debug_data.debug_secret_key() == secret
    assert debug_data.debug_start_password() == password
    with db.get_engine().connect() as conn:
        assert conn.scalar(select(users.c.id).where(users.c.username == "Nora Ås"))
        assert not conn.scalar(select(pdfs.c.id).where(pdfs.c.filename == "HLR barn.pdf"))
        assert before == {
            table.name: conn.scalar(select(func.count()).select_from(table))
            for table in db.metadata.sorted_tables
        }


def test_each_debug_database_has_its_own_start_password(debug_db, tmp_path, monkeypatch):
    assert debug_data.ensure_debug_data()
    first = debug_data.debug_start_password()
    assert first

    db.reset_engine()
    monkeypatch.setattr(db, "APP_ROOT", str(tmp_path / "andra"))
    db.create_database()
    assert db.get_engine().url != debug_db.url
    assert debug_data.ensure_debug_data()
    second = debug_data.debug_start_password()
    assert second and second != first
    assert authenticate("debugadmin", second)
    assert authenticate("debugadmin", first) is None


def test_legacy_debug_marker_preserves_accounts_and_session_key(debug_db):
    secret = token_hex(32)
    users = db.users_table
    with debug_db.begin() as conn:
        conn.exec_driver_sql(
            "CREATE TABLE debug_initialization (id INTEGER PRIMARY KEY, secret_key TEXT NOT NULL)"
        )
        conn.exec_driver_sql(
            "INSERT INTO debug_initialization (id, secret_key) VALUES (1, ?)", (secret,),
        )
        conn.execute(insert(users).values(
            username="Lokalt namn", email="lokalt@example.test",
            personnummer=hash_value("9001010017"), password=token_hex(32),
        ))
        before = conn.execute(select(users)).one()

    assert not debug_data.ensure_debug_data()
    assert debug_data.debug_start_password() is None
    assert debug_data.debug_secret_key() == secret
    with debug_db.connect() as conn:
        assert conn.execute(select(users)).one() == before
        assert not conn.scalar(select(db.admin_accounts_table.c.id))
        assert not conn.scalar(select(db.supervisors_table.c.id))


def test_incomplete_initialization_is_rolled_back(debug_db, monkeypatch):
    def fail(_conn):
        raise RuntimeError("Avbruten start")

    with monkeypatch.context() as patch:
        patch.setattr(debug_data, "_create_links", fail)
        with pytest.raises(RuntimeError, match="Avbruten start"):
            debug_data.ensure_debug_data()
    with debug_db.connect() as conn:
        assert not conn.scalar(select(db.users_table.c.id))
        assert not conn.scalar(select(db.admin_accounts_table.c.id))
    assert debug_data.ensure_debug_data()


def test_debug_initialization_preserves_existing_visitor_counts(debug_db):
    day = date.today() - timedelta(days=1)
    stats = db.daily_visitors_table
    with debug_db.begin() as conn:
        conn.execute(insert(stats).values(day=day, visitors=123))
    assert debug_data.ensure_debug_data()
    assert not debug_data.ensure_debug_data()
    with debug_db.connect() as conn:
        assert conn.scalar(select(stats.c.visitors).where(stats.c.day == day)) == 123
        assert conn.scalar(select(func.count()).select_from(stats)) == 7
        assert conn.scalar(select(db.admin_accounts_table.c.id)) is not None


def test_preexisting_account_is_never_replaced(debug_db):
    person = hash_value("9001010017")
    with debug_db.begin() as conn:
        conn.execute(
            insert(db.users_table).values(
                username="Annan", email="annan@example.test", personnummer=person, password="-",
            )
        )
    with pytest.raises(RuntimeError, match="innehåller redan data"):
        debug_data.ensure_debug_data()
    with debug_db.connect() as conn:
        assert conn.execute(select(db.users_table.c.username)).scalar_one() == "Annan"
        assert not conn.scalar(select(db.user_pdfs_table.c.id))


def test_never_initializes_ordinary_database(empty_db, monkeypatch):
    assert not debug_data.ensure_debug_data()
    with pytest.raises(RuntimeError, match="avstängt"):
        debug_data.debug_secret_key()
    with pytest.raises(RuntimeError, match="avstängt"):
        debug_data.debug_start_password()
    monkeypatch.setenv("DEV_MODE", "true")
    monkeypatch.setattr(db, "get_engine", lambda: empty_db)
    with pytest.raises(RuntimeError, match="debugdatabasen"):
        debug_data.ensure_debug_data()
    with pytest.raises(RuntimeError, match="debugdatabasen"):
        debug_data.debug_secret_key()
    with pytest.raises(RuntimeError, match="debugdatabasen"):
        debug_data.debug_start_password()
    assert not inspect(empty_db).has_table("debug_initialization")
    with empty_db.connect() as conn:
        assert not conn.scalar(select(db.users_table.c.id))


# Copyright (c) Liam Suorsa and Mika Suorsa
