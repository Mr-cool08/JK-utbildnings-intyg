from concurrent.futures import ThreadPoolExecutor
from queue import Queue
from secrets import token_urlsafe
from threading import Event, local
from time import monotonic, sleep

import pytest
from sqlalchemy import event, select, text

from app import app
from functions.database import (
    companies_table,
    company_users_table,
    organization_link_requests_table,
    pending_users_table,
    supervisor_connections_table,
    supervisor_link_requests_table,
    supervisors_table,
    user_pdfs_table,
    users_table,
)
from functions.hashing import hash_password, hash_value
from functions.organization_links import (
    approve_organization_link_request,
    register_standard_account,
    reject_organization_link_request,
)
from functions.outbound_mail import mail_deliveries_table, queue_organization_link_mail
from functions.supervisors import (
    create_supervisor_link_request,
    supervisor_activate_account,
    user_accept_link_request,
)
from admin_test_helpers import activate_private_test_account
from services import admin_work_companies as companies
from services import admin_work_people as people


ORGNR = "556966-8337"
ADDRESS = "kontakt@example.test"
PERSONNUMMER = "9001011234"
DECISIONS = (
    (approve_organization_link_request, "approved"),
    (reject_organization_link_request, "rejected"),
)


def _company_with_active_login():
    company_id = companies.create_company(
        {
            "orgnr": ORGNR,
            "name": "Exempelbolag",
            "email": ADDRESS,
            "login_name": "Testkontakt",
            "invoice_address": "Exempelgatan 1",
            "invoice_contact": "Testkontakt",
            "invoice_reference": "Prov",
        },
        actor=1,
    )
    assert supervisor_activate_account(ADDRESS, "Tillfälligt testlösenord 1")
    company = companies.get_company(company_id)
    assert company is not None
    return company


def _pending_request(engine):
    company = _company_with_active_login()
    registered = register_standard_account(
        "Testperson", "person@example.test", PERSONNUMMER, ORGNR,
    )
    with engine.connect() as conn:
        request_id = conn.execute(
            select(organization_link_requests_table.c.id).where(
                organization_link_requests_table.c.user_personnummer
                == registered["personnummer_hash"],
            )
        ).scalar_one()
    return company, company["logins"][0], request_id


def _company_requested_link():
    company = _company_with_active_login()
    registered = register_standard_account("Testperson", "person@example.test", PERSONNUMMER)
    personnummer_hash = registered["personnummer_hash"]
    assert activate_private_test_account("Tillfälligt privatlösenord 1", personnummer_hash)
    assert create_supervisor_link_request(ADDRESS, PERSONNUMMER) == (True, "created")
    return company, personnummer_hash


def test_private_portal_accepts_company_requested_link(empty_db):
    _, personnummer_hash = _company_requested_link()

    assert user_accept_link_request(personnummer_hash, ADDRESS)

    with empty_db.connect() as conn:
        connection = conn.execute(select(supervisor_connections_table)).one()
        assert connection.user_personnummer == personnummer_hash
        assert connection.supervisor_email == ADDRESS
        assert conn.scalar(select(supervisor_link_requests_table.c.id)) is None


@pytest.mark.parametrize("company_decides", (False, True), ids=("private", "company"))
def test_portal_approval_keeps_request_when_private_identity_conflicts(empty_db, company_decides):
    if company_decides:
        _, login, request_id = _pending_request(empty_db)
        request_table = organization_link_requests_table
        duplicate_table = users_table
        extra_columns = {"password": hash_password("Tillfälligt testlösenord 2")}
    else:
        _company_requested_link()
        request_table = supervisor_link_requests_table
        duplicate_table = pending_users_table
        extra_columns = {}
    with empty_db.begin() as conn:
        original_request = conn.execute(select(request_table)).one()
        conn.execute(
            duplicate_table.insert().values(
                username="Avvikande äldre konto",
                email="annan@example.test",
                personnummer=original_request.user_personnummer,
                **extra_columns,
            )
        )

    if company_decides:
        assert approve_organization_link_request(
            request_id, ADDRESS, ORGNR, supervisor_id=login["supervisor_id"]
        ) == (False, None, "missing_user")
    else:
        assert not user_accept_link_request(original_request.user_personnummer, ADDRESS)

    with empty_db.connect() as conn:
        assert conn.execute(select(request_table)).one() == original_request
        assert conn.scalar(select(supervisor_connections_table.c.id)) is None


@pytest.mark.parametrize(("decide", "status"), DECISIONS, ids=("approve", "reject"))
def test_portal_decides_pending_request_for_current_supervisor(empty_db, decide, status):
    _, login, request_id = _pending_request(empty_db)

    success, payload, result = decide(
        request_id, ADDRESS, ORGNR, supervisor_id=login["supervisor_id"],
        queue_mail=queue_organization_link_mail,
    )

    assert success and result == status
    assert payload is not None
    assert payload["id"] == str(request_id)
    with empty_db.connect() as conn:
        request = conn.execute(select(organization_link_requests_table)).one()
        assert request.status == status
        assert request.handled_by_supervisor_email == ADDRESS
        job = conn.execute(select(mail_deliveries_table)).one()
        assert payload["mail_id"] == job.id
        assert job.object_id == request_id
        assert job.kind == f"organization_link_{status}"
        assert job.state == "queued"
        assert bool(conn.execute(select(supervisor_connections_table.c.id)).first()) == (
            status == "approved"
        )


@pytest.mark.parametrize("separate_owner", [False, True])
def test_portal_approval_creates_readable_reference_with_old_plaintext_link(empty_db, separate_owner):
    company, login, request_id = _pending_request(empty_db)
    active_reference = hash_value(ADDRESS)
    with empty_db.begin() as conn:
        identity = conn.scalar(select(organization_link_requests_table.c.user_personnummer))
        conn.execute(supervisors_table.update().where(
            supervisors_table.c.id == login["supervisor_id"],
        ).values(email=active_reference))
        if separate_owner:
            conn.execute(company_users_table.update().where(
                company_users_table.c.company_id == company["id"],
            ).values(email=active_reference))
            second_company = conn.execute(companies_table.insert().values(
                name="Annat exempelföretag", orgnr="5560160680",
            )).inserted_primary_key[0]
            conn.execute(company_users_table.insert().values(
                company_id=second_company, role="foretagskonto",
                name="Annan testkontakt", email=ADDRESS,
            ))
            conn.execute(supervisors_table.insert().values(
                name="Annan testkontakt", email=ADDRESS, password=hash_password("Annan testinloggning"),
            ))
        conn.execute(supervisor_connections_table.insert().values(
            supervisor_email=ADDRESS, user_personnummer=identity,
        ))
        document_id = conn.execute(user_pdfs_table.insert().values(
            personnummer=identity, filename="Syntetiskt intyg.pdf", content=b"%PDF-1.4\n%%EOF",
        )).inserted_primary_key[0]
    client = app.test_client()
    assert client.get("/foretagskonto/login").status_code == 200
    with client.session_transaction() as session:
        csrf = session["csrf_token"]
    signed_in = client.post("/foretagskonto/login", data={
        "orgnr": ORGNR, "password": "Tillfälligt testlösenord 1", "csrf_token": csrf,
    })
    assert signed_in.status_code == 302
    document = f"/foretagskonto/standardkonto/{identity}/pdf/{document_id}"
    assert client.get(document).status_code == 404
    assert client.get("/foretagskonto").status_code == 200
    with client.session_transaction() as session:
        csrf = session["csrf_token"]

    approved = client.post(
        f"/foretagskonto/organisationskopplingar/{request_id}/godkann",
        data={"csrf_token": csrf},
    )
    assert approved.status_code == 302
    assert client.get(document).status_code == 404
    assert activate_private_test_account("Tillfälligt privatlösenord 1", identity)
    response = client.get(document)
    assert response.status_code == 200 and response.data.startswith(b"%PDF-1.4")
    with empty_db.connect() as conn:
        request = conn.execute(select(organization_link_requests_table)).one()
        assert request.status == "approved"
        assert request.handled_by_supervisor_email == active_reference
        references = conn.scalars(select(supervisor_connections_table.c.supervisor_email)).all()
        assert sorted(references) == sorted((ADDRESS, active_reference))


@pytest.mark.parametrize(("decide", "status"), DECISIONS, ids=("approve", "reject"))
def test_portal_rolls_back_decision_when_queueing_fails(empty_db, decide, status):
    _, login, request_id = _pending_request(empty_db)

    def fail_after_queueing(conn, queued_request_id, *, approved):
        stored_status = conn.scalar(
            select(organization_link_requests_table.c.status).where(
                organization_link_requests_table.c.id == queued_request_id,
            ),
        )
        assert stored_status == status
        assert approved == (status == "approved")
        queue_organization_link_mail(conn, queued_request_id, approved=approved)
        raise RuntimeError("Avbruten köläggning")

    with pytest.raises(RuntimeError, match="Avbruten köläggning"):
        decide(
            request_id, ADDRESS, ORGNR, supervisor_id=login["supervisor_id"],
            queue_mail=fail_after_queueing,
        )

    with empty_db.connect() as conn:
        request = conn.execute(select(organization_link_requests_table)).one()
        assert request.status == "pending"
        assert request.handled_by_supervisor_email is None
        assert request.handled_at is None
        assert conn.execute(select(supervisor_connections_table.c.id)).first() is None
        assert conn.execute(select(mail_deliveries_table.c.id)).first() is None


@pytest.mark.parametrize("decide", [case[0] for case in DECISIONS], ids=("approve", "reject"))
def test_portal_refuses_stale_supervisor_after_login_removal(empty_db, decide):
    company, login, request_id = _pending_request(empty_db)
    companies.delete_login(company["id"], login["id"], actor=1, version=login["version"])

    assert decide(
        request_id, ADDRESS, ORGNR, supervisor_id=login["supervisor_id"],
        queue_mail=queue_organization_link_mail,
    ) == (False, None, "invalid_supervisor")

    with empty_db.connect() as conn:
        request = conn.execute(select(organization_link_requests_table)).one()
        assert request.status == "pending"
        assert request.handled_by_supervisor_email is None
        assert conn.execute(select(supervisor_connections_table.c.id)).first() is None
        assert conn.execute(select(mail_deliveries_table.c.id)).first() is None


@pytest.mark.parametrize("decide", [case[0] for case in DECISIONS], ids=("approve", "reject"))
def test_portal_refuses_decision_after_password_version_changes(empty_db, decide):
    _, login, request_id = _pending_request(empty_db)
    supervisor = supervisors_table.c
    with empty_db.begin() as conn:
        old_hash = conn.scalar(select(supervisor.password).where(supervisor.id == login["supervisor_id"]))
        update = supervisors_table.update().where(supervisor.id == login["supervisor_id"])
        conn.execute(update.values(password=hash_password(token_urlsafe(24))))

    assert decide(
        request_id, ADDRESS, ORGNR, supervisor_id=login["supervisor_id"],
        supervisor_password_hash=old_hash, queue_mail=queue_organization_link_mail,
    ) == (False, None, "invalid_supervisor")
    with empty_db.connect() as conn:
        assert conn.scalar(select(organization_link_requests_table.c.status)) == "pending"
        assert conn.scalar(select(supervisor_connections_table.c.id)) is None
        assert conn.scalar(select(mail_deliveries_table.c.id)) is None


def _wait_for_postgres_lock(engine, backend_pid, lock_type):
    # Kontrollera en väntan i databasen innan den andra transaktionen får slutföras.
    waiting = (
        text("SELECT cardinality(pg_blocking_pids(:pid)) > 0")
        if lock_type is None
        else text(
            "SELECT EXISTS (SELECT 1 FROM pg_locks WHERE pid = :pid "
            "AND locktype = :lock_type AND NOT granted)"
        )
    )
    parameters = {"pid": backend_pid, "lock_type": lock_type}
    deadline = monotonic() + 5
    with engine.connect() as observer:
        while monotonic() < deadline:
            if observer.scalar(waiting, parameters):
                return True
            sleep(0.01)
    return False


def _decision_during_deletion(
    engine, delete, decide, deletion_in_progress, finish_deletion, *, lock_type=None,
):
    worker = local()
    backend_pids = Queue()

    def remember_backend(conn, _cursor, _statement, _parameters, _context, _executemany):
        if getattr(worker, "record_backend", False):
            worker.record_backend = False
            with conn.connection.cursor() as diagnostic:
                diagnostic.execute("SELECT pg_backend_pid()")
                backend_pids.put(diagnostic.fetchone()[0])

    def portal_decision():
        worker.record_backend = True
        return decide()

    event.listen(engine, "before_cursor_execute", remember_backend)
    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            deletion = pool.submit(delete)
            try:
                assert deletion_in_progress.wait(timeout=5)
                decision = pool.submit(portal_decision)
                assert _wait_for_postgres_lock(engine, backend_pids.get(timeout=5), lock_type)
            finally:
                finish_deletion.set()
            deletion.result(timeout=10)
            return decision.result(timeout=10)
    finally:
        event.remove(engine, "before_cursor_execute", remember_backend)


def _pause_private_deletion(monkeypatch, deletion_in_progress, finish_deletion):
    lock_private_account_writes = people.lock_private_account_writes

    def pause_after_lock(conn, *personnummer_hashes, **kwargs):
        lock_private_account_writes(conn, *personnummer_hashes, **kwargs)
        deletion_in_progress.set()
        assert finish_deletion.wait(timeout=10)

    monkeypatch.setattr(people, "lock_private_account_writes", pause_after_lock)


def _delete_private_account(engine, status, table):
    with engine.connect() as conn:
        person_id = conn.execute(select(table.c.id)).scalar_one()
    person = people.person_detail(status, person_id)
    assert person is not None
    people.delete_person(status, person_id, version=person["deletion_version"], admin=1)


def test_postgres_organization_approval_waits_for_private_deletion(admin_postgres, monkeypatch):
    _, login, request_id = _pending_request(admin_postgres)
    deletion_in_progress = Event()
    finish_deletion = Event()
    _pause_private_deletion(monkeypatch, deletion_in_progress, finish_deletion)

    def approve():
        return approve_organization_link_request(
            request_id, ADDRESS, ORGNR, supervisor_id=login["supervisor_id"],
            queue_mail=queue_organization_link_mail,
        )

    decision = _decision_during_deletion(
        admin_postgres,
        lambda: _delete_private_account(admin_postgres, "pending", pending_users_table),
        approve,
        deletion_in_progress,
        finish_deletion,
        lock_type="advisory",
    )
    assert decision == (False, None, "missing_request")
    with admin_postgres.connect() as conn:
        assert conn.scalar(select(pending_users_table.c.id)) is None
        assert conn.scalar(select(organization_link_requests_table.c.id)) is None
        assert conn.scalar(select(supervisor_connections_table.c.id)) is None
        assert conn.scalar(select(mail_deliveries_table.c.id)) is None


@pytest.mark.parametrize("remove_company", [False, True], ids=("private-deletion", "company-deletion"))
def test_postgres_private_acceptance_waits_for_account_deletion(
    admin_postgres, monkeypatch, remove_company,
):
    company, personnummer_hash = _company_requested_link()
    deletion_in_progress = Event()
    finish_deletion = Event()
    if remove_company:
        lookup_accounts = companies._accounts

        def pause_after_account_lock(conn, references, *, lock=False):
            accounts = lookup_accounts(conn, references, lock=lock)
            if lock:
                deletion_in_progress.set()
                assert finish_deletion.wait(timeout=10)
            return accounts

        monkeypatch.setattr(companies, "_accounts", pause_after_account_lock)
    else:
        _pause_private_deletion(monkeypatch, deletion_in_progress, finish_deletion)

    def delete():
        if remove_company:
            companies.delete_company(company["id"], actor=1, version=company["version"])
        else:
            _delete_private_account(admin_postgres, "active", users_table)

    decision = _decision_during_deletion(
        admin_postgres,
        delete,
        lambda: user_accept_link_request(personnummer_hash, ADDRESS),
        deletion_in_progress,
        finish_deletion,
        lock_type=None if remove_company else "advisory",
    )
    assert decision is False
    with admin_postgres.connect() as conn:
        assert conn.scalar(select(supervisor_link_requests_table.c.id)) is None
        assert conn.scalar(select(supervisor_connections_table.c.id)) is None
        assert (conn.scalar(select(users_table.c.id)) is not None) is remove_company
        assert (conn.scalar(select(supervisors_table.c.id)) is not None) is not remove_company


@pytest.mark.parametrize(
    ("remove_company", "decide"),
    [
        (True, approve_organization_link_request),
        (False, reject_organization_link_request),
    ],
    ids=("company-removal", "login-removal"),
)
def test_postgres_portal_decision_waits_for_company_lock(
    admin_postgres, monkeypatch, remove_company, decide,
):
    company, login, request_id = _pending_request(admin_postgres)
    deletion_in_progress = Event()
    finish_deletion = Event()
    delete_login_data = companies._delete_login_data

    def pause_deletion(conn, logins):
        deletion_in_progress.set()
        assert finish_deletion.wait(timeout=10)
        return delete_login_data(conn, logins)

    def delete():
        if remove_company:
            companies.delete_company(company["id"], actor=1, version=company["version"])
        else:
            companies.delete_login(company["id"], login["id"], actor=1, version=login["version"])

    def portal_decision():
        return decide(
            request_id, ADDRESS, ORGNR, supervisor_id=login["supervisor_id"],
            queue_mail=queue_organization_link_mail,
        )

    monkeypatch.setattr(companies, "_delete_login_data", pause_deletion)
    decision = _decision_during_deletion(
        admin_postgres, delete, portal_decision, deletion_in_progress, finish_deletion,
    )
    assert decision == (False, None, "invalid_supervisor")

    with admin_postgres.connect() as conn:
        assert conn.execute(select(supervisor_connections_table.c.id)).first() is None
        assert conn.execute(select(mail_deliveries_table.c.id)).first() is None
        assert conn.execute(select(supervisors_table.c.id)).first() is None
        assert conn.execute(select(pending_users_table.c.id)).first() is not None
        request = conn.execute(select(organization_link_requests_table)).first()
        if remove_company:
            assert request is None
        else:
            assert request is not None and request.status == "pending"
            assert request.handled_by_supervisor_email is None


# Copyright (c) Liam Suorsa and Mika Suorsa
