from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from queue import Queue
from secrets import token_urlsafe
from threading import Barrier, Event

import pytest
from sqlalchemy import event, func, select

from functions import applications
from functions.database import (
    application_requests_table,
    companies_table,
    company_users_table,
    organization_link_requests_table,
    pending_supervisors_table,
    supervisor_connections_table,
    supervisor_link_requests_table,
    supervisor_password_resets_table,
    supervisors_table,
    user_pdfs_table,
    users_table,
)
from functions.hashing import hash_password, hash_value
from functions.supervisors import (
    get_supervisor_login_details_for_orgnr,
    supervisor_activate_account,
    supervisor_has_access,
)
from services import admin_work_companies as companies
from services import admin_work_legacy_company_logins as legacy
from test_organization_link_decision_locking import (
    _POSTGRES_LOCK_HOLD_SECONDS,
    _POSTGRES_WAIT_SECONDS,
    _wait_for_postgres_lock,
)


_TEST_ACTIVATION_TOKEN = token_urlsafe(24)
_TEST_PORTAL_PASSWORD = token_urlsafe(24)

ORGNR = "5569668337"
OTHER_ORGNR = "5560160680"
ADDRESS = "historiskt@example.com"
PERSON = "person@example.com"
ACTOR = 5


@pytest.fixture
def legacy_db(empty_db, monkeypatch):
    entries = []

    def audit(actor, action, detail, **kwargs):
        entries.append((actor, action, detail, kwargs["object_id"]))

    monkeypatch.setattr(legacy, "log_admin_action", audit)
    monkeypatch.setattr(companies, "log_admin_action", audit)
    with empty_db.begin() as conn:
        companies.migrate(conn)
    return empty_db, entries


def _company(engine, orgnr=ORGNR):
    with engine.begin() as conn:
        return conn.execute(
            companies_table.insert().values(name="Testföretaget", orgnr=orgnr)
        ).inserted_primary_key[0]


def _account(engine, *, pending=False, email=ADDRESS):
    with engine.begin() as conn:
        values = {"email": email, "name": "Äldre kontakt"}
        if pending:
            table = pending_supervisors_table
            values["activation_token"] = _TEST_ACTIVATION_TOKEN
        else:
            table = supervisors_table
            values["password"] = hash_password("testlosenord")
        return conn.execute(table.insert().values(**values)).inserted_primary_key[0]


def _attach(status, login_id, company_id, *, login=None, target=None):
    login = login if login is not None else legacy.get_login(status, login_id)
    target = target if target is not None else legacy.get_attach_target(ORGNR)
    return legacy.attach_login(
        status,
        login_id,
        company_id,
        actor=ACTOR,
        version=login["version"],
        company_version=target["version"],
        reason="Verifierat tidigare företagskonto",
    )


def test_standalone_list_includes_both_statuses_and_hides_attached_identity(legacy_db):
    engine, _ = legacy_db
    clear = _account(engine, email="utan-foretag@example.com")
    pending = _account(engine, pending=True, email=hash_value(ADDRESS))
    company = _company(engine)
    owned_address = "anknuten@example.com"
    owned = _account(engine, email=owned_address)
    with engine.begin() as conn:
        conn.execute(
            company_users_table.insert().values(
                company_id=company,
                role="foretagskonto",
                name="Anknuten kontakt",
                email=hash_value(owned_address),
            )
        )
    rows, total = legacy.list_logins(per_page=1)
    assert total == 2 and len(rows) == 1
    assert (rows[0]["status"], rows[0]["id"]) == ("active", clear)
    rows, total = legacy.list_logins(q=ADDRESS)
    assert total == 1
    assert rows[0]["status"] == "pending" and rows[0]["id"] == pending
    assert rows[0]["email"] is None and rows[0]["legacy_email"]
    assert hash_value(ADDRESS) not in repr(rows)
    assert legacy.get_login("active", owned) is None


@pytest.mark.parametrize("db_fixture", ["empty_db", "admin_postgres"], ids=["sqlite", "postgres"])
def test_list_normalizes_older_spellings_once_per_column(request, db_fixture, monkeypatch):
    engine = request.getfixturevalue(db_fixture)
    visible = {
        _account(engine, email="mål@example.test"): "mål@example.test",
        _account(engine, email="mal@example.test"): "mal@example.test",
    }
    hidden = _account(engine, email="ägd@example.test")
    company = _company(engine)
    memberships = {
        address: _unassigned_membership(engine, f"\t {address.upper()} \t")
        for address in visible.values()
    }
    _unassigned_membership(engine, "\t ÄGD@EXAMPLE.TEST \t", company_id=company)
    original_lookup = legacy.company_email_legacy_spellings
    scanned_fields = []

    def record_lookup(conn, field):
        scanned_fields.append(field)
        return original_lookup(conn, field)

    monkeypatch.setattr(legacy, "company_email_legacy_spellings", record_lookup)
    rows, total = legacy.list_logins(per_page=2)
    assert total == 2
    assert {row["id"]: row["email"] for row in rows} == visible
    assert hidden not in {row["id"] for row in rows}
    assert [row["legacy_membership_id"] for row in rows] == [
        memberships[row["email"]] for row in rows
    ]
    assert len(scanned_fields) == len(set(scanned_fields))
    assert company_users_table.c.email in scanned_fields
    assert legacy.get_login("active", hidden) is None

    first, first_total = legacy.list_logins(per_page=1)
    second, second_total = legacy.list_logins(page=2, per_page=1)
    assert first_total == second_total == 2
    assert first + second == rows


@pytest.mark.parametrize("db_fixture", ["empty_db", "admin_postgres"], ids=["sqlite", "postgres"])
def test_list_fetches_memberships_once_per_partition(request, db_fixture):
    engine = request.getfixturevalue(db_fixture)
    owner = _company(engine)
    addresses = [
        "mål@example.test", ADDRESS, hash_value(ADDRESS), "dubbel@example.test",
        *[f"kontakt{i}@example.test" for i in range(96)], "ägd@example.test",
    ]
    with engine.begin() as conn:
        conn.execute(
            pending_supervisors_table.insert(),
            [
                {"id": index, "name": "Kontakt", "email": address}
                for index, address in enumerate(addresses, 1)
            ],
        )
    single = _unassigned_membership(engine, "\tMÅL@EXAMPLE.TEST\u2003")
    _unassigned_membership(engine, hash_value(ADDRESS))
    _unassigned_membership(engine, " DUBBEL@EXAMPLE.TEST ")
    _unassigned_membership(engine, hash_value("dubbel@example.test"))
    _unassigned_membership(engine, "\tÄGD@EXAMPLE.TEST\t", company_id=owner)
    queries = []

    def record_memberships(_conn, _cursor, statement, _params, _context, _many):
        if "FROM company_users LEFT OUTER JOIN companies" in statement:
            queries.append(statement)

    event.listen(engine, "before_cursor_execute", record_memberships)
    try:
        rows, total = legacy.list_logins(per_page=4)
    finally:
        event.remove(engine, "before_cursor_execute", record_memberships)

    assert len(queries) == 2
    assert total == 100
    assert rows == [legacy.get_login("pending", login_id) for login_id in range(1, 5)]
    assert rows[0]["legacy_membership_id"] == single
    assert all(row["needs_review"] and not row["can_attach"] for row in rows[1:])


def test_standalone_legacy_contact_accepts_only_matching_address(legacy_db):
    engine, audits = legacy_db
    account = _account(engine, pending=True, email=hash_value(ADDRESS))
    before = legacy.get_login("pending", account)
    with pytest.raises(companies.CompanyError, match="äldre referensen"):
        legacy.update_login(
            "pending",
            account,
            {"name": "Rättat namn", "email": "annan@example.com"},
            actor=ACTOR,
            version=before["version"],
        )
    legacy.update_login(
        "pending",
        account,
        {"name": "Rättat namn", "email": ADDRESS.upper()},
        actor=ACTOR,
        version=before["version"],
    )
    corrected = legacy.get_login("pending", account)
    assert corrected["name"] == "Rättat namn"
    assert corrected["email"] == ADDRESS
    assert corrected["can_attach"] and corrected["version"] != before["version"]
    with engine.connect() as conn:
        assert conn.scalar(select(pending_supervisors_table.c.activation_token)) != (
            _TEST_ACTIVATION_TOKEN
        )
    assert ADDRESS not in repr(audits)
    assert len(audits) == 1


def test_plaintext_login_can_change_name_and_preserves_its_address(legacy_db):
    engine, audits = legacy_db
    account = _account(engine)
    login = legacy.get_login("active", account)
    with pytest.raises(companies.CompanyError, match="sparade adressen"):
        legacy.update_login(
            "active",
            account,
            {"name": "Rättat namn", "email": "ny-adress@example.com"},
            actor=ACTOR,
            version=login["version"],
        )
    assert legacy.get_login("active", account) == login
    assert audits == []
    legacy.update_login(
        "active", account, {"name": "Rättat namn"}, actor=ACTOR, version=login["version"]
    )
    corrected = legacy.get_login("active", account)
    assert corrected["name"] == "Rättat namn"
    assert corrected["email"] == ADDRESS
    assert corrected["version"] != login["version"]


def test_raw_address_requires_explicit_normalization_before_attachment(legacy_db):
    engine, _ = legacy_db
    raw_address = f" {ADDRESS.upper()} "
    account = _account(engine, email=raw_address)
    login = legacy.get_login("active", account)
    assert login["email"] == ADDRESS and login["legacy_email"]
    assert not login["can_attach"]

    legacy.update_login(
        "active", account, {"name": "Rättat namn"}, actor=ACTOR, version=login["version"]
    )
    renamed = legacy.get_login("active", account)
    assert renamed["legacy_email"] and not renamed["can_attach"]
    legacy.update_login(
        "active",
        account,
        {"name": "Rättat namn", "email": ADDRESS},
        actor=ACTOR,
        version=renamed["version"],
    )
    corrected = legacy.get_login("active", account)
    assert corrected["email"] == ADDRESS and not corrected["legacy_email"]
    assert corrected["can_attach"]


@pytest.mark.parametrize("status", ["active", "pending"])
def test_accepts_verified_credential_without_creating_another_account(legacy_db, status):
    engine, _ = legacy_db
    company = _company(engine)
    account = _account(engine, pending=status == "pending")
    assert get_supervisor_login_details_for_orgnr(ORGNR) is None

    membership = _attach(status, account, company)

    assert legacy.get_login(status, account) is None
    if status == "pending":
        assert get_supervisor_login_details_for_orgnr(ORGNR) is None
        assert supervisor_activate_account(ADDRESS, "testlosenord")
    selected = get_supervisor_login_details_for_orgnr(ORGNR)
    assert selected["email_hash"] == ADDRESS
    assert not supervisor_has_access(selected["email_hash"], hash_value("9001011234"))
    with engine.connect() as conn:
        assert list(conn.scalars(select(company_users_table.c.id))) == [membership]
        assert len(list(conn.scalars(select(supervisors_table.c.id)))) == 1
        audit = companies.link_history.c
        assert conn.scalar(select(audit.reason).where(audit.company_id == company)) == (
            "Verifierat tidigare företagskonto"
        )
    assert "reason" not in companies.get_company(company)["link_history"][0]


def _unassigned_membership(engine, email, **values):
    with engine.begin() as conn:
        return conn.execute(
            company_users_table.insert().values(
                role="foretagskonto", name="Historisk kontakt", email=email, **values
            )
        ).inserted_primary_key[0]


@pytest.mark.parametrize("status", ["active", "pending"])
def test_attach_reuses_legacy_membership_with_original_provenance(legacy_db, status):
    engine, audits = legacy_db
    company = _company(engine)
    login_id = _account(engine, pending=status == "pending")
    created_at = datetime(2019, 6, 12, 9, tzinfo=timezone.utc)
    membership_id = _unassigned_membership(
        engine, hash_value(ADDRESS), id=71,
        created_at=created_at, created_via_application_id=42,
    )
    assert membership_id != login_id

    detail = legacy.get_login(status, login_id)
    assert detail["legacy_membership_id"] == membership_id
    assert detail["can_attach"] and not detail["needs_review"]
    listed, total = legacy.list_logins(q=ADDRESS)
    assert total == 1 and listed[0]["legacy_membership_id"] == membership_id

    assert _attach(status, login_id, company, login=detail) == membership_id

    with engine.connect() as conn:
        row = conn.execute(select(company_users_table)).one()
        assert row.id == membership_id and row.company_id == company
        assert row.email == ADDRESS and row.name == "Historisk kontakt"
        assert row.created_at.replace(tzinfo=timezone.utc) == created_at
        assert row.created_via_application_id == 42
    (history,) = companies.get_company(company)["link_history"]
    assert history["login_id"] == login_id
    assert history["source"] == f"standalone_{status}"
    assert history["target_login_id"] == membership_id
    assert audits[-1][-1] == login_id
    assert ADDRESS not in repr(audits)
    assert legacy.get_login(status, login_id) is None


def test_verified_contact_completion_can_precede_legacy_membership_attachment(legacy_db):
    engine, _ = legacy_db
    company = _company(engine)
    login_id = _account(engine, email=hash_value(ADDRESS))
    membership_id = _unassigned_membership(engine, ADDRESS, created_via_application_id=42)
    detail = legacy.get_login("active", login_id)
    assert detail["legacy_membership_id"] == membership_id
    assert detail["legacy_email"] and not detail["can_attach"]

    legacy.update_login(
        "active", login_id, {"name": detail["name"], "email": ADDRESS},
        actor=ACTOR, version=detail["version"],
    )
    corrected = legacy.get_login("active", login_id)
    assert corrected["legacy_membership_id"] == membership_id
    assert corrected["email"] == ADDRESS and corrected["can_attach"]
    assert _attach("active", login_id, company, login=corrected) == membership_id


@pytest.mark.parametrize("failure", ["duplicate", "dangling", "stale"])
def test_conflicting_or_changed_legacy_membership_stays_detached(legacy_db, failure):
    engine, audits = legacy_db
    company = _company(engine)
    login_id = _account(engine)
    if failure == "dangling":
        _unassigned_membership(engine, hash_value(ADDRESS), company_id=999)
    else:
        _unassigned_membership(engine, hash_value(ADDRESS))
    if failure == "duplicate":
        _unassigned_membership(engine, ADDRESS)

    detail = legacy.get_login("active", login_id)
    if failure == "stale":
        assert detail["can_attach"]
        with engine.begin() as conn:
            conn.execute(company_users_table.update().values(created_via_application_id=91))
    else:
        assert detail["needs_review"] and not detail["can_attach"]
        assert detail["legacy_membership_id"] is None
    with pytest.raises(companies.CompanyError) as error:
        _attach("active", login_id, company, login=detail)
    assert error.value.status == 409
    with engine.connect() as conn:
        assert company not in list(conn.scalars(select(company_users_table.c.company_id)))
    assert not audits


@pytest.mark.parametrize(
    "reset_state", ("used", "expired", "predates_account", "other_alias", "active")
)
def test_attachment_blocks_only_a_current_reset_for_the_exact_credential(legacy_db, reset_state):
    engine, _ = legacy_db
    company = _company(engine)
    login_id = _account(engine)
    now = datetime.now(timezone.utc)
    account_created_at = now - timedelta(days=4)
    if reset_state == "predates_account":
        account_created_at = now - timedelta(hours=1)
    issued_at = {
        "expired": now - timedelta(days=3),
        "predates_account": now - timedelta(hours=2),
    }.get(reset_state, now)
    with engine.begin() as conn:
        conn.execute(supervisors_table.update().values(created_at=account_created_at))
        reset_id = conn.execute(
            supervisor_password_resets_table.insert().values(
                email=hash_value(ADDRESS) if reset_state == "other_alias" else ADDRESS,
                token_hash=hash_value("syntetisk-återställningsrad"),
                created_at=issued_at,
                used_at=now if reset_state == "used" else None,
            )
        ).inserted_primary_key[0]

    detail = legacy.get_login("active", login_id)
    assert detail["reset_count"] == 1
    assert detail["active_reset_count"] == int(reset_state == "active")
    if reset_state == "active":
        assert not detail["can_attach"]
        with pytest.raises(companies.CompanyError, match="före anknytning"):
            _attach("active", login_id, company, login=detail)
        assert get_supervisor_login_details_for_orgnr(ORGNR) is None
    else:
        assert detail["can_attach"]
        assert _attach("active", login_id, company, login=detail)
    with engine.connect() as conn:
        assert conn.scalar(select(supervisor_password_resets_table.c.id)) == reset_id


def test_standalone_identity_conflict_blocks_every_mutation(legacy_db):
    engine, audits = legacy_db
    account = _account(engine, email=hash_value(ADDRESS))
    _account(engine, pending=True)
    company = _company(engine)
    chosen = legacy.get_login("active", account)
    assert chosen["needs_review"] and not chosen["can_attach"]
    with pytest.raises(companies.CompanyError, match="identitet"):
        _attach("active", account, company, login=chosen)
    with pytest.raises(companies.CompanyError, match="identitet"):
        legacy.delete_login("active", account, actor=ACTOR, version=chosen["version"])
    with pytest.raises(companies.CompanyError, match="identitet"):
        legacy.update_login(
            "active",
            account,
            {"name": "Ändrat namn", "email": ADDRESS},
            actor=ACTOR,
            version=chosen["version"],
        )
    assert legacy.get_login("active", account) == chosen
    assert audits == []


def test_old_relationships_cannot_gain_portal_access_by_attachment(legacy_db):
    engine, audits = legacy_db
    company = _company(engine)
    account = _account(engine)
    pnr_hash = hash_value("9001011234")
    with engine.begin() as conn:
        conn.execute(
            supervisor_connections_table.insert().values(
                supervisor_email=hash_value(ADDRESS), user_personnummer=pnr_hash
            )
        )
    selected = legacy.get_login("active", account)
    assert selected["connection_count"] == 1
    assert not selected["can_attach"]
    with pytest.raises(companies.CompanyError, match="före anknytning"):
        _attach("active", account, company)
    assert get_supervisor_login_details_for_orgnr(ORGNR) is None
    assert audits == []


@pytest.mark.parametrize("db_fixture", ["empty_db", "admin_postgres"], ids=["sqlite", "postgres"])
def test_unicode_legacy_dependency_blocks_standalone_attachment(request, db_fixture):
    engine = request.getfixturevalue(db_fixture)
    company_id = _company(engine)
    login_id = _account(engine, email="mål@example.test")
    legacy_address = "\t\u00a0MÅL@EXAMPLE.TEST\u2003\t"
    with engine.begin() as conn:
        conn.execute(
            supervisor_connections_table.insert().values(
                supervisor_email=legacy_address, user_personnummer=hash_value("9001011234"),
            )
        )
    login = legacy.get_login("active", login_id)
    assert login["connection_count"] == 1
    assert not login["can_attach"]

    with pytest.raises(companies.CompanyError, match="före anknytning") as conflict:
        _attach("active", login_id, company_id, login=login)

    assert conflict.value.status == 409
    assert legacy.get_login("active", login_id) == login
    with engine.connect() as conn:
        assert conn.scalar(select(company_users_table.c.id)) is None
        assert conn.scalar(select(supervisor_connections_table.c.supervisor_email)) == legacy_address


def test_attachment_validates_the_previewed_company_version_and_existing_login(legacy_db):
    engine, _ = legacy_db
    company = _company(engine)
    account = _account(engine)
    stale = legacy.get_attach_target(ORGNR)
    with engine.begin() as conn:
        conn.execute(companies_table.update().values(name="Nytt företagsnamn"))
    with pytest.raises(companies.CompanyError, match="har ändrats"):
        _attach("active", account, company, target=stale)

    companies.add_login(
        company, {"name": "Andra kontakt", "email": "annan@example.com"}, actor=ACTOR
    )
    with engine.begin() as conn:
        conn.execute(company_users_table.update().values(id=0))
    with pytest.raises(companies.CompanyError, match="redan en inloggning"):
        legacy.get_attach_target(ORGNR)
    assert legacy.get_login("active", account) is not None


def _assert_concurrent_attachment_creates_one_membership(engine, reuse_legacy=False):
    account = _account(engine)
    membership_id = _unassigned_membership(engine, hash_value(ADDRESS)) if reuse_legacy else None
    chosen = legacy.get_login("active", account)
    targets = [
        (_company(engine, orgnr), legacy.get_attach_target(orgnr)) for orgnr in (ORGNR, OTHER_ORGNR)
    ]
    start = Barrier(2, timeout=10)

    def attach(item):
        company, target = item
        start.wait()
        try:
            _attach("active", account, company, login=chosen, target=target)
        except companies.CompanyError as exc:
            return exc.status
        return 200

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(attach, targets)) == [200, 409]
    with engine.connect() as conn:
        retained = conn.execute(select(company_users_table)).one()
        assert retained.company_id in {company_id for company_id, _ in targets}
        if membership_id is not None:
            assert retained.id == membership_id


@pytest.mark.parametrize("reuse_legacy", [False, True])
def test_concurrent_attachment_to_different_companies_creates_one_membership(
    legacy_db, reuse_legacy
):
    engine, _ = legacy_db
    _assert_concurrent_attachment_creates_one_membership(engine, reuse_legacy)


@pytest.mark.parametrize("reuse_legacy", [False, True])
def test_postgres_concurrent_attachment_creates_one_membership(admin_postgres, reuse_legacy):
    _assert_concurrent_attachment_creates_one_membership(admin_postgres, reuse_legacy)


def _standalone_company_application(engine, status):
    company_id = _company(engine)
    login_id = _account(engine, pending=status == "pending")
    login = legacy.get_login(status, login_id)
    assert login is not None
    application_id = applications.create_application_request(
        "foretagskonto",
        "Äldre kontakt",
        ADDRESS,
        ORGNR,
        "Testföretaget",
        None,
        "Testgatan 1",
        "Testkontakt",
        "Testreferens",
    )
    return company_id, login_id, login["version"], application_id


def _approved_credential(engine, application_id, company_id, status):
    with engine.connect() as conn:
        application_status = conn.scalar(
            select(application_requests_table.c.status).where(
                application_requests_table.c.id == application_id
            )
        )
        membership = conn.execute(select(company_users_table)).one()
        accounts = {
            "active": conn.execute(
                select(supervisors_table.c.id, supervisors_table.c.email)
            ).all(),
            "pending": conn.execute(
                select(pending_supervisors_table.c.id, pending_supervisors_table.c.email)
            ).all(),
        }
    assert application_status == "approved"
    assert (membership.company_id, membership.created_via_application_id) == (
        company_id, application_id,
    )
    assert membership.role == "foretagskonto"
    other_status = "pending" if status == "active" else "active"
    assert accounts[other_status] == []
    account, = accounts[status]
    assert account.email == membership.email
    return account.id


@pytest.mark.parametrize("status", ["active", "pending"])
def test_postgres_approval_blocks_stale_standalone_deletion(admin_postgres, monkeypatch, status):
    company_id, login_id, version, application_id = _standalone_company_application(
        admin_postgres, status,
    )
    approval_locked = Event()
    finish_approval = Event()
    deletion_backend_pids = Queue()
    credential_rows = applications.company_credential_rows
    writable_login = legacy._writable_login

    def pause_approval_after_lock(conn, *args, **kwargs):
        rows = credential_rows(conn, *args, **kwargs)
        approval_locked.set()
        assert finish_approval.wait(timeout=_POSTGRES_LOCK_HOLD_SECONDS)
        return rows

    def observe_deletion(conn, *args, **kwargs):
        deletion_backend_pids.put(conn.scalar(select(func.pg_backend_pid())))
        return writable_login(conn, *args, **kwargs)

    monkeypatch.setattr(applications, "company_credential_rows", pause_approval_after_lock)
    monkeypatch.setattr(legacy, "_writable_login", observe_deletion)

    with ThreadPoolExecutor(max_workers=2) as pool:
        approval = pool.submit(
            applications.approve_application_request, application_id, "Testadmin", strict=True,
        )
        try:
            assert approval_locked.wait(timeout=_POSTGRES_WAIT_SECONDS)
            deletion = pool.submit(
                legacy.delete_login, status, login_id, actor=ACTOR, version=version,
            )
            backend_pid = deletion_backend_pids.get(timeout=_POSTGRES_WAIT_SECONDS)
            assert _wait_for_postgres_lock(
                admin_postgres, backend_pid, lock_type=None, decision=deletion,
            )
        finally:
            finish_approval.set()
        result = approval.result(timeout=_POSTGRES_WAIT_SECONDS)
        with pytest.raises(companies.CompanyError) as conflict:
            deletion.result(timeout=_POSTGRES_WAIT_SECONDS)

    assert conflict.value.status == 409
    assert result["pending_supervisor_created"] is False
    assert _approved_credential(admin_postgres, application_id, company_id, status) == login_id


@pytest.mark.parametrize("status", ["active", "pending"])
def test_postgres_approval_can_retry_after_standalone_deletion(admin_postgres, monkeypatch, status):
    company_id, login_id, version, application_id = _standalone_company_application(
        admin_postgres, status,
    )
    deletion_locked = Event()
    finish_deletion = Event()
    writable_login = legacy._writable_login

    def pause_deletion_after_lock(conn, *args, **kwargs):
        row = writable_login(conn, *args, **kwargs)
        deletion_locked.set()
        assert finish_deletion.wait(timeout=10)
        return row

    monkeypatch.setattr(legacy, "_writable_login", pause_deletion_after_lock)

    with ThreadPoolExecutor(max_workers=2) as pool:
        deletion = pool.submit(
            legacy.delete_login, status, login_id, actor=ACTOR, version=version,
        )
        try:
            assert deletion_locked.wait(timeout=5)
            approval = pool.submit(
                applications.approve_application_request, application_id, "Testadmin", strict=True,
            )
            with pytest.raises(ValueError):
                approval.result(timeout=5)
            with admin_postgres.connect() as conn:
                assert conn.scalar(
                    select(application_requests_table.c.status).where(
                        application_requests_table.c.id == application_id
                    )
                ) == "pending"
                assert conn.scalar(select(company_users_table.c.id)) is None
        finally:
            finish_deletion.set()
        deletion.result(timeout=10)

    assert legacy.get_login(status, login_id) is None
    result = applications.approve_application_request(application_id, "Testadmin", strict=True)
    assert result["pending_supervisor_created"] is True
    replacement = _approved_credential(admin_postgres, application_id, company_id, "pending")
    if status == "pending":
        assert replacement != login_id


def test_delete_detached_login_removes_aliases_and_keeps_private_data(legacy_db):
    engine, audits = legacy_db
    account = _account(engine, email=hash_value(ADDRESS))
    pnr_hash = hash_value("9001011234")
    with engine.begin() as conn:
        conn.execute(
            users_table.insert().values(
                email=PERSON, username="Testperson", personnummer=pnr_hash, password=_TEST_PORTAL_PASSWORD
            )
        )
        conn.execute(
            user_pdfs_table.insert().values(
                personnummer=pnr_hash, filename="testintyg.pdf", content=b"test"
            )
        )
        conn.execute(
            supervisor_connections_table.insert(),
            [
                {"supervisor_email": reference, "user_personnummer": pnr_hash}
                for reference in (ADDRESS, hash_value(ADDRESS), "annat-foretag@example.com")
            ],
        )
        conn.execute(
            supervisor_link_requests_table.insert().values(
                supervisor_email=ADDRESS, user_personnummer=pnr_hash
            )
        )
        conn.execute(
            supervisor_password_resets_table.insert().values(
                email=ADDRESS, token_hash=hash_value("syntetisk-kod")
            )
        )
        conn.execute(
            organization_link_requests_table.insert().values(
                orgnr_normalized=ORGNR,
                user_personnummer=pnr_hash,
                user_name="Testperson",
                user_email=PERSON,
                handled_by_supervisor_email=ADDRESS,
            )
        )
    before = legacy.get_login("active", account)
    assert before["connection_count"] == 2 and before["request_count"] == 1
    assert before["reset_count"] == 1

    legacy.delete_login("active", account, actor=ACTOR, version=before["version"])

    assert legacy.get_login("active", account) is None
    with engine.connect() as conn:
        assert conn.scalar(select(users_table.c.email)) == PERSON
        assert conn.scalar(select(user_pdfs_table.c.filename)) == "testintyg.pdf"
        assert conn.scalar(select(supervisor_connections_table.c.supervisor_email)) == (
            "annat-foretag@example.com"
        )
        assert conn.scalar(select(supervisor_link_requests_table.c.id)) is None
        assert conn.scalar(select(supervisor_password_resets_table.c.id)) is None
        assert conn.scalar(select(organization_link_requests_table.c.id)) is not None
        assert conn.scalar(
            select(organization_link_requests_table.c.handled_by_supervisor_email)
        ) == ADDRESS
    assert ADDRESS not in repr(audits) and len(audits) == 1


# Copyright (c) Liam Suorsa and Mika Suorsa
