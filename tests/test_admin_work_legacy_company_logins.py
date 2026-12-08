from concurrent.futures import ThreadPoolExecutor
from secrets import token_urlsafe
from threading import Barrier

import pytest
from sqlalchemy import select

from functions.database import (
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
    assert companies.get_company(company)["link_history"][0]["reason"] == (
        "Verifierat tidigare företagskonto"
    )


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


def _assert_concurrent_attachment_creates_one_membership(engine):
    account = _account(engine)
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
        assert len(list(conn.scalars(select(company_users_table.c.id)))) == 1


def test_concurrent_attachment_to_different_companies_creates_one_membership(legacy_db):
    engine, _ = legacy_db
    _assert_concurrent_attachment_creates_one_membership(engine)


def test_postgres_concurrent_attachment_creates_one_membership(admin_postgres):
    _assert_concurrent_attachment_creates_one_membership(admin_postgres)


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
        assert (
            conn.scalar(select(organization_link_requests_table.c.handled_by_supervisor_email))
            is None
        )
    assert ADDRESS not in repr(audits) and len(audits) == 1


# Copyright (c) Liam Suorsa and Mika Suorsa
