import csv
import io
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest
from sqlalchemy import select

from functions.applications import list_companies_for_invoicing
from functions.database import (
    companies_table,
    company_users_table,
    organization_link_requests_table,
    pending_supervisors_table,
    supervisor_connections_table,
    supervisor_password_resets_table,
    supervisors_table,
    user_pdfs_table,
    users_table,
)
from functions.hashing import hash_password, hash_value
from functions.organization_links import approve_organization_link_request
from functions.password_resets import create_supervisor_password_reset_token
from functions.supervisors import supervisor_activate_account, verify_supervisor_credentials
from services import admin_work_companies as companies


FIRST_ORG = "5569668337"
SECOND_ORG = "5560160680"
ACTOR = 5


@pytest.fixture
def company_db(empty_db, monkeypatch):
    audits = []

    def record(actor, action, detail, **kwargs):
        assert actor == str(kwargs["actor_account_id"])
        audits.append((actor, action, detail, kwargs["object_id"]))

    monkeypatch.setattr(companies, "log_admin_action", record)
    with empty_db.begin() as conn:
        companies.migrate(conn)
    return empty_db, audits


def _company(orgnr, email, *, name="Testföretaget", active=True):
    company_id = companies.create_company(
        {
            "orgnr": orgnr,
            "name": name,
            "invoice_address": "Testgatan 1",
            "invoice_contact": "Fakturakontakt",
            "invoice_reference": "Avdelning 1",
            "login_name": "Testkonto",
            "email": email,
        },
        actor=ACTOR,
    )
    if active:
        assert supervisor_activate_account(email, "test-pass-12345")
    return company_id


def _company_without_login(engine):
    with engine.begin() as conn:
        return conn.execute(
            companies_table.insert().values(name="Testföretaget", orgnr=FIRST_ORG)
        ).inserted_primary_key[0]


def _seed_legacy_login(engine, company_id, email):
    reference = hash_value(email)
    with engine.begin() as conn:
        login = conn.execute(
            company_users_table.insert().values(
                company_id=company_id, role="foretagskonto",
                name="Äldre kontakt", email=reference,
            )
        ).inserted_primary_key[0]
        conn.execute(
            supervisors_table.insert().values(
                name="Äldre kontakt", email=reference,
                password=hash_password("test-pass-12345"),
            )
        )
    return login


def _person(engine):
    pnr_hash = hash_value("9001011234")
    with engine.begin() as conn:
        person_id = conn.execute(
            users_table.insert().values(
                username="Testperson",
                email="person@example.com",
                password="unused",
                personnummer=pnr_hash,
            )
        ).inserted_primary_key[0]
        conn.execute(
            user_pdfs_table.insert().values(
                personnummer=pnr_hash, filename="Testintyg.pdf", content=b"test"
            )
        )
    return person_id, pnr_hash


def _link(company_id, person_id, login_id=None):
    companies.change_connection(
        company_id,
        actor=ACTOR,
        operation="add",
        person_id=person_id,
        target_login_id=login_id,
        reason="Rättelse enligt dokumenterat godkännande",
    )


def test_company_move_rolls_back_after_writes(company_db, monkeypatch):
    engine, audits = company_db
    origin = _company(FIRST_ORG, "first@example.com")
    target = _company(SECOND_ORG, "second@example.com")
    person_id, _ = _person(engine)
    _link(origin, person_id)
    connection = companies.get_company(origin)["connections"][0]

    with monkeypatch.context() as patch:

        def fail(*args, **kwargs):
            raise RuntimeError("Avbruten efter kopplingsändring")

        patch.setattr(companies, "_event", fail)
        with pytest.raises(RuntimeError, match="Avbruten"):
            companies.change_connection(
                origin,
                actor=ACTOR,
                reason="Dokumenterad rättelse",
                operation="move",
                connection_id=connection["id"],
                connection_version=connection["version"],
                target_company_id=target,
            )

    assert companies.get_company(origin)["connections"] == [connection]
    assert companies.get_company(target)["connections"] == []
    companies.change_connection(
        origin,
        actor=ACTOR,
        reason="Dokumenterad rättelse",
        operation="move",
        connection_id=connection["id"],
        connection_version=connection["version"],
        target_company_id=target,
    )
    assert companies.get_company(origin)["connections"] == []
    assert companies.get_company(target)["connections"][0]["user_id"] == person_id
    assert {audit[-1] for audit in audits if audit[1] == "Flyttade företagsåtkomst"} == {
        origin,
        target,
    }
    assert "Dokumenterad rättelse" not in str(audits)


def test_delete_company_revokes_login_and_keeps_private_data(company_db):
    engine, _ = company_db
    email = "first@example.com"
    company_id = _company(FIRST_ORG, email)
    person_id, _ = _person(engine)
    _link(company_id, person_id)
    detail = companies.get_company(company_id)
    login = detail["logins"][0]
    assert (
        companies.company_mail_target(company_id, login["id"], "company_reset")
        == login["supervisor_id"]
    )
    create_supervisor_password_reset_token(email)
    assert verify_supervisor_credentials(email, "test-pass-12345")

    companies.delete_company(company_id, actor=ACTOR, version=detail["version"])

    assert not verify_supervisor_credentials(email, "test-pass-12345")
    assert companies.get_company(company_id) is None
    with engine.connect() as conn:
        assert conn.execute(select(users_table.c.id)).scalar_one() == person_id
        assert conn.execute(select(user_pdfs_table.c.filename)).scalar_one() == "Testintyg.pdf"
        assert conn.execute(select(supervisor_connections_table.c.id)).first() is None
        assert conn.execute(select(supervisor_password_resets_table.c.id)).first() is None


def test_delete_login_preserves_company_and_other_login(company_db):
    engine, _ = company_db
    company_id = _company(FIRST_ORG, "first@example.com")
    first_login = companies.get_company(company_id)["logins"][0]
    second_login = _seed_legacy_login(engine, company_id, "second@example.com")
    person_id, _ = _person(engine)
    _link(company_id, person_id, first_login["id"])
    _link(company_id, person_id, second_login)

    companies.delete_login(
        company_id, first_login["id"], version=first_login["version"], actor=ACTOR
    )
    with pytest.raises(companies.CompanyError) as conflict:
        companies.add_login(
            company_id, {"name": "Tidigare kontakt", "email": "first@example.com"}, actor=ACTOR
        )
    assert conflict.value.status == 409

    detail = companies.get_company(company_id)
    assert [login["id"] for login in detail["logins"]] == [second_login]
    assert [connection["login_id"] for connection in detail["connections"]] == [second_login]
    assert not verify_supervisor_credentials("first@example.com", "test-pass-12345")
    assert verify_supervisor_credentials("second@example.com", "test-pass-12345")
    with engine.connect() as conn:
        assert conn.execute(select(users_table.c.id)).scalar_one() == person_id
        assert conn.execute(select(user_pdfs_table.c.filename)).scalar_one() == "Testintyg.pdf"


@pytest.mark.parametrize("with_pending_account", [True, False])
def test_add_login_rejects_existing_company_login_row(company_db, with_pending_account):
    engine, audits = company_db
    address = "first@example.com"
    company_id = _company(FIRST_ORG, address, active=False)
    if not with_pending_account:
        with engine.begin() as conn:
            conn.execute(pending_supervisors_table.delete())
    login_before = companies.get_company(company_id)["logins"]
    audits_before = list(audits)

    with pytest.raises(companies.CompanyError) as conflict:
        companies.add_login(
            company_id, {"name": "Ny kontakt", "email": "second@example.com"}, actor=ACTOR
        )

    assert conflict.value.status == 409
    assert companies.get_company(company_id)["logins"] == login_before
    assert audits == audits_before
    with engine.connect() as conn:
        assert conn.scalars(select(pending_supervisors_table.c.email)).all() == (
            [address] if with_pending_account else []
        )


def test_concurrent_add_login_creates_one_company_row_and_pending_account(company_db):
    engine, audits = company_db
    company_id = _company_without_login(engine)
    start = Barrier(2, timeout=10)

    def add_login(actor):
        email = f"kontakt{actor}@example.com"
        start.wait()
        try:
            companies.add_login(company_id, {"name": "Kontakt", "email": email}, actor=actor)
        except companies.CompanyError as error:
            assert error.status == 409
            return None
        return email

    with ThreadPoolExecutor(max_workers=2) as pool:
        winners = [email for email in pool.map(add_login, (ACTOR, ACTOR + 1)) if email]
    assert len(winners) == 1
    assert len(audits) == 1
    with engine.connect() as conn:
        assert conn.scalars(
            select(company_users_table.c.email).where(company_users_table.c.company_id == company_id)
        ).all() == winners
        assert conn.scalars(select(pending_supervisors_table.c.email)).all() == winners


def test_add_login_after_deletion_does_not_restore_old_access(company_db):
    engine, _ = company_db
    address = "first@example.com"
    company_id = _company(FIRST_ORG, address)
    person_id, _ = _person(engine)
    login = companies.get_company(company_id)["logins"][0]
    _link(company_id, person_id, login["id"])
    companies.delete_login(company_id, login["id"], actor=ACTOR, version=login["version"])

    replacement = companies.add_login(
        company_id, {"name": "Ny kontakt", "email": address}, actor=ACTOR
    )

    detail = companies.get_company(company_id)
    assert [(row["id"], row["status"]) for row in detail["logins"]] == [
        (replacement, "pending")
    ]
    assert detail["connections"] == []
    assert not verify_supervisor_credentials(address, "test-pass-12345")
    with engine.connect() as conn:
        assert conn.scalars(select(pending_supervisors_table.c.email)).all() == [address]
        assert conn.scalars(select(supervisor_connections_table.c.id)).first() is None


@pytest.mark.parametrize("legacy_active", [True, False])
def test_company_login_validates_updates_and_repairs_only_matching_legacy_identity(
    company_db, legacy_active
):
    engine, _ = company_db
    old_email = "first@example.com"
    company_id = _company(FIRST_ORG, old_email)
    person_id, _ = _person(engine)
    _link(company_id, person_id)
    login = companies.get_company(company_id)["logins"][0]
    legacy = hash_value(old_email)
    with engine.begin() as conn:
        conn.execute(companies.company_users_table.update().values(email=legacy))
        if legacy_active:
            conn.execute(supervisors_table.update().values(email=legacy))
        conn.execute(supervisor_connections_table.update().values(supervisor_email=legacy))

    login = companies.get_company(company_id)["logins"][0]
    assert login["legacy_email"] and login["email"] is None
    assert legacy not in str(companies.get_company(company_id))
    with pytest.raises(companies.CompanyError, match="äldre referensen"):
        companies.update_login(
            company_id,
            login["id"],
            {"name": "Ny kontakt", "email": "other@example.com"},
            version=login["version"],
            actor=ACTOR,
        )
    with pytest.raises(companies.CompanyError, match="giltig"):
        companies.update_login(
            company_id,
            login["id"],
            {"name": "Ny kontakt", "email": "wrong@@ex.com"},
            version=login["version"],
            actor=ACTOR,
        )

    companies.update_login(
        company_id,
        login["id"],
        {"name": "Ny kontakt", "email": "FIRST@example.com"},
        version=login["version"],
        actor=ACTOR,
    )
    corrected = companies.get_company(company_id)
    assert corrected["logins"][0]["email"] == old_email
    assert corrected["connections"][0]["user_id"] == person_id
    assert verify_supervisor_credentials(old_email, "test-pass-12345")
    with pytest.raises(companies.CompanyError, match="har ändrats"):
        companies.company_mail_target(
            company_id, login["id"], "company_reset", version=login["version"]
        )
    with pytest.raises(companies.CompanyError, match="har ändrats"):
        companies.update_login(
            company_id,
            login["id"],
            {"name": "Inaktuell", "email": old_email},
            version=login["version"],
            actor=ACTOR,
        )


def test_request_decision_cannot_be_overwritten_by_stale_admin_or_public_action(company_db):
    engine, _ = company_db
    email = "first@example.com"
    company_id = _company(FIRST_ORG, email)
    _, pnr_hash = _person(engine)
    with engine.begin() as conn:
        request_id = conn.execute(
            organization_link_requests_table.insert().values(
                orgnr_normalized=FIRST_ORG,
                user_personnummer=pnr_hash,
                user_name="Testperson",
                user_email="person@example.com",
            )
        ).inserted_primary_key[0]
    companies.resolve_request(
        company_id, "person", request_id, actor=ACTOR, decision="reject", reason="Fel företag"
    )

    with pytest.raises(companies.CompanyError, match="handlagts"):
        companies.resolve_request(
            company_id, "person", request_id, actor=ACTOR, decision="approve", reason="Test"
        )
    assert approve_organization_link_request(request_id, email, FIRST_ORG) == (
        False,
        None,
        "handled_request",
    )
    detail = companies.get_company(company_id)
    assert detail["connections"] == []
    assert detail["requests"][0]["status"] == "rejected"
    assert len(detail["link_history"]) == 1
    assert detail["link_history"][0]["actor_id"] == ACTOR
    assert detail["requests"][0]["handled_by"] == f"Administratör {ACTOR}"


def test_concurrent_request_decisions_queue_once(company_db):
    engine, _ = company_db
    company_id = _company(FIRST_ORG, "first@example.com")
    _, pnr_hash = _person(engine)
    with engine.begin() as conn:
        request_id = conn.execute(
            organization_link_requests_table.insert().values(
                orgnr_normalized=FIRST_ORG,
                user_personnummer=pnr_hash,
                user_name="Testperson",
                user_email="person@example.com",
            )
        ).inserted_primary_key[0]

    start = Barrier(2, timeout=10)
    queued = []

    def queue(conn, object_id, *, approved):
        state = conn.execute(
            select(organization_link_requests_table.c.status).where(
                organization_link_requests_table.c.id == object_id
            )
        ).scalar_one()
        queued.append((object_id, approved, state))
        return 27

    def decide(actor):
        start.wait()
        try:
            return companies.resolve_request(
                company_id,
                "person",
                request_id,
                actor=actor,
                decision="approve",
                reason="Dokumenterat godkännande",
                queue_mail=queue,
            )
        except companies.CompanyError as exc:
            return exc.status

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(decide, (ACTOR, ACTOR + 1))) == [27, 409]
    assert queued == [(request_id, True, "approved")]
    assert companies.get_company(company_id)["connection_total"] == 1


def test_billing_export_keeps_existing_counts_and_quotes_cells(company_db):
    engine, _ = company_db
    company_id = _company(FIRST_ORG, "first@example.com", name="=Test")
    person_id, _ = _person(engine)
    _link(company_id, person_id)
    second_login = _seed_legacy_login(engine, company_id, "second@example.com")
    _link(company_id, person_id, second_login)
    pending_company = _company(SECOND_ORG, "pending@example.com", active=False)
    pending_login = companies.get_company(pending_company)["logins"][0]
    assert pending_login["pending_supervisor_id"]
    assert (
        companies.company_mail_target(pending_company, pending_login["id"], "company_activation")
        == pending_login["pending_supervisor_id"]
    )
    with engine.connect() as conn:
        assert (
            conn.execute(select(pending_supervisors_table.c.id)).scalar_one()
            == pending_login["pending_supervisor_id"]
        )
    profile = companies.get_company(company_id)
    companies.update_company(
        company_id,
        {
            "name": profile["name"],
            "invoice_contact": "+Test",
            "invoice_reference": "@Kod",
            "invoice_address": "",
        },
        actor=ACTOR,
        version=profile["version"],
    )

    rows, total = companies.list_billing(q="556966-8337", missing_only=True)
    assert total == 1
    assert rows[0]["user_count"] == list_companies_for_invoicing()[0]["user_count"] == 1
    people, people_total = companies.get_billing_people(company_id)
    assert people_total == 1
    assert people[0]["connection_count"] == 2
    assert people[0]["user_id"] == person_id
    records = list(
        csv.reader(io.StringIO("".join(companies.billing_csv(missing_only=True))), delimiter=";")
    )
    assert len(records) == 2
    assert records[1][:7] == ["'=Test", FIRST_ORG, "'+Test", "", "'@Kod", "1", "Fakturaadress"]
    assert "example.com" not in str(records)


# Copyright (c) Liam Suorsa and Mika Suorsa
