import csv
import io
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from secrets import token_urlsafe
from threading import Barrier

import pytest
from sqlalchemy import event, select

from admin_test_helpers import decide_admin_link_for_test
from functions import hashing, supervisors
from functions.applications import list_companies_for_invoicing
from functions.database import (
    companies_table,
    company_users_table,
    organization_link_requests_table,
    pending_supervisors_table,
    pending_users_table,
    supervisor_connections_table,
    supervisor_link_requests_table,
    supervisor_password_resets_table,
    supervisors_table,
    user_pdfs_table,
    users_table,
)
from functions.hashing import hash_password, hash_value
from functions.organization_links import approve_organization_link_request
from functions.password_resets import create_supervisor_password_reset_token
from functions.supervisors import (
    company_email_reference_matches,
    get_company_portal_logins,
    get_supervisor_login_details_for_orgnr,
    supervisor_activate_account,
    supervisor_has_access,
    verify_supervisor_credentials,
)
from services import admin_work_companies as companies
from services import admin_work_people as people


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
                name="Äldre kontakt", email=reference, updated_at=datetime.now(timezone.utc),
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
    decide_admin_link_for_test(person_id, company_id)


@pytest.mark.parametrize("term", ["Åsby Måleri AB", "åsby måleri ab", "Ärlig Ö", "ärlig ö"])
def test_company_search_matches_swedish_company_and_login_names(company_db, term):
    engine, _ = company_db
    company_id = _company(FIRST_ORG, "foretag@example.test", name="Åsby Måleri AB", active=False)
    with engine.begin() as conn:
        conn.execute(company_users_table.update().values(name="Ärlig Ö"))
    for listing in (companies.list_companies, companies.list_billing):
        rows, total = listing(q=term)
        assert total == 1
        assert [row["id"] for row in rows] == [company_id]


@pytest.mark.parametrize(("sort", "positions"), [
    ("name", (2, 3, 4, 5, 8, 1, 6, 7)),
    ("name_desc", (1, 6, 7, 2, 3, 4, 5, 8)),
    ("oldest", (1, 2, 4, 8, 3, 5, 6, 7)),
    ("newest", (3, 5, 6, 7, 1, 2, 4, 8)),
])
def test_company_status_pagination_keeps_tied_rows_across_batches(
    company_db, monkeypatch, sort, positions,
):
    engine, _ = company_db
    monkeypatch.setattr(companies, "_BATCH", 3)
    identities = []
    with engine.begin() as conn:
        for index, (name, year) in enumerate((
            ("Beta", 2020), ("alfa", 2020), ("ALFA", 2021), ("alfa", 2020),
            ("ALFA", 2021), ("BETA", 2021), ("Beta", 2021), ("Alfa", 2020),
        ), 1):
            identities.append(conn.execute(companies_table.insert().values(
                name=name, orgnr=f"55696683{index:02}",
                created_at=datetime(year, 1, 1, tzinfo=timezone.utc),
            ).returning(companies_table.c.id)).scalar_one())
    expected = [identities[position - 1] for position in positions]
    for page in range(1, 5):
        rows, total = companies.list_companies(status="missing", sort=sort, page=page, per_page=3)
        assert total == len(expected)
        assert [row["id"] for row in rows] == expected[(page - 1) * 3 : page * 3]


def test_company_status_hashes_only_unresolved_aliases_across_pages(empty_db, monkeypatch):
    addresses = [f"kontakt{index}@example.test" for index in range(6)]
    credential = token_urlsafe(32)
    with empty_db.begin() as conn:
        for index, address in enumerate(addresses):
            company_id = conn.execute(companies_table.insert().values(
                name=f"Företag {index}", orgnr=f"55696683{index:02}",
            )).inserted_primary_key[0]
            conn.execute(company_users_table.insert().values(
                role="foretagskonto", company_id=company_id, name="Kontakt", email=address,
            ))
            conn.execute(supervisors_table.insert().values(
                name="Kontakt", email=address, password=credential,
            ))

    hashed = []

    def count_hash(address):
        hashed.append(address)
        return hash_value(address)

    monkeypatch.setattr(companies, "_BATCH", 2)
    monkeypatch.setattr(supervisors, "_email_hashes", OrderedDict())
    monkeypatch.setattr("functions.hashing.hash_value", count_hash)

    def assert_active_pages(expected):
        names = []
        for page in range(1, 4):
            rows, total = companies.list_companies(status="active", page=page, per_page=2)
            assert total == len(expected)
            names.extend(row["name"] for row in rows)
        assert names == expected

    all_names = [f"Företag {index}" for index in range(6)]
    assert_active_pages(all_names)
    assert hashed == []

    with empty_db.begin() as conn:
        conn.execute(supervisors_table.update().where(
            supervisors_table.c.email == addresses[-1]
        ).values(email=hash_value(addresses[-1])))
    assert_active_pages(all_names)
    assert hashed == [addresses[-1]]

    # En direktträff får inte dölja en andra inloggning i den andra tabellen.
    with empty_db.begin() as conn:
        conn.execute(pending_supervisors_table.insert().values(
            name="Väntande", email=hash_value(addresses[0]),
        ))
    assert_active_pages(all_names[1:])
    rows, total = companies.list_companies(status="review")
    assert total == 1 and rows[0]["name"] == all_names[0]
    assert hashed == [addresses[-1], addresses[0]]

    with empty_db.begin() as conn:
        conn.execute(pending_supervisors_table.update().values(
            email=hash_value("fristående@example.test")
        ))
    assert_active_pages(all_names)
    assert sorted(hashed) == sorted(addresses)


def test_company_search_matches_swedish_case_in_names_and_email(empty_db):
    with empty_db.begin() as conn:
        company_id = conn.execute(companies_table.insert().values(
            name="ÅKERÖ ÄNG", orgnr=FIRST_ORG,
        )).inserted_primary_key[0]
        conn.execute(company_users_table.insert().values(
            company_id=company_id, role="foretagskonto", name="ÖRJAN ÅSÄNG",
            email="RÄKOR@EXAMPLE.TEST",
        ))
    for query in ("åkerö äng", "ÅKERÖ ÄNG", "örjan åsäng", "räkor@"):
        rows, total = companies.list_companies(q=query)
        assert total == 1 and rows[0]["id"] == company_id
        billing, count = companies.list_billing(q=query)
        assert count == 1 and billing[0]["id"] == company_id


def test_swedish_contact_search_with_hashed_pending_login(empty_db):
    company_id = _company_without_login(empty_db)
    with empty_db.begin() as conn:
        conn.execute(company_users_table.insert().values(
            company_id=company_id, role="foretagskonto", name="ÖRJAN ÅSÄNG",
            email="kontakt@example.test",
        ))
        conn.execute(pending_supervisors_table.insert().values(
            name="Kontakt", email=hash_value("kontakt@example.test"),
        ))

    rows, total = companies.list_companies(q="örjan åsäng", status="pending")
    assert total == 1 and rows[0]["id"] == company_id
    assert companies.list_companies(q="örjan åsäng", status="missing") == ([], 0)


@pytest.mark.parametrize(
    ("private_state", "confirmed"),
    [
        ("active", True),
        ("pending", False),
        ("conflict", False),
        ("invalid", False),
        ("missing", False),
    ],
)
def test_company_profile_confirms_only_unambiguous_active_person(company_db, private_state, confirmed):
    engine, _ = company_db
    address = "first@example.com"
    company_id = _company(FIRST_ORG, address)
    identity = "ogiltig-identitet" if private_state == "invalid" else hash_value("9001011234")
    person_id = None
    status = "pending" if private_state == "pending" else "active"
    with engine.begin() as conn:
        if private_state in {"active", "conflict", "invalid"}:
            person_id = conn.execute(
                users_table.insert().values(
                    username="Aktivt testkonto", email="person@example.com",
                    password=token_urlsafe(24), personnummer=identity,
                )
            ).inserted_primary_key[0]
        if private_state in {"pending", "conflict"}:
            pending_account = pending_users_table.insert().values(
                username="Väntande testkonto", email="pending@example.com",
                personnummer=identity,
            )
            if private_state == "conflict":
                pending_account = pending_account.values(id=0)
            pending_id = conn.execute(pending_account).inserted_primary_key[0]
            if private_state == "pending":
                person_id = pending_id
        link_id = conn.execute(
            supervisor_connections_table.insert().values(
                supervisor_email=address, user_personnummer=identity,
            )
        ).inserted_primary_key[0]

    detail = companies.get_company(company_id)
    assert detail["portal_verified"]
    assert detail["connection_total"] == 1
    connection, = detail["connections"]
    assert connection["id"] == link_id
    assert connection["access_confirmed"] is confirmed
    if person_id is not None:
        person = people.person_detail(status, person_id)
        person_connection, = person["connections"]
        assert person_connection["id"] == link_id
        assert person_connection["access_confirmed"] is confirmed


def test_company_move_rolls_back_after_writes(company_db, monkeypatch):
    engine, audits = company_db
    origin = _company(FIRST_ORG, "first@example.com")
    target = _company(SECOND_ORG, "second@example.com")
    person_id, pnr_hash = _person(engine)
    _link(origin, person_id)
    with engine.begin() as conn:
        conn.execute(
            supervisor_connections_table.insert().values(
                supervisor_email=hash_value("first@example.com"), user_personnummer=pnr_hash
            )
        )
    original = companies.get_company(origin)["connections"]
    assert len(original) == 2
    connection = original[0]

    companies.change_connection(
        origin,
        actor=ACTOR,
        reason="Dokumenterad rättelse",
        operation="move",
        connection_id=connection["id"],
        connection_version=connection["version"],
        target_company_id=target,
    )
    assert companies.get_company(origin)["connections"] == original
    assert companies.get_company(target)["connections"] == []

    with monkeypatch.context() as patch:

        def fail(*args, **kwargs):
            raise RuntimeError("Avbruten efter kopplingsändring")

        patch.setattr(companies, "_event", fail)
        with pytest.raises(RuntimeError, match="Avbruten"):
            decide_admin_link_for_test(person_id, target)

    assert companies.get_company(origin)["connections"] == original
    assert companies.get_company(target)["connections"] == []
    decide_admin_link_for_test(person_id, target)
    assert companies.get_company(origin)["connections"] == []
    assert companies.get_company(target)["connections"][0]["user_id"] == person_id
    assert {audit[-1] for audit in audits if audit[1] == "Privatkontot flyttade företagsåtkomsten"} == {
        origin,
        target,
    }
    assert "Dokumenterad rättelse" not in str(audits)


@pytest.mark.parametrize("outcome", ("declined", "withdrawn", "changed_target", "removed_source"))
def test_company_move_does_not_grant_access_without_current_consent(company_db, outcome):
    engine, _ = company_db
    origin_address = "current@example.test"
    target_address = "target@example.test"
    origin = _company(FIRST_ORG, origin_address)
    target = _company(SECOND_ORG, target_address)
    person_id, identity = _person(engine)
    _link(origin, person_id)
    origin_link, = companies.get_company(origin)["connections"]
    companies.change_connection(
        origin, actor=ACTOR, operation="move", connection_id=origin_link["id"],
        connection_version=origin_link["version"], target_company_id=target,
        reason="Testar hur flyttförslaget hanteras",
    )
    assert supervisor_has_access(origin_address, identity, FIRST_ORG)
    assert not supervisor_has_access(target_address, identity, SECOND_ORG)
    proposal, = companies.list_link_proposals(identity)

    if outcome == "declined":
        decide_admin_link_for_test(person_id, target, approve=False)
    elif outcome == "withdrawn":
        companies.withdraw_link_proposal(origin, proposal["id"], actor=ACTOR)
    elif outcome == "changed_target":
        with engine.begin() as conn:
            conn.execute(supervisors_table.update().where(
                supervisors_table.c.email == target_address,
            ).values(password="ny syntetisk referens"))
        with pytest.raises(companies.CompanyError, match="inaktuellt"):
            decide_admin_link_for_test(person_id, target)
        assert companies.list_link_proposals(identity) == [proposal]
    else:
        companies.change_connection(
            origin, actor=ACTOR, operation="remove", connection_id=origin_link["id"],
            connection_version=origin_link["version"], reason="Återkallar under pågående förslag",
        )

    if outcome != "changed_target":
        assert companies.list_link_proposals(identity) == []
        with pytest.raises(companies.CompanyError):
            companies.decide_link_proposal(
                identity, proposal["id"], approve=True, expected_account_id=person_id,
                expected_password_hash="unused",
            )
    assert supervisor_has_access(origin_address, identity, FIRST_ORG) is (outcome != "removed_source")
    assert not supervisor_has_access(target_address, identity, SECOND_ORG)


@pytest.mark.parametrize("legacy_membership", [False, True])
def test_remove_connection_revokes_verified_aliases(company_db, legacy_membership):
    engine, _ = company_db
    address = "first@example.com"
    reference = hash_value(address)
    company_id = _company(FIRST_ORG, address)
    unrelated = _company(SECOND_ORG, "second@example.com")
    person_id, pnr_hash = _person(engine)
    _link(company_id, person_id)
    _link(unrelated, person_id)
    with engine.begin() as conn:
        alias = conn.execute(
            supervisor_connections_table.insert().values(
                supervisor_email=reference, user_personnummer=pnr_hash
            )
        ).inserted_primary_key[0]
        if legacy_membership:
            conn.execute(company_users_table.update().where(
                company_users_table.c.company_id == company_id
            ).values(email=reference))
            conn.execute(
                supervisors_table.update()
                .where(supervisors_table.c.email == address)
                .values(email=reference)
            )

    selected = get_supervisor_login_details_for_orgnr(FIRST_ORG)
    assert selected["email_hash"] == (reference if legacy_membership else address)
    assert supervisor_has_access(selected["email_hash"], pnr_hash)
    detail = companies.get_company(company_id)
    connection = next(row for row in detail["connections"] if row["id"] == alias)
    assert connection["access_confirmed"]
    companies.change_connection(
        company_id,
        operation="remove",
        actor=ACTOR,
        reason="Dokumenterad återkallelse",
        connection_id=alias,
        connection_version=connection["version"],
    )

    assert not supervisor_has_access(selected["email_hash"], pnr_hash)
    with engine.connect() as conn:
        assert set(conn.scalars(select(supervisor_connections_table.c.supervisor_email))) == {
            "second@example.com"
        }
        assert conn.scalar(select(users_table.c.id)) == person_id
        assert conn.scalar(select(user_pdfs_table.c.filename)) == "Testintyg.pdf"


@pytest.mark.parametrize("operation", ["remove", "delete_company"])
def test_legacy_hashed_membership_exposes_plaintext_only_relation(company_db, operation):
    engine, _ = company_db
    address = "first@example.com"
    reference = hash_value(address)
    company_id = _company(FIRST_ORG, address)
    person_id, pnr_hash = _person(engine)
    _link(company_id, person_id)
    with engine.begin() as conn:
        conn.execute(supervisors_table.update().values(email=reference))
        conn.execute(company_users_table.update().values(email=reference))
    assert not supervisor_has_access(reference, pnr_hash)
    detail = companies.get_company(company_id)
    assert detail["connection_total"] == 1
    connection = detail["connections"][0]
    assert connection["user_id"] == person_id
    assert not connection["access_confirmed"]

    if operation == "remove":
        companies.change_connection(
            company_id,
            operation="remove",
            actor=ACTOR,
            reason="Dokumenterad återkallelse",
            connection_id=connection["id"],
            connection_version=connection["version"],
        )
    else:
        companies.delete_company(company_id, actor=ACTOR, version=detail["version"])

    with engine.connect() as conn:
        assert conn.scalar(select(supervisor_connections_table.c.id)) is None
        assert conn.scalar(select(users_table.c.id)) == person_id
        assert conn.scalar(select(user_pdfs_table.c.filename)) == "Testintyg.pdf"


@pytest.mark.parametrize(
    "conflict",
    ["private_account", "company_credential", "membership", "legacy_membership", "legacy_credential"],
)
def test_remove_connection_preserves_rows_on_identity_conflict(company_db, conflict):
    engine, audits = company_db
    address = "first@example.com"
    reference = hash_value(address)
    company_id = _company(FIRST_ORG, address)
    unrelated = _company(SECOND_ORG, "second@example.com")
    person_id, pnr_hash = _person(engine)
    _link(company_id, person_id)
    connection = companies.get_company(company_id)["connections"][0]
    with engine.begin() as conn:
        if conflict == "private_account":
            conn.execute(
                pending_users_table.insert().values(
                    username="Väntande testperson", email="pending@example.com",
                    personnummer=pnr_hash,
                )
            )
        elif conflict in {"company_credential", "legacy_credential"}:
            pending_email = reference
            if conflict == "legacy_credential":
                conn.execute(
                    supervisor_connections_table.insert().values(
                        supervisor_email=reference, user_personnummer=pnr_hash
                    )
                )
                conn.execute(
                    supervisors_table.update()
                    .where(supervisors_table.c.email == address)
                    .values(email=reference)
                )
                conn.execute(
                    company_users_table.update()
                    .where(company_users_table.c.company_id == company_id)
                    .values(email=reference)
                )
                pending_email = address
            conn.execute(
                pending_supervisors_table.insert().values(
                    email=pending_email, name="Väntande kontakt"
                )
            )
        else:
            alternate = reference
            if conflict == "legacy_membership":
                conn.execute(
                    supervisor_connections_table.update().values(supervisor_email=reference)
                )
                conn.execute(
                    supervisors_table.update()
                    .where(supervisors_table.c.email == address)
                    .values(email=reference)
                )
                conn.execute(
                    company_users_table.update()
                    .where(company_users_table.c.company_id == company_id)
                    .values(email=reference)
                )
                alternate = address
            conn.execute(
                company_users_table.insert().values(
                    company_id=unrelated, role="foretagskonto", email=alternate,
                    name="Äldre kontakt",
                )
            )

    detail = companies.get_company(company_id)
    connection = detail["connections"][0]
    assert not connection["access_confirmed"]
    audit_before = list(audits)
    link_rows = (
        select(supervisor_connections_table)
        .where(supervisor_connections_table.c.user_personnummer == pnr_hash)
        .order_by(supervisor_connections_table.c.id)
    )
    with engine.connect() as conn:
        links_before = conn.execute(link_rows).all()
    assert links_before
    with pytest.raises(companies.CompanyError) as error:
        companies.change_connection(
            company_id,
            operation="remove",
            actor=ACTOR,
            reason="Dokumenterad återkallelse",
            connection_id=connection["id"],
            connection_version=connection["version"],
        )

    assert error.value.status == 409
    assert audits == audit_before
    with engine.connect() as conn:
        assert conn.execute(link_rows).all() == links_before
    if conflict != "private_account":
        login = detail["logins"][0]
        with pytest.raises(companies.CompanyError):
            companies.delete_login(company_id, login["id"], actor=ACTOR, version=login["version"])
        assert companies.get_company(company_id)["connections"] == detail["connections"]
        assert audits == audit_before


def test_portal_selection_survives_contact_edits_and_restricts_new_access(company_db):
    engine, _ = company_db
    company_id = _company(FIRST_ORG, "first@example.com")
    first = companies.get_company(company_id)["logins"][0]
    person_id, pnr_hash = _person(engine)
    _link(company_id, person_id, first["id"])
    selected_id = _seed_legacy_login(engine, company_id, "second@example.com")
    with engine.begin() as conn:
        for login_id, year in ((first["id"], 2020), (selected_id, 2021)):
            conn.execute(
                company_users_table.update()
                .where(company_users_table.c.id == login_id)
                .values(updated_at=datetime(year, 1, 1, tzinfo=timezone.utc))
            )

    detail = companies.get_company(company_id)
    first, selected = detail["logins"]
    assert not first["portal_selected"]
    assert selected["id"] == selected_id and selected["portal_selected"]
    assert not detail["connections"][0]["access_confirmed"]
    with pytest.raises(companies.CompanyError, match="använder i portalen"):
        _link(company_id, person_id, first["id"])

    before = get_supervisor_login_details_for_orgnr(FIRST_ORG)
    companies.update_login(
        company_id,
        first["id"],
        {"name": "Ny kontakt", "email": "new@example.com"},
        version=first["version"],
        actor=ACTOR,
    )

    assert get_supervisor_login_details_for_orgnr(FIRST_ORG) == before
    assert not supervisor_has_access(before["email_hash"], pnr_hash)
    assert companies.get_connection_destination(company_id)["login_id"] == selected_id
    _link(company_id, person_id, selected_id)
    assert supervisor_has_access(before["email_hash"], pnr_hash)
    assert {
        row["login_id"]: row["access_confirmed"]
        for row in companies.get_company(company_id)["connections"]
    } == {first["id"]: False, selected_id: True}


def test_move_requires_current_destination_login_version(company_db):
    engine, _ = company_db
    origin = _company(FIRST_ORG, "first@example.com")
    target = _company(SECOND_ORG, "second@example.com")
    person_id, _ = _person(engine)
    _link(origin, person_id)
    source = companies.get_company(origin)["connections"][0]
    destination = companies.get_connection_destination(target)
    companies.update_login(
        target,
        destination["login_id"],
        {"name": "Ny kontakt", "email": "second@example.com"},
        version=destination["login_version"],
        actor=ACTOR,
    )

    with pytest.raises(companies.CompanyError, match="har ändrats"):
        companies.change_connection(
            origin,
            operation="move",
            actor=ACTOR,
            reason="Dokumenterad rättelse",
            connection_id=source["id"],
            connection_version=source["version"],
            target_company_id=target,
            target_login_id=destination["login_id"],
            target_login_version=destination["login_version"],
        )

    assert companies.get_company(origin)["connections"] == [source]
    assert companies.get_company(target)["connections"] == []


def test_move_preserves_source_when_destination_has_no_unique_portal_owner(company_db):
    engine, audits = company_db
    origin = _company(FIRST_ORG, "first@example.com")
    address = "second@example.com"
    with engine.begin() as conn:
        target = conn.scalar(
            companies_table.insert().values(orgnr=SECOND_ORG, name="Andra företaget")
            .returning(companies_table.c.id)
        )
    _seed_legacy_login(engine, target, address)
    person_id, _ = _person(engine)
    _link(origin, person_id)
    source = companies.get_company(origin)["connections"][0]
    destination = companies.get_connection_destination(target)
    with engine.begin() as conn:
        another_owner = conn.scalar(
            companies_table.insert().values(orgnr="5566778899", name="Tredje företaget")
            .returning(companies_table.c.id)
        )
        conn.execute(company_users_table.insert().values(
            company_id=another_owner, role="foretagskonto", email=address, name="Annan kontakt",
        ))
    before = len(audits)
    with pytest.raises(companies.CompanyError, match="portalinloggning behöver utredas"):
        companies.get_connection_destination(target)
    with pytest.raises(companies.CompanyError, match="portalinloggning behöver utredas"):
        companies.change_connection(
            origin,
            operation="move",
            actor=ACTOR,
            reason="Dokumenterad rättelse",
            connection_id=source["id"],
            connection_version=source["version"],
            target_company_id=target,
            target_login_id=destination["login_id"],
            target_login_version=destination["login_version"],
        )
    assert companies.get_company(origin)["connections"] == [source]
    assert companies.get_company(target)["connections"] == []
    assert len(audits) == before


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
    person_id, _ = _person(engine)
    _link(company_id, person_id, first_login["id"])
    second_login = _seed_legacy_login(engine, company_id, "second@example.com")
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


@pytest.mark.parametrize("operation", ["login", "company"])
def test_company_deletion_keeps_credential_claimed_by_legacy_portal_membership(company_db, operation):
    engine, audits = company_db
    address = "owner@example.test"
    company_id = _company(FIRST_ORG, address)
    with engine.begin() as conn:
        other_id = conn.execute(companies_table.insert().values(
            orgnr=SECOND_ORG, name="Testbolag med äldre kontakt",
        ).returning(companies_table.c.id)).scalar_one()
        conn.execute(company_users_table.insert().values(
            company_id=other_id, role="foretagskonto", name="Äldre kontakt",
            email=f"\r\n{address}\n",
        ))
        portal = get_company_portal_logins(conn, (company_id, other_id))
        assert portal[other_id].email_reference == address
    detail = companies.get_company(company_id)
    login, = detail["logins"]
    audits_before = list(audits)

    with pytest.raises(companies.CompanyError) as error:
        if operation == "login":
            companies.delete_login(company_id, login["id"], actor=ACTOR, version=login["version"])
        else:
            companies.delete_company(company_id, actor=ACTOR, version=detail["version"])

    assert error.value.status == 409
    assert audits == audits_before
    assert verify_supervisor_credentials(address, "test-pass-12345")
    assert companies.get_company(company_id)["logins"] == detail["logins"]
    assert companies.get_company(other_id) is not None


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


@pytest.mark.parametrize("old_login_active", [True, False], ids=["active", "pending"])
def test_replacement_login_cannot_use_an_older_private_request(company_db, old_login_active):
    engine, _ = company_db
    old_address, new_address = "old-portal@example.test", "new-portal@example.test"
    company_id = _company(FIRST_ORG, old_address, active=old_login_active)
    _company(SECOND_ORG, "other-portal@example.test")
    _, identity = _person(engine)
    requests = organization_link_requests_table
    with engine.begin() as conn:
        rows = conn.execute(requests.insert().returning(requests.c.id), [
            {
                "orgnr_normalized": orgnr, "user_personnummer": person, "status": status,
                "user_name": "Testperson", "user_email": "person@example.com",
            }
            for orgnr, person, status in (
                (FIRST_ORG, identity, "pending"),
                (FIRST_ORG, "b" * 64, "approved"),
                (SECOND_ORG, identity, "pending"),
            )
        ]).scalars().all()
    request_id, existing_decision, unrelated = rows
    login, = companies.get_company(company_id)["logins"]
    companies.delete_login(company_id, login["id"], actor=ACTOR, version=login["version"])
    companies.add_login(company_id, {"name": "Ersättare", "email": new_address}, actor=ACTOR)
    assert supervisor_activate_account(new_address, "test-pass-12345")

    with pytest.raises(companies.CompanyError, match="finns inte längre"):
        companies.resolve_request(
            company_id, "person", request_id, actor=ACTOR, decision="approve",
            reason="Försöker följa upp ett tidigare ärende",
        )
    assert approve_organization_link_request(request_id, new_address, FIRST_ORG) == (
        False, None, "missing_request",
    )
    assert not supervisor_has_access(new_address, identity, FIRST_ORG)
    with engine.connect() as conn:
        assert conn.execute(select(requests.c.id, requests.c.status).order_by(
            requests.c.id,
        )).all() == [(existing_decision, "approved"), (unrelated, "pending")]


def test_removing_dormant_login_preserves_pending_private_request(company_db):
    engine, _ = company_db
    company_id = _company(FIRST_ORG, "old-portal@example.test")
    older, = companies.get_company(company_id)["logins"]
    current_id = _seed_legacy_login(engine, company_id, "current-portal@example.test")
    _, identity = _person(engine)
    requests = organization_link_requests_table
    with engine.begin() as conn:
        request_id = conn.execute(requests.insert().values(
            orgnr_normalized=FIRST_ORG, user_personnummer=identity, status="pending",
            user_name="Testperson", user_email="person@example.com",
        ).returning(requests.c.id)).scalar_one()
    assert companies.get_connection_destination(company_id)["login_id"] == current_id

    companies.delete_login(company_id, older["id"], actor=ACTOR, version=older["version"])

    companies.resolve_request(
        company_id, "person", request_id, actor=ACTOR, decision="approve",
        reason="Kontoinnehavaren valde detta företag",
    )
    assert supervisor_has_access(hash_value("current-portal@example.test"), identity, FIRST_ORG)


@pytest.mark.parametrize("legacy_active", [True, False])
def test_company_login_validates_updates_and_repairs_only_matching_legacy_identity(
    company_db, legacy_active
):
    engine, _ = company_db
    old_email = "first@example.com"
    company_id = _company(FIRST_ORG, old_email)
    person_id, person_reference = _person(engine)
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

    matching_address = {"name": "Ny kontakt", "email": "FIRST@example.com"}
    if not legacy_active:
        assert get_supervisor_login_details_for_orgnr(FIRST_ORG) is None
        assert not supervisor_has_access(old_email, person_reference, FIRST_ORG)
        before = companies.get_company(company_id)
        with pytest.raises(companies.CompanyError, match="återaktivera") as error:
            companies.update_login(
                company_id, login["id"], matching_address, version=login["version"], actor=ACTOR,
            )
        assert (error.value.status, error.value.field) == (409, "email")
        assert companies.get_company(company_id) == before
        assert get_supervisor_login_details_for_orgnr(FIRST_ORG) is None
        assert not supervisor_has_access(old_email, person_reference, FIRST_ORG)
        return

    assert get_supervisor_login_details_for_orgnr(FIRST_ORG)["email_hash"] == legacy
    assert supervisor_has_access(legacy, person_reference, FIRST_ORG)
    companies.update_login(
        company_id, login["id"], matching_address, version=login["version"], actor=ACTOR,
    )
    corrected = companies.get_company(company_id)
    assert corrected["logins"][0]["email"] == old_email
    assert corrected["connections"][0]["user_id"] == person_id
    assert get_supervisor_login_details_for_orgnr(FIRST_ORG)["email_hash"] == old_email
    assert supervisor_has_access(old_email, person_reference, FIRST_ORG)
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


def test_update_company_contact_merges_already_effective_aliases(company_db):
    engine, _ = company_db
    address = "first@example.com"
    revised_address = "revised@example.com"
    company_id = _company(FIRST_ORG, address)
    person_id, pnr_hash = _person(engine)
    _link(company_id, person_id)
    with engine.begin() as conn:
        conn.execute(
            supervisor_connections_table.insert().values(
                supervisor_email=hash_value(address), user_personnummer=pnr_hash
            )
        )
        conn.execute(
            supervisor_link_requests_table.insert(),
            [
                {"supervisor_email": reference, "user_personnummer": pnr_hash}
                for reference in (address, hash_value(address))
            ],
        )
    before = companies.get_company(company_id)
    assert before["connection_total"] == 2
    assert before["request_total"] == 2
    assert all(row["access_confirmed"] for row in before["connections"])
    login = before["logins"][0]
    companies.update_login(
        company_id, login["id"], {"name": "Ny kontakt", "email": revised_address},
        version=login["version"], actor=ACTOR,
    )

    after = companies.get_company(company_id)
    assert after["connection_total"] == 1
    assert after["request_total"] == 1
    assert after["connections"][0]["access_confirmed"]
    assert supervisor_has_access(revised_address, pnr_hash, FIRST_ORG)
    assert not supervisor_has_access(address, pnr_hash, FIRST_ORG)


def test_update_company_contact_does_not_restore_dormant_access(company_db):
    engine, audits = company_db
    address = "first@example.com"
    company_id = _company(FIRST_ORG, address)
    person_id, linked = _person(engine)
    dormant = hash_value("9002011234")
    _link(company_id, person_id)
    reference = hash_value(address)
    with engine.begin() as conn:
        conn.execute(
            users_table.insert().values(
                username="Äldre privatkonto", email="legacy-person@example.com",
                password="unused", personnummer=dormant,
            )
        )
        conn.execute(supervisors_table.update().values(email=reference))
        conn.execute(supervisor_connections_table.update().values(supervisor_email=reference))
        conn.execute(
            supervisor_connections_table.insert().values(
                supervisor_email=address, user_personnummer=dormant
            )
        )

    login = companies.get_company(company_id)["logins"][0]
    companies.update_login(
        company_id,
        login["id"],
        {"name": "Ny kontakt", "email": address},
        version=login["version"],
        actor=ACTOR,
    )
    selected = get_supervisor_login_details_for_orgnr(FIRST_ORG)
    assert selected["name"] == "Ny kontakt"
    assert selected["email_hash"] == reference
    assert supervisor_has_access(selected["email_hash"], linked, FIRST_ORG)
    assert not supervisor_has_access(selected["email_hash"], dormant, FIRST_ORG)

    detail = companies.get_company(company_id)
    assert sorted(row["access_confirmed"] for row in detail["connections"]) == [False, True]
    login = detail["logins"][0]
    audit_before = list(audits)
    with pytest.raises(companies.CompanyError, match="återaktivera"):
        companies.update_login(
            company_id,
            login["id"],
            {"name": "Ny kontakt", "email": "revised@example.com"},
            version=login["version"],
            actor=ACTOR,
        )
    assert audits == audit_before
    assert get_supervisor_login_details_for_orgnr(FIRST_ORG) == selected
    assert companies.get_company(company_id)["connections"] == detail["connections"]


def test_request_decision_rejects_replaced_generation_with_unchanged_details(company_db):
    engine, _ = company_db
    company_id = _company(FIRST_ORG, "first@example.com")
    _, identity = _person(engine)
    requests = organization_link_requests_table
    with engine.begin() as conn:
        request_id = conn.execute(requests.insert().values(
            orgnr_normalized=FIRST_ORG, user_personnummer=identity,
            user_name="Testperson", user_email="person@example.com",
        )).inserted_primary_key[0]
    original, = companies.get_company(company_id)["requests"]
    with engine.begin() as conn:
        conn.execute(
            requests.update().where(requests.c.id == request_id)
            .values(request_generation="b" * 32, updated_at=requests.c.updated_at)
        )

    with pytest.raises(companies.CompanyError, match="Förfrågan har ändrats") as error:
        companies.resolve_request(
            company_id, "person", request_id, actor=ACTOR, decision="reject",
            reason="Fel företag", request_version=original["request_version"],
        )
    assert error.value.status == 409
    detail = companies.get_company(company_id)
    current, = detail["requests"]
    assert current["status"] == "pending"
    assert current["request_version"] != original["request_version"]
    assert detail["link_history"] == []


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


def test_rejection_keeps_request_with_conflicting_company_identity(company_db):
    engine, _ = company_db
    address = "first@example.com"
    company_id = _company(FIRST_ORG, address)
    _, pnr_hash = _person(engine)
    with engine.begin() as conn:
        other = conn.execute(companies_table.insert().values(
            name="Annat testföretag", orgnr=SECOND_ORG,
        )).inserted_primary_key[0]
        conn.execute(company_users_table.insert().values(
            company_id=other, role="foretagskonto", name="Äldre kontakt",
            email=hash_value(address),
        ))
        request_id = conn.execute(supervisor_link_requests_table.insert().values(
            user_personnummer=pnr_hash, supervisor_email=address,
        )).inserted_primary_key[0]

    with pytest.raises(companies.CompanyError, match="annan företagsinloggning"):
        companies.resolve_request(
            company_id, "company", request_id, actor=ACTOR, decision="reject",
            reason="Syntetisk verifiering",
        )
    with engine.connect() as conn:
        assert conn.scalar(select(supervisor_link_requests_table.c.id)) == request_id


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


@pytest.fixture(params=["empty_db", "admin_postgres"], ids=["sqlite", "postgres"])
def legacy_company_references_db(request):
    return request.getfixturevalue(request.param)


def test_billing_export_keeps_snapshot_during_renames(legacy_company_references_db, monkeypatch):
    engine = legacy_company_references_db
    if engine.dialect.name == "sqlite":
        with engine.connect() as conn:
            conn.exec_driver_sql("PRAGMA journal_mode=WAL")
    first = _company(FIRST_ORG, "one@example.test", name="A")
    second = _company(SECOND_ORG, "two@example.test", name="B")
    monkeypatch.setattr(companies, "_BATCH", 1)
    export = companies.billing_csv()
    header = next(export).lstrip("\ufeff")
    first_line = next(export)
    with engine.begin() as writer:
        for company_id, name in ((first, "Z"), (second, "0")):
            writer.execute(
                companies_table.update().where(companies_table.c.id == company_id).values(name=name)
            )
    rows = csv.DictReader([header, first_line, *export], delimiter=";")
    assert [(row["Organisationsnummer"], row["Företagsnamn"]) for row in rows] == [
        (FIRST_ORG, "A"), (SECOND_ORG, "B"),
    ]
    assert "Z;" in "".join(companies.billing_csv())


def test_legacy_invoice_whitespace_and_long_address(legacy_company_references_db):
    engine = legacy_company_references_db
    company_id = _company(FIRST_ORG, "long@example.test")
    address = "A" * 1000
    with engine.begin() as conn:
        conn.execute(companies_table.update().values(
            invoice_reference="\t\u00a0\n", invoice_address=address,
        ))
        assert conn.scalar(companies.missing_billing_count_query()) == 1
    rows, total = companies.list_billing(missing_only=True)
    assert total == 1
    assert rows[0]["billing_missing"] == ["Fakturareferens"]
    companies.update_company(
        company_id, {**rows[0], "invoice_reference": "Ny referens"},
        actor=ACTOR, version=rows[0]["version"],
    )
    assert companies.get_company(company_id)["invoice_address"] == address
    assert companies.list_billing(missing_only=True) == ([], 0)


def test_company_deletion_detaches_legacy_standard_membership(legacy_company_references_db):
    engine = legacy_company_references_db
    company_id = _company(FIRST_ORG, "old@example.test")
    assert supervisors.prepare_company_email_lookups() == 1
    with engine.begin() as conn:
        conn.execute(company_users_table.insert().values(
            company_id=company_id, role="standard", name="Person", email="person@example.test",
        ))
    detail = companies.get_company(company_id)
    companies.delete_company(company_id, actor=ACTOR, version=detail["version"])
    with engine.connect() as conn:
        assert conn.execute(select(supervisors.company_email_lookups_table)).first() is None
        member = conn.execute(select(company_users_table)).one()
        assert (member.company_id, member.role, member.email) == (None, "standard", "person@example.test")


def test_prepared_email_lookups_avoid_cold_hash_scan(legacy_company_references_db, monkeypatch):
    engine = legacy_company_references_db
    address = "one@example.test"
    first = _company(FIRST_ORG, address)
    _company(SECOND_ORG, "two@example.test")
    _, identity = _person(engine)
    digest = hash_value(address)
    unknown = hash_value("unknown@example.test")
    with engine.begin() as conn:
        supervisors.migrate_company_email_lookups(conn)
        conn.execute(supervisor_connections_table.insert(), [
            {"supervisor_email": value, "user_personnummer": identity}
            for value in (digest, unknown)
        ])
        conn.execute(pending_supervisors_table.insert().values(name="Okänd", email=unknown))

    assert supervisors.prepare_company_email_lookups() == 2
    monkeypatch.setattr(supervisors, "_email_hashes", OrderedDict())
    with monkeypatch.context() as patch:
        def unexpected_hash(_address):
            pytest.fail("Förberedda adresser ska inte behöva hashberäknas på nytt.")

        patch.setattr(hashing, "hash_value", unexpected_hash)
        assert supervisors.prepare_company_email_lookups() == 0
        assert companies.list_companies(status="active")[1] == 2
        with engine.connect() as conn:
            assert companies.billing_counts(conn, (first,))[first]["user_count"] == 1
            assert supervisors.find_company_login_addresses(conn, {digest, unknown}) == {
                digest: address
            }

    with engine.begin() as conn:
        conn.execute(company_users_table.update().where(
            company_users_table.c.company_id == first,
        ).values(email="new@example.test"))
        assert supervisors.find_company_login_addresses(conn, {digest}) == {}
    assert supervisors.prepare_company_email_lookups() == 1
    monkeypatch.setattr(hashing, "SALT", "annat-testvärde")
    assert supervisors.prepare_company_email_lookups() == 2
    monkeypatch.setattr(hashing, "TEST_HASH_ITERATIONS", hashing.TEST_HASH_ITERATIONS + 1)
    assert supervisors.prepare_company_email_lookups() == 2


def _assert_billing_matches_companies(expected_people, *, sort="name"):
    expected_counts = {}
    for company_id, person_ids in expected_people.items():
        company = companies.get_company(company_id)
        assert {row["user_id"] for row in company["connections"]} == person_ids
        expected_counts[company["orgnr"]] = len(person_ids)
        people, total = companies.get_billing_people(company_id)
        assert total == len(people) == len(person_ids)
        assert {row["user_id"] for row in people} == person_ids
        assert sum(row["connection_count"] for row in people) == company["connection_total"]

    for page_size in (1, len(expected_counts)):
        listed = []
        for page in range(1, len(expected_counts) // page_size + 1):
            rows, total = companies.list_billing(page=page, per_page=page_size, sort=sort)
            assert total == len(expected_counts)
            listed.extend((row["orgnr"], row["user_count"]) for row in rows)
        assert sorted(listed) == sorted(expected_counts.items())

    legacy = list_companies_for_invoicing()
    assert {row["orgnr"]: row["user_count"] for row in legacy} == expected_counts

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(companies, "_BATCH", 1)
        content = "".join(companies.billing_csv(sort=sort)).lstrip("\ufeff")
    export = csv.DictReader(io.StringIO(content), delimiter=";")
    counts = [(row["Organisationsnummer"], int(row["Anslutna personer"])) for row in export]
    assert sorted(counts) == sorted(expected_counts.items())


def test_billing_includes_verified_legacy_references(legacy_company_references_db):
    engine = legacy_company_references_db
    address = "first@example.test"
    first = _company_without_login(engine)
    _seed_legacy_login(engine, first, address)
    second = _company(SECOND_ORG, "mål@example.test")
    person_id, identity = _person(engine)
    with engine.begin() as conn:
        for reference in (address, "\t\u00a0MÅL@EXAMPLE.TEST\u2003\t", "  MÅL@EXAMPLE.TEST  "):
            conn.execute(supervisor_connections_table.insert().values(
                supervisor_email=reference, user_personnummer=identity,
            ))

    _assert_billing_matches_companies({first: {person_id}, second: {person_id}})


def test_billing_counts_a_shared_reference_only_for_its_exact_owner(
    legacy_company_references_db,
):
    engine = legacy_company_references_db
    address = "first@example.test"
    first = _company_without_login(engine)
    _seed_legacy_login(engine, first, address)
    person_id, identity = _person(engine)
    with engine.begin() as conn:
        second = conn.execute(companies_table.insert().values(
            name="Andra företaget", orgnr=SECOND_ORG,
        )).inserted_primary_key[0]
        conn.execute(company_users_table.insert().values(
            company_id=second, role="foretagskonto", email=address, name="Annan kontakt",
        ))
        conn.execute(supervisor_connections_table.insert().values(
            supervisor_email=hash_value(address), user_personnummer=identity,
        ))

    _assert_billing_matches_companies({first: {person_id}, second: set()})


@pytest.mark.parametrize("sort", ["name", "name_desc"])
def test_billing_plaintext_link_belongs_to_hash_not_invalid_address(
    legacy_company_references_db, sort,
):
    engine = legacy_company_references_db
    address = "kontakt@example.test"
    first = _company_without_login(engine)
    _seed_legacy_login(engine, first, address)
    person_id, identity = _person(engine)
    with engine.begin() as conn:
        second = conn.execute(companies_table.insert().values(
            name="Andra företaget", orgnr=SECOND_ORG,
        )).inserted_primary_key[0]
        conn.execute(company_users_table.insert().values(
            company_id=second, role="foretagskonto", email=address + "\n", name="Äldre kontakt",
        ))
        conn.execute(supervisor_connections_table.insert().values(
            supervisor_email=address, user_personnummer=identity,
        ))

    _assert_billing_matches_companies({first: {person_id}, second: set()}, sort=sort)


def test_billing_skips_hashing_unlinked_memberships(company_db, monkeypatch):
    engine, _ = company_db
    first = _company_without_login(engine)
    _seed_legacy_login(engine, first, "first@example.test")
    _company(SECOND_ORG, "second@example.test")

    def unexpected_hash(_value):
        pytest.fail("Faktureringen ska inte hasha adresser utan personkopplingar.")

    monkeypatch.setattr("functions.hashing.hash_value", unexpected_hash)
    rows, total = companies.list_billing()
    assert total == 2
    assert [(row["foretagskonto_count"], row["user_count"]) for row in rows] == [(1, 0), (1, 0)]
    assert companies.get_billing_people(first) == ([], 0)
    monkeypatch.setattr(companies, "_BATCH", 1)
    assert len(list(companies.billing_csv())) == 3
    assert [row["user_count"] for row in list_companies_for_invoicing()] == [0, 0]


def test_billing_keeps_valid_login_when_an_older_address_has_a_line_break(
    legacy_company_references_db,
):
    engine = legacy_company_references_db
    address = "kontakt@example.test"
    first = _company(FIRST_ORG, address, name="A")
    person_id, identity = _person(engine)
    with engine.begin() as conn:
        second = conn.execute(companies_table.insert().values(
            name="B", orgnr=SECOND_ORG,
        )).inserted_primary_key[0]
        conn.execute(company_users_table.insert().values(
            company_id=second, role="foretagskonto", email=address + "\n", name="Äldre kontakt",
        ))
        conn.execute(supervisor_connections_table.insert().values(
            supervisor_email=hash_value(address), user_personnummer=identity,
        ))

    _assert_billing_matches_companies({first: {person_id}, second: set()})


@pytest.mark.parametrize("operation", ["remove", "move", "delete_company"])
@pytest.mark.parametrize("hashed_membership", [False, True], ids=["email-member", "hash-member"])
def test_legacy_connection_selection_matches_company_deletion(
    legacy_company_references_db, operation, hashed_membership
):
    engine = legacy_company_references_db
    address = "mål@example.test"
    other_address = "mal@example.test"
    destination_address = "flytt@example.test"
    reference = hash_value(address)
    legacy_email = "\t\u00a0MÅL@EXAMPLE.TEST\u2003\t"
    legacy_hash = f"\t {reference.upper()} \u00a0"
    origin = _company(FIRST_ORG, address)
    unrelated = _company(SECOND_ORG, other_address)
    person_id, pnr_hash = _person(engine)

    if operation == "move":
        destination = _company("5566778899", destination_address)
    with engine.begin() as conn:
        if hashed_membership:
            conn.execute(company_users_table.update().where(
                company_users_table.c.company_id == origin
            ).values(email=reference))
            conn.execute(supervisors_table.update().where(
                supervisors_table.c.email == address
            ).values(email=reference))
        links = supervisor_connections_table
        email_id = conn.execute(links.insert().values(
            supervisor_email=legacy_email, user_personnummer=pnr_hash,
        )).inserted_primary_key[0]
        hash_id = conn.execute(links.insert().values(
            supervisor_email=legacy_hash, user_personnummer=pnr_hash,
        )).inserted_primary_key[0]
        unrelated_id = conn.execute(links.insert().values(
            supervisor_email=other_address, user_personnummer=pnr_hash,
        )).inserted_primary_key[0]
        requests = supervisor_link_requests_table
        origin_request = conn.execute(requests.insert().values(
            supervisor_email=legacy_email, user_personnummer=pnr_hash,
        )).inserted_primary_key[0]
        unrelated_request = conn.execute(requests.insert().values(
            supervisor_email="\t\u00a0MAL@EXAMPLE.TEST\u2003\t", user_personnummer=pnr_hash,
        )).inserted_primary_key[0]

    first = companies.get_company(origin, per_page=1)
    second = companies.get_company(origin, people_page=2, per_page=1)
    after_last = companies.get_company(origin, people_page=3, per_page=1)
    assert first["connection_total"] == second["connection_total"] == 2
    assert after_last["connection_total"] == 2
    assert after_last["connections"] == []
    first_connection, = first["connections"]
    second_connection, = second["connections"]
    assert {first_connection["id"], second_connection["id"]} == {email_id, hash_id}
    for record in (first_connection, second_connection):
        assert record["login_id"] == first["logins"][0]["id"]
        assert record["user_id"] == person_id
        assert not record["access_confirmed"]
    assert first["request_total"] == 1
    selected_request, = first["requests"]
    assert selected_request["id"] == origin_request
    assert selected_request["status"] == "pending"
    assert selected_request["login_id"] == first["logins"][0]["id"]
    unrelated_page = companies.get_company(unrelated, per_page=1)
    assert unrelated_page["connection_total"] == 1
    unrelated_connection, = unrelated_page["connections"]
    assert unrelated_connection["id"] == unrelated_id
    assert unrelated_page["request_total"] == 1
    assert unrelated_page["requests"][0]["id"] == unrelated_request

    with pytest.raises(companies.CompanyError) as conflict:
        companies.change_connection(
            origin, actor=ACTOR, operation="remove", reason="Verifierad rättelse",
            connection_id=unrelated_id, connection_version=unrelated_connection["version"],
        )
    assert conflict.value.status == 409
    with pytest.raises(companies.CompanyError) as request_conflict:
        companies.resolve_request(
            origin, "company", unrelated_request, actor=ACTOR, decision="reject",
            reason="Verifierad rättelse",
        )
    assert request_conflict.value.status == 404

    if operation == "delete_company":
        companies.delete_company(origin, actor=ACTOR, version=first["version"])
        assert companies.get_company(origin) is None
    else:
        selected = first_connection if operation == "move" else second_connection
        target = {}
        if operation == "move":
            selected_destination = companies.get_connection_destination(destination)
            target = {
                "target_company_id": destination,
                "target_login_id": selected_destination["login_id"],
                "target_login_version": selected_destination["login_version"],
            }
        companies.change_connection(
            origin, actor=ACTOR, operation=operation, reason="Verifierad rättelse",
            connection_id=selected["id"], connection_version=selected["version"], **target,
        )
        if operation == "move":
            assert companies.get_company(origin)["connection_total"] == 2
            decide_admin_link_for_test(person_id, destination)
        assert companies.get_company(origin)["connection_total"] == 0
        companies.resolve_request(
            origin, "company", selected_request["id"], actor=ACTOR, decision="reject",
            reason="Verifierad rättelse",
        )
        assert companies.get_company(origin)["request_total"] == 0

    expected_references = {other_address}
    if operation == "move":
        expected_references.add(destination_address)
        assert companies.get_company(destination)["connection_total"] == 1
    with engine.connect() as conn:
        assert set(conn.scalars(select(links.c.supervisor_email))) == expected_references
        assert conn.scalar(select(links.c.id).where(links.c.id == unrelated_id)) == unrelated_id
        assert conn.scalars(select(requests.c.id)).all() == [unrelated_request]
        assert conn.scalar(select(users_table.c.personnummer)) == pnr_hash
        assert conn.scalar(select(user_pdfs_table.c.filename)) == "Testintyg.pdf"


def test_legacy_company_request_approval_uses_selected_portal_login(
    legacy_company_references_db,
):
    engine = legacy_company_references_db
    address = "mål@example.test"
    other_address = "mal@example.test"
    company_id = _company_without_login(engine)
    login_id = _seed_legacy_login(engine, company_id, address)
    unrelated = _company(SECOND_ORG, other_address)
    person_id, pnr_hash = _person(engine)
    requests = supervisor_link_requests_table
    with engine.begin() as conn:
        request_id = conn.execute(requests.insert().values(
            supervisor_email="\t\u00a0MÅL@EXAMPLE.TEST\u2003\t", user_personnummer=pnr_hash,
        )).inserted_primary_key[0]
        unrelated_id = conn.execute(requests.insert().values(
            supervisor_email="\t\u00a0MAL@EXAMPLE.TEST\u2003\t", user_personnummer=pnr_hash,
        )).inserted_primary_key[0]

    portal = get_supervisor_login_details_for_orgnr(FIRST_ORG)
    assert portal["email_hash"] == hash_value(address)
    target = companies.get_connection_destination(company_id)
    assert target["login_id"] == login_id
    request, = companies.get_company(company_id)["requests"]
    assert request["id"] == request_id
    assert request["login_id"] == login_id
    assert not supervisor_has_access(portal["email_hash"], pnr_hash, FIRST_ORG)

    def unexpected_mail(*args, **kwargs):
        pytest.fail("Godkännande av företagets förfrågan ska inte köa e-post.")

    result = companies.resolve_request(
        company_id, "company", request["id"], actor=ACTOR, decision="approve",
        reason="Verifierat godkännande", target_login_version=target["login_version"],
        queue_mail=unexpected_mail,
    )

    assert result is None
    detail = companies.get_company(company_id)
    assert detail["request_total"] == 0
    assert detail["connections"] == []
    assert not supervisor_has_access(portal["email_hash"], pnr_hash, FIRST_ORG)
    decide_admin_link_for_test(person_id, company_id)
    detail = companies.get_company(company_id)
    connection, = detail["connections"]
    assert connection["login_id"] == login_id
    assert connection["access_confirmed"]
    assert supervisor_has_access(portal["email_hash"], pnr_hash, FIRST_ORG)
    assert not supervisor_has_access(other_address, pnr_hash, SECOND_ORG)
    assert companies.get_company(unrelated)["requests"][0]["id"] == unrelated_id
    links = supervisor_connections_table
    with engine.connect() as conn:
        assert conn.scalars(select(links.c.supervisor_email)).all() == [portal["email_hash"]]
        assert conn.scalars(select(requests.c.id)).all() == [unrelated_id]


@pytest.mark.parametrize("competing_membership", [False, True], ids=["clear-owner", "legacy-owner"])
def test_admin_private_request_approval_uses_verified_portal_target(
    legacy_company_references_db, competing_membership,
):
    engine = legacy_company_references_db
    address = "mål@example.test"
    company_id = _company(FIRST_ORG, address)
    _, pnr_hash = _person(engine)
    requests = organization_link_requests_table
    with engine.begin() as conn:
        request_id = conn.execute(requests.insert().values(
            orgnr_normalized=FIRST_ORG, user_personnummer=pnr_hash,
            user_name="Testperson", user_email="person@example.test",
        )).inserted_primary_key[0]
    before = companies.get_company(company_id)
    assert before["portal_verified"]
    selected, = [login for login in before["logins"] if login["portal_selected"]]
    request, = before["requests"]
    assert request["id"] == request_id and request["status"] == "pending"

    if competing_membership:
        with engine.begin() as conn:
            competitor = conn.execute(companies_table.insert().values(
                name="Annat testföretag", orgnr=SECOND_ORG,
            )).inserted_primary_key[0]
            conn.execute(company_users_table.insert().values(
                company_id=competitor, role="foretagskonto", name="Äldre kontakt",
                email="\t\u00a0MÅL@EXAMPLE.TEST\u2003\t",
            ))

    preview = companies.get_company(company_id)
    expected_approval = not competing_membership
    assert preview["portal_verified"] is expected_approval
    current, = [login for login in preview["logins"] if login["portal_selected"]]
    assert current["portal_verified"] is expected_approval
    assert (current["id"], current["version"]) == (selected["id"], selected["version"])
    assert preview["requests"][0]["id"] == request_id

    queued = []

    def queue(_conn, object_id, *, approved):
        queued.append((object_id, approved))
        return 27

    decision = {
        "actor": ACTOR,
        "decision": "approve",
        "reason": "Verifierat godkännande",
        "login_id": selected["id"],
        "target_login_version": selected["version"],
        "queue_mail": queue,
    }
    if competing_membership:
        with pytest.raises(companies.CompanyError, match="annan företagsinloggning") as error:
            companies.resolve_request(company_id, "person", request_id, **decision)
        assert error.value.status == 409
        assert queued == []
    else:
        assert companies.resolve_request(company_id, "person", request_id, **decision) == 27
        assert queued == [(request_id, True)]

    assert supervisor_has_access(address, pnr_hash, FIRST_ORG) is expected_approval
    detail = companies.get_company(company_id)
    request, = detail["requests"]
    links = supervisor_connections_table
    with engine.connect() as conn:
        stored_references = conn.scalars(
            select(links.c.supervisor_email).where(links.c.user_personnummer == pnr_hash)
        ).all()
    if competing_membership:
        assert request["status"] == "pending"
        assert detail["link_history"] == []
        assert stored_references == []
    else:
        assert request["status"] == "approved"
        assert detail["connections"][0]["login_id"] == selected["id"]
        assert stored_references == [address]


def _preview_company_grant(target, person_id, *, origin=None):
    destination = companies.get_connection_destination(target)
    common = {
        "actor": ACTOR,
        "reason": "Verifierad administrativ rättelse",
        "target_login_id": destination["login_id"],
        "target_login_version": destination["login_version"],
    }
    if origin is None:
        return {"company_id": target, "operation": "add", "person_id": person_id, **common}
    source, = companies.get_company(origin)["connections"]
    return {
        "company_id": origin,
        "operation": "move",
        "target_company_id": target,
        "connection_id": source["id"],
        "connection_version": source["version"],
        **common,
    }


@pytest.mark.parametrize("operation", ["add", "move"])
def test_admin_grant_refuses_competing_legacy_target_membership(
    legacy_company_references_db, operation,
):
    engine = legacy_company_references_db
    address = "mål@example.test"
    origin_address = "origin@example.test"
    target = _company(FIRST_ORG, address)
    origin = _company(SECOND_ORG, origin_address) if operation == "move" else None
    person_id, pnr_hash = _person(engine)
    if origin is not None:
        _link(origin, person_id)
    action = _preview_company_grant(target, person_id, origin=origin)

    requests = supervisor_link_requests_table
    legacy_address = "\t\u00a0MÅL@EXAMPLE.TEST\u2003\t"
    with engine.begin() as conn:
        competitor = conn.execute(companies_table.insert().values(
            orgnr="5566778899", name="Annat företag",
        )).inserted_primary_key[0]
        conn.execute(company_users_table.insert().values(
            company_id=competitor, role="foretagskonto",
            email=legacy_address, name="Annan kontakt",
        ))
        request_id = conn.execute(requests.insert().values(
            supervisor_email=address, user_personnummer=pnr_hash,
        )).inserted_primary_key[0]

    with pytest.raises(companies.CompanyError) as preview_error:
        companies.get_connection_destination(target)
    assert preview_error.value.status == 409
    with pytest.raises(companies.CompanyError) as write_error:
        companies.change_connection(**action)
    assert write_error.value.status == 409

    with engine.connect() as conn:
        links = supervisor_connections_table
        stored = conn.scalars(
            select(links.c.supervisor_email).where(links.c.user_personnummer == pnr_hash)
        ).all()
        assert stored == ([origin_address] if origin is not None else [])
        assert conn.scalars(select(requests.c.id)).all() == [request_id]


@pytest.mark.parametrize("operation", ["add", "move"])
def test_admin_grant_clears_legacy_target_requests_and_can_be_revoked(
    legacy_company_references_db, operation,
):
    engine = legacy_company_references_db
    address = "mål@example.test"
    target = _company_without_login(engine)
    login_id = _seed_legacy_login(engine, target, address)
    similar_address = "mal@example.test"
    unrelated = _company(SECOND_ORG, similar_address)
    origin_address = "origin@example.test"
    origin = _company("5566778899", origin_address) if operation == "move" else None
    person_id, pnr_hash = _person(engine)
    if origin is not None:
        _link(origin, person_id)

    reference = hash_value(address)
    legacy_address = "\t\u00a0MÅL@EXAMPLE.TEST\u2003\t"
    legacy_hash = f"\t {reference.upper()} \u00a0"
    other_person = hash_value("9202021234")
    requests = supervisor_link_requests_table
    links = supervisor_connections_table
    with engine.begin() as conn:
        conn.execute(users_table.insert().values(
            username="Annan testperson", email="annan@example.test",
            password="unused", personnummer=other_person,
        ))
        dormant_id = conn.execute(links.insert().values(
            supervisor_email=legacy_address, user_personnummer=pnr_hash,
        )).inserted_primary_key[0]
        request_ids = {}
        for label, email, personnummer in (
            ("target-address", legacy_address, pnr_hash),
            ("target-hash", legacy_hash, pnr_hash),
            ("other-person", legacy_address, other_person),
            ("other-company", "\t\u00a0MAL@EXAMPLE.TEST\u2003\t", pnr_hash),
        ):
            request_ids[label] = conn.execute(requests.insert().values(
                supervisor_email=email, user_personnummer=personnummer,
            )).inserted_primary_key[0]

    before = companies.get_company(target)
    assert {row["id"] for row in before["requests"]} == {
        request_ids["target-address"], request_ids["target-hash"], request_ids["other-person"],
    }
    dormant, = before["connections"]
    assert dormant["id"] == dormant_id and not dormant["access_confirmed"]
    assert not supervisor_has_access(reference, pnr_hash, FIRST_ORG)

    action = _preview_company_grant(target, person_id, origin=origin)
    assert action["target_login_id"] == login_id
    companies.change_connection(**action)

    detail = companies.get_company(target)
    assert [row["id"] for row in detail["requests"]] == [request_ids["other-person"]]
    assert [row["id"] for row in companies.get_company(unrelated)["requests"]] == [
        request_ids["other-company"]
    ]
    assert not supervisor_has_access(reference, pnr_hash, FIRST_ORG)
    decide_admin_link_for_test(person_id, target)
    detail = companies.get_company(target)
    assert supervisor_has_access(reference, pnr_hash, FIRST_ORG)
    assert not supervisor_has_access(similar_address, pnr_hash, SECOND_ORG)
    if origin is not None:
        assert not supervisor_has_access(origin_address, pnr_hash, "5566778899")
    granted, = [row for row in detail["connections"] if row["access_confirmed"]]
    with engine.connect() as conn:
        assert conn.scalar(
            select(links.c.supervisor_email).where(links.c.id == granted["id"])
        ) == reference

    companies.change_connection(
        target, actor=ACTOR, operation="remove", reason="Verifierad återkallelse",
        connection_id=granted["id"], connection_version=granted["version"],
    )
    assert companies.get_company(target)["connections"] == []
    assert not supervisor_has_access(reference, pnr_hash, FIRST_ORG)
    with engine.connect() as conn:
        assert set(conn.scalars(select(requests.c.id))) == {
            request_ids["other-person"], request_ids["other-company"],
        }


def test_canonical_unicode_reference_matches_after_legacy_lookup(legacy_company_references_db):
    table = pending_supervisors_table
    address = "mål@example.test"
    with legacy_company_references_db.begin() as conn:
        references = company_email_reference_matches(
            conn, table.c.email, (address,), include_legacy_spellings=True
        )
        account_id = conn.execute(
            table.insert().values(name="Testkontakt", email=address)
        ).inserted_primary_key[0]
        assert conn.scalar(select(table.c.id).where(references).with_for_update()) == account_id


@pytest.fixture(
    params=[
        pytest.param(("target@example.test", "  ", "  "), id="ascii"),
        pytest.param(("mål@example.test", "\t\u00a0", "\u2003\t"), id="unicode"),
    ]
)
def legacy_company_reference(request):
    address, leading, trailing = request.param
    return (
        address,
        f"{leading}{address.upper()}{trailing}",
        f"{leading}{hash_value(address).upper()}{trailing}",
    )


@pytest.mark.parametrize("operation", ["create", "add", "update"])
@pytest.mark.parametrize(
    ("dependency_table", "hashed"),
    [
        pytest.param(supervisor_connections_table, False, id="connection"),
        pytest.param(supervisor_link_requests_table, True, id="pending-request"),
    ],
)
def test_legacy_dependency_blocks_company_address_assignment(
    legacy_company_references_db, legacy_company_reference, operation, dependency_table, hashed
):
    engine = legacy_company_references_db
    candidate, stored_plaintext, stored_hash = legacy_company_reference
    original = "original@example.test"
    _, pnr_hash = _person(engine)
    stored_reference = stored_hash if hashed else stored_plaintext
    company_id = None
    if operation == "add":
        company_id = _company_without_login(engine)
    elif operation == "update":
        company_id = _company(FIRST_ORG, original)
        login = companies.get_company(company_id)["logins"][0]
    with engine.begin() as conn:
        conn.execute(
            dependency_table.insert().values(
                supervisor_email=stored_reference, user_personnummer=pnr_hash,
            )
        )

    with pytest.raises(companies.CompanyError) as conflict:
        if operation == "create":
            _company(FIRST_ORG, candidate, active=False)
        elif operation == "add":
            companies.add_login(
                company_id, {"name": "Ny kontakt", "email": candidate}, actor=ACTOR
            )
        else:
            companies.update_login(
                company_id, login["id"], {"name": "Ny kontakt", "email": candidate},
                version=login["version"], actor=ACTOR,
            )

    assert conflict.value.status == 409
    with engine.connect() as conn:
        assert conn.scalars(select(companies_table.c.id)).all() == (
            [] if company_id is None else [company_id]
        )
        expected_logins = [original] if operation == "update" else []
        assert conn.scalars(select(company_users_table.c.email)).all() == expected_logins
        assert conn.scalars(select(supervisors_table.c.email)).all() == expected_logins
        assert conn.scalars(select(pending_supervisors_table.c.email)).all() == []
        assert conn.scalars(select(dependency_table.c.supervisor_email)).all() == [
            stored_reference
        ]


@pytest.mark.parametrize("operation", ["delete_login", "delete_company"])
def test_legacy_dependency_deletion_respects_company_ownership(
    legacy_company_references_db, legacy_company_reference, operation
):
    engine = legacy_company_references_db
    target, target_plain, target_hash = legacy_company_reference
    other = "mal@example.test"
    target_handled_by = target_hash if target.isascii() else target_plain
    company_id = _company(FIRST_ORG, target)
    other_company = _company(SECOND_ORG, other)
    person_id, pnr_hash = _person(engine)
    with engine.begin() as conn:
        for dependency_table in (supervisor_connections_table, supervisor_link_requests_table):
            conn.execute(
                dependency_table.insert(),
                [
                    {"supervisor_email": reference, "user_personnummer": pnr_hash}
                    for reference in (target_plain, target_hash, other)
                ],
            )
        conn.execute(
            supervisor_password_resets_table.insert(),
            [
                {"email": reference, "token_hash": hash_value(f"test reset {reference}")}
                for reference in (target_plain, target_hash, other)
            ],
        )
        conn.execute(
            organization_link_requests_table.insert(),
            [
                {
                    "orgnr_normalized": orgnr,
                    "user_personnummer": pnr_hash,
                    "user_name": "Testperson",
                    "user_email": "person@example.test",
                    "status": "approved",
                    "handled_by_supervisor_email": target_handled_by,
                }
                for orgnr in (FIRST_ORG, SECOND_ORG)
            ],
        )

    detail = companies.get_company(company_id)
    login, = detail["logins"]
    if operation == "delete_login":
        companies.delete_login(company_id, login["id"], actor=ACTOR, version=login["version"])
    else:
        companies.delete_company(company_id, actor=ACTOR, version=detail["version"])

    assert companies.get_company(other_company)["logins"][0]["email"] == other
    with engine.connect() as conn:
        for dependency_table in (supervisor_connections_table, supervisor_link_requests_table):
            assert conn.scalars(select(dependency_table.c.supervisor_email)).all() == [other]
        assert conn.scalars(select(supervisor_password_resets_table.c.email)).all() == [other]
        assert conn.scalars(select(supervisors_table.c.email)).all() == [other]
        request = organization_link_requests_table
        expected_handled_by = {SECOND_ORG: target_handled_by}
        if operation == "delete_login":
            expected_handled_by[FIRST_ORG] = None
        assert dict(
            conn.execute(select(request.c.orgnr_normalized, request.c.handled_by_supervisor_email))
            .tuples().all()
        ) == expected_handled_by
        assert conn.scalar(select(users_table.c.id)) == person_id
        assert conn.scalar(select(user_pdfs_table.c.filename)) == "Testintyg.pdf"


def test_legacy_dependency_deletion_refuses_conflicting_company_owner(
    legacy_company_references_db, legacy_company_reference,
):
    engine = legacy_company_references_db
    address, stored_plaintext, stored_hash = legacy_company_reference
    company_id = _company(FIRST_ORG, address)
    other_company = _company(SECOND_ORG, "other@example.test")
    _, pnr_hash = _person(engine)
    legacy_alternate = stored_hash if address.isascii() else stored_plaintext
    with engine.begin() as conn:
        conn.execute(
            company_users_table.insert().values(
                company_id=other_company, role="foretagskonto",
                name="Äldre kontakt", email=legacy_alternate,
            )
        )
        conn.execute(
            supervisor_connections_table.insert().values(
                supervisor_email=legacy_alternate, user_personnummer=pnr_hash,
            )
        )
    login, = companies.get_company(company_id)["logins"]

    with pytest.raises(companies.CompanyError) as conflict:
        companies.delete_login(company_id, login["id"], actor=ACTOR, version=login["version"])

    assert conflict.value.status == 409
    with engine.connect() as conn:
        assert set(conn.scalars(select(company_users_table.c.email))) == {
            address, "other@example.test", legacy_alternate,
        }
        assert set(conn.scalars(select(supervisors_table.c.email))) == {
            address, "other@example.test",
        }
        assert conn.scalars(select(supervisor_connections_table.c.supervisor_email)).all() == [
            legacy_alternate
        ]


@pytest.mark.parametrize("plaintext_source", ["account", "reset"])
def test_legacy_dependency_deletion_resolves_hashed_membership(
    legacy_company_references_db, plaintext_source,
):
    engine = legacy_company_references_db
    address = "target@example.test"
    reference = hash_value(address)
    legacy_hash = f"  {reference.upper()}  "
    legacy_address = "  Target@Example.Test  "
    company_id = _company_without_login(engine)
    login_id = _seed_legacy_login(engine, company_id, address)
    _, pnr_hash = _person(engine)
    with engine.begin() as conn:
        if plaintext_source == "account":
            conn.execute(
                supervisors_table.update()
                .where(supervisors_table.c.email == reference)
                .values(email=legacy_address)
            )
        reset_address = legacy_address if plaintext_source == "reset" else legacy_hash
        conn.execute(
            supervisor_password_resets_table.insert().values(
                email=reset_address, token_hash=hash_value("syntetisk återställning"),
            )
        )
        conn.execute(
            supervisor_connections_table.insert().values(
                supervisor_email=legacy_hash, user_personnummer=pnr_hash,
            )
        )
    login, = companies.get_company(company_id)["logins"]
    assert login["id"] == login_id

    companies.delete_login(company_id, login_id, actor=ACTOR, version=login["version"])

    with engine.connect() as conn:
        for table in (
            company_users_table, supervisors_table,
            supervisor_connections_table, supervisor_password_resets_table,
        ):
            assert conn.scalar(select(table.c.id)) is None


def test_legacy_dependency_deletion_refuses_ambiguous_credentials(legacy_company_references_db):
    engine = legacy_company_references_db
    address = "target@example.test"
    alternate = "  Target@Example.Test  "
    company_id = _company(FIRST_ORG, address)
    with engine.begin() as conn:
        conn.execute(
            supervisors_table.insert().values(
                name="Äldre kontakt", email=alternate, password=hash_password("test-pass-12345"),
            )
        )
    login, = companies.get_company(company_id)["logins"]

    with pytest.raises(companies.CompanyError) as conflict:
        companies.delete_login(company_id, login["id"], actor=ACTOR, version=login["version"])

    assert conflict.value.status == 409
    with engine.connect() as conn:
        assert conn.scalar(select(company_users_table.c.id)) == login["id"]
        assert set(conn.scalars(select(supervisors_table.c.email))) == {address, alternate}


@pytest.mark.parametrize("operation", ["delete_login", "delete_company"])
def test_postgres_deletion_includes_concurrently_activated_login(admin_postgres, operation):
    address = "target@example.test"
    password = token_urlsafe(24)
    company_id = _company(FIRST_ORG, address, active=False)
    if operation == "delete_company":
        _seed_legacy_login(admin_postgres, company_id, "other-login@example.test")
    detail = companies.get_company(company_id)
    login = next(row for row in detail["logins"] if row["email"] == address)
    pending = pending_supervisors_table.c
    with admin_postgres.connect() as conn:
        account = conn.execute(
            select(pending.id, pending.activation_token).where(pending.email == address)
        ).one()

    deletion_connection = None
    activation_connection = None

    def activate_before_pending_lock(conn, _cursor, statement, _params, _context, _executemany):
        nonlocal deletion_connection, activation_connection
        dbapi_connection = conn.connection.driver_connection
        if deletion_connection is not None:
            if dbapi_connection is not deletion_connection and activation_connection is None:
                activation_connection = dbapi_connection
                conn.exec_driver_sql("SET LOCAL lock_timeout = '5s'")
            return
        sql = " ".join(statement.upper().split())
        if sql.startswith("SELECT ") and " FROM PENDING_SUPERVISORS " in sql and " FOR UPDATE" in sql:
            # Commit the activation on a second connection before the deletion reads pending rows.
            deletion_connection = dbapi_connection
            assert supervisor_activate_account(
                address, password, account_id=account.id, activation_token=account.activation_token,
            )

    event.listen(admin_postgres, "before_cursor_execute", activate_before_pending_lock)
    try:
        if operation == "delete_login":
            companies.delete_login(company_id, login["id"], actor=ACTOR, version=login["version"])
        else:
            companies.delete_company(company_id, actor=ACTOR, version=detail["version"])
    finally:
        event.remove(admin_postgres, "before_cursor_execute", activate_before_pending_lock)

    assert deletion_connection is not None
    assert activation_connection is not None
    assert activation_connection is not deletion_connection
    with admin_postgres.connect() as conn:
        for table in (company_users_table, supervisors_table, pending_supervisors_table):
            assert conn.scalar(select(table.c.id)) is None
        assert conn.scalar(select(companies_table.c.id)) == (
            company_id if operation == "delete_login" else None
        )
    assert not verify_supervisor_credentials(address, password)


# Copyright (c) Liam Suorsa and Mika Suorsa
