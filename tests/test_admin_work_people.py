import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from secrets import token_urlsafe
from threading import Barrier
from types import ModuleType

import pytest
from sqlalchemy import insert, select, update

from admin_test_helpers import sign_in_admin
from app import app
from admin_test_helpers import activate_private_test_account
from functions import applications, database, outbound_mail
from functions.hashing import hash_value
from functions.internal_activation import (
    internal_activations_table,
    list_activation_history,
    queue_activation,
)
from functions.organization_links import register_standard_account
from functions.password_resets import create_password_reset_token, reset_password_with_token
from functions.supervisors import get_supervisor_login_details_for_orgnr, supervisor_has_access
from services import admin_work_companies, admin_work_people as people

PERSONNUMMER = "9001011234"
OTHER_PERSONNUMMER = "9202029876"
EMAIL = "testperson@example.com"
NEW_EMAIL = "korrigerad@example.com"


@pytest.fixture
def people_db(empty_db):
    with empty_db.begin() as conn:
        people.migrate(conn)
        people.migrate(conn)
        conn.execute(
            insert(database.admin_accounts_table),
            [
                {
                    "id": admin_id,
                    "username": f"anteckningstest{admin_id}",
                    "username_key": f"anteckningstest{admin_id}",
                    "display_name": f"Handläggare {admin_id}",
                    "password_hash": "syntetisk-testpost",
                }
                for admin_id in (15, 16)
            ],
        )
    return empty_db


def _audit_rows(engine, *, object_types=("person", "company")):
    log = database.admin_audit_log_table.c
    with engine.connect() as conn:
        return conn.execute(
            select(log.admin_id, log.action, log.details, log.object_type, log.object_id)
            .order_by(log.id)
            .where(log.object_type.in_(object_types))
        ).all()


def _account(engine, *, pending=False, email=EMAIL, personnummer=PERSONNUMMER):
    table = database.pending_users_table if pending else database.users_table
    fields = {
        "username": "Testperson",
        "email": email,
        "personnummer": hash_value(personnummer),
    }
    if not pending:
        fields["password"] = "mock-password-hash"
    with engine.begin() as conn:
        return conn.execute(insert(table).values(**fields)).inserted_primary_key[0]


def _company(conn, orgnr, name, reference, *, role="foretagskonto"):
    company_id = conn.execute(
        insert(database.companies_table).values(name=name, orgnr=orgnr)
    ).inserted_primary_key[0]
    _company_login(conn, company_id, reference, role=role)
    return company_id


def _company_login(conn, company_id, reference, *, role="foretagskonto"):
    conn.execute(
        insert(database.company_users_table).values(
            company_id=company_id, role=role, name="Testinloggning", email=reference
        )
    )


@pytest.mark.parametrize("db_fixture", ["empty_db", "admin_postgres"], ids=["sqlite", "postgresql"])
@pytest.mark.parametrize("hashed", [False, True], ids=["clear", "hashed"])
def test_legacy_portal_membership_checks_ownership(request, db_fixture, hashed):
    engine = request.getfixturevalue(db_fixture)
    address = "inloggning@example.net"
    reference = hash_value(address) if hashed else address
    first, second = "5569668337", "5566778899"
    with engine.begin() as conn:
        first_id = _company(conn, first, "Första", "\r\n" + address.upper() + "\t")
        conn.execute(insert(database.supervisors_table).values(
            name="Äldre testinloggning", email=reference, password=token_urlsafe(24),
        ))

    members = database.company_users_table
    assert get_supervisor_login_details_for_orgnr(first) is None
    with engine.begin() as conn:
        conn.execute(update(members).where(members.c.company_id == first_id).values(email=address))
    login = get_supervisor_login_details_for_orgnr(first)
    assert login and login["email_hash"] == reference
    assert login["email"] == address
    with engine.begin() as conn:
        other = _company(conn, second, "Andra", "inloggning\r\n@example.net")
    assert get_supervisor_login_details_for_orgnr(second) is None
    assert get_supervisor_login_details_for_orgnr(first) == login
    for competing in ("\r\n" + address.upper() + "\t", reference if hashed else address.upper()):
        with engine.begin() as conn:
            conn.execute(
                update(members).where(members.c.company_id == other).values(email=competing)
            )
        assert get_supervisor_login_details_for_orgnr(first) is None
        assert get_supervisor_login_details_for_orgnr(second) is None


@pytest.mark.parametrize("db_fixture", ["empty_db", "admin_postgres"], ids=["sqlite", "postgresql"])
@pytest.mark.parametrize(
    "membership,credential", [("clear", "clear"), ("clear", "hash"), ("hash", "hash")],
)
def test_legacy_portal_membership_cannot_reactivate_dormant_access(
    request, db_fixture, membership, credential,
):
    engine = request.getfixturevalue(db_fixture)
    orgnr = "5569668337"
    address = "vilande@example.net"
    hashed = hash_value(address)
    stored = hashed if membership == "hash" else address
    reference = hashed if credential == "hash" else address
    identity = hash_value(PERSONNUMMER)
    _account(engine)
    with engine.begin() as conn:
        company_id = _company(conn, orgnr, "Exempelföretaget", stored)
        conn.execute(insert(database.supervisors_table).values(
            name="Äldre testinloggning", email=reference, password=token_urlsafe(24),
        ))
        conn.execute(insert(database.supervisor_connections_table).values(
            supervisor_email=reference, user_personnummer=identity,
        ))
    assert supervisor_has_access(reference, identity, orgnr)
    with engine.begin() as conn:
        _company_login(conn, company_id, "\r\n" + stored + "\t")
    # Den valda raden är avvikande. En äldre rad i samma företag får inte ge åtkomst.
    assert get_supervisor_login_details_for_orgnr(orgnr) is None
    assert not supervisor_has_access(reference, identity, orgnr)
    assert not supervisor_has_access(reference, identity)


@pytest.mark.parametrize(
    ("membership_hashed", "credential_hashed", "connection_hashed", "expected_access"),
    [
        (False, False, False, True),
        (False, False, True, True),
        (False, True, True, True),
        (False, True, False, False),
        (True, True, False, False),
        (True, True, True, True),
    ],
)
def test_person_company_links_follow_the_selected_portal_credential(
    people_db, membership_hashed, credential_hashed, connection_hashed, expected_access
):
    orgnr = "5569668337"
    address = "inloggning@example.net"
    hashed = hash_value(address)
    identity = hash_value(PERSONNUMMER)
    person_id = _account(people_db)
    reference = hashed if connection_hashed else address
    with people_db.begin() as conn:
        company_id = _company(
            conn, orgnr, "Exempelföretaget", hashed if membership_hashed else address
        )
        conn.execute(
            insert(database.supervisors_table).values(
                name="Portalens testinloggning",
                email=hashed if credential_hashed else address,
                password=token_urlsafe(24),
            )
        )
        for table in (database.supervisor_connections_table, database.supervisor_link_requests_table):
            conn.execute(
                insert(table).values(supervisor_email=reference, user_personnummer=identity)
            )

    portal = get_supervisor_login_details_for_orgnr(orgnr)
    assert portal
    assert supervisor_has_access(portal["email_hash"], identity) is expected_access
    detail = people.person_detail("active", person_id)
    connection, = detail["connections"]
    request, = detail["supervisor_requests"]
    for relation in (connection, request):
        assert relation["company_id"] == company_id
        assert relation["company_name"] == "Exempelföretaget"
        assert "supervisor_email" not in relation
    assert connection["access_confirmed"] is expected_access
    assert request["access_confirmed"] is False


def test_person_detail_resolves_legacy_company_without_confirming_access(people_db):
    person_id = _account(people_db)
    address = "förening@example.net"
    with people_db.begin() as conn:
        company_id = _company(
            conn, "5569668337", "Exempelföretaget", f"\u00a0{address.upper()}\t",
        )
        conn.execute(insert(database.supervisor_connections_table).values(
            supervisor_email=address, user_personnummer=hash_value(PERSONNUMMER),
        ))

    connection, = people.person_detail("active", person_id)["connections"]
    assert connection["company_id"] == company_id
    assert connection["access_confirmed"] is False


def test_person_company_links_dont_use_an_older_login_or_wrong_role(people_db):
    orgnr = "5569668337"
    prior = "tidigare@example.net"
    current = "aktuell@example.net"
    unrelated = "annan@example.net"
    person_id = _account(people_db)
    identity = hash_value(PERSONNUMMER)
    with people_db.begin() as conn:
        company_id = _company(conn, orgnr, "Exempelföretaget", prior)
        _company_login(conn, company_id, current)
        _company(conn, "5566778890", "Orelaterad organisation", unrelated, role="supervisor")
        for email in (prior, current, unrelated):
            conn.execute(
                insert(database.supervisors_table).values(
                    name="Testinloggning",
                    email=email,
                    password=token_urlsafe(24),
                )
            )
            conn.execute(
                insert(database.supervisor_connections_table).values(
                    supervisor_email=email, user_personnummer=identity
                )
            )

    portal = get_supervisor_login_details_for_orgnr(orgnr)
    assert portal and portal["email_hash"] == current
    detail = people.person_detail("active", person_id)
    ignored_role, active, older = detail["connections"]
    assert ignored_role["company_id"] is None
    assert ignored_role["access_confirmed"] is False
    assert active["company_id"] == older["company_id"] == company_id
    assert active["access_confirmed"] is True
    assert older["access_confirmed"] is False


@pytest.mark.parametrize("both_references", [False, True])
def test_person_company_links_do_not_guess_between_companies_with_matching_aliases(
    people_db, both_references
):
    address = "delad@example.net"
    hashed = hash_value(address)
    identity = hash_value(PERSONNUMMER)
    person_id = _account(people_db)
    with people_db.begin() as conn:
        _company(conn, "5569668337", "Första testföretaget", address)
        _company(conn, "5566778890", "Andra testföretaget", hashed)
        conn.execute(
            insert(database.supervisors_table).values(
                name="Testinloggning",
                email=hashed,
                password=token_urlsafe(24),
            )
        )
        for reference in (hashed, address) if both_references else (hashed,):
            conn.execute(
                insert(database.supervisor_connections_table).values(
                    supervisor_email=reference, user_personnummer=identity
                )
            )

    detail = people.person_detail("active", person_id)
    assert len(detail["connections"]) == (2 if both_references else 1)
    for relation in detail["connections"]:
        assert relation["company_id"] is None
        assert relation["company_name"] is None
        assert relation["access_confirmed"] is False


def test_person_company_link_resolves_a_legacy_hash_across_many_companies(people_db):
    orgnr = "5569668337"
    address = "inloggning@example.net"
    hashed = hash_value(address)
    identity = hash_value(PERSONNUMMER)
    person_id = _account(people_db)
    with people_db.begin() as conn:
        for index in range(30):
            _company(
                conn, f"559000{index:04}", "Orelaterad organisation", f"annan{index}@example.net"
            )
        company_id = _company(conn, orgnr, "Exempelföretaget", address)
        conn.execute(
            insert(database.supervisors_table).values(
                name="Portalens testinloggning",
                email=address,
                password=token_urlsafe(24),
            )
        )
        conn.execute(
            insert(database.supervisor_connections_table).values(
                supervisor_email=hashed, user_personnummer=identity
            )
        )

    detail = people.person_detail("active", person_id)
    connection, = detail["connections"]
    assert connection["company_id"] == company_id
    assert connection["access_confirmed"] is True

    with people_db.begin() as conn:
        _company(conn, "5566778890", "Motstridig äldre registrering", hashed)

    detail = people.person_detail("active", person_id)
    connection, = detail["connections"]
    assert connection["company_id"] is None
    assert connection["access_confirmed"] is False


@pytest.mark.parametrize(
    "duplicate_table",
    [database.supervisors_table, database.pending_supervisors_table],
    ids=["active-credential", "pending-credential"],
)
def test_person_company_link_with_conflicting_credentials_has_unconfirmed_access(
    people_db, duplicate_table
):
    orgnr = "5569668337"
    address = "inloggning@example.net"
    person_id = _account(people_db)
    identity = hash_value(PERSONNUMMER)
    with people_db.begin() as conn:
        company_id = _company(conn, orgnr, "Exempelföretaget", address)
        conn.execute(
            insert(database.supervisors_table).values(
                name="Portalens testinloggning",
                email=address,
                password=token_urlsafe(24),
            )
        )
        duplicate = {"name": "Motstridig testinloggning", "email": hash_value(address)}
        if duplicate_table is database.supervisors_table:
            duplicate["password"] = token_urlsafe(24)
        conn.execute(insert(duplicate_table).values(**duplicate))
        conn.execute(
            insert(database.supervisor_connections_table).values(
                supervisor_email=address, user_personnummer=identity
            )
        )

    portal = get_supervisor_login_details_for_orgnr(orgnr)
    assert portal and supervisor_has_access(portal["email_hash"], identity)
    connection, = people.person_detail("active", person_id)["connections"]
    assert connection["company_id"] == company_id
    assert connection["access_confirmed"] is False


@pytest.mark.parametrize("legacy_conflict", ["duplicate-membership", "other-person-alias"])
def test_person_and_company_agree_on_ambiguous_legacy_portal_access(
    people_db, legacy_conflict
):
    address = "inloggning@example.net"
    hashed = hash_value(address)
    person = _account(people_db)
    if legacy_conflict == "other-person-alias":
        _account(people_db, email=NEW_EMAIL, personnummer=OTHER_PERSONNUMMER)
    with people_db.begin() as conn:
        company = _company(conn, "5569668337", "Exempelföretaget", hashed)
        conn.execute(
            insert(database.supervisors_table).values(
                name="Äldre testinloggning", email=hashed, password=token_urlsafe(24)
            )
        )
        conn.execute(
            insert(database.supervisor_connections_table).values(
                supervisor_email=hashed, user_personnummer=hash_value(PERSONNUMMER)
            )
        )
        if legacy_conflict == "duplicate-membership":
            _company_login(conn, company, address)
        else:
            conn.execute(
                insert(database.supervisors_table).values(
                    name="Motstridig testinloggning", email=address, password=token_urlsafe(24)
                )
            )
            conn.execute(
                insert(database.supervisor_connections_table).values(
                    supervisor_email=address, user_personnummer=hash_value(OTHER_PERSONNUMMER)
                )
            )

    person_connection, = people.person_detail("active", person)["connections"]
    company_detail = admin_work_companies.get_company(company)
    company_connection = next(row for row in company_detail["connections"] if row["user_id"] == person)
    assert person_connection["company_id"] == company
    assert company_connection["access_confirmed"] is False
    assert person_connection["access_confirmed"] is False


def test_pending_person_page_does_not_confirm_portal_access(people_db):
    address = "inloggning@example.net"
    person_id = _account(people_db, pending=True)
    with people_db.begin() as conn:
        company_id = _company(conn, "5569668337", "Exempelföretaget", address)
        conn.execute(
            insert(database.supervisors_table).values(
                name="Portalens testinloggning",
                email=address,
                password=token_urlsafe(24),
            )
        )
        conn.execute(
            insert(database.supervisor_connections_table).values(
                supervisor_email=address, user_personnummer=hash_value(PERSONNUMMER)
            )
        )

    connection, = people.person_detail("pending", person_id)["connections"]
    assert connection["company_id"] == company_id
    assert connection["access_confirmed"] is False
    client = app.test_client()
    sign_in_admin(client)
    response = client.get(f"/admin/konton/pending/{person_id}")
    assert response.status_code == 200
    body = response.get_data(as_text=True)
    assert f'href="/admin/foretag/{company_id}?person={person_id}&amp;person_kind=pending#kopplingar"' in body
    assert "Portalåtkomst kan inte bekräftas" in body
    assert "Aktiv åtkomst i företagsportalen" not in body


def test_contact_updates_coupled_data_and_retires_old_reset(people_db):
    engine = people_db
    person_id = _account(engine)
    token = create_password_reset_token(PERSONNUMMER, EMAIL)
    req = database.organization_link_requests_table
    acl = database.supervisor_connections_table
    cert = database.user_pdfs_table
    identity = hash_value(PERSONNUMMER)
    with engine.begin() as conn:
        conn.execute(
            insert(req).values(
                orgnr_normalized="5569668337",
                user_personnummer=identity,
                user_name="Före ändring",
                user_email=EMAIL,
            )
        )
        conn.execute(
            insert(acl).values(
                supervisor_email="company@example.net",
                user_personnummer=identity,
            )
        )
        conn.execute(
            insert(cert).values(
                personnummer=identity,
                filename="Underlag.pdf",
                content=b"test",
            )
        )
    original = people.person_detail("active", person_id)

    assert people.update_contact(
        "active",
        person_id,
        name="Nytt namn",
        email=f" {NEW_EMAIL.upper()} ",
        version=original["version"],
        admin=15,
    )
    saved = people.person_detail("active", person_id)
    assert (saved["name"], saved["email"]) == ("Nytt namn", NEW_EMAIL)
    assert "certificates" not in saved
    assert len(saved["connections"]) == 1
    assert _audit_rows(engine) == [
        (
            15,
            "Ändrade kontaktuppgifter",
            "Ändrade fält namn och e-post.",
            "person",
            saved["audit_id"],
        )
    ]
    assert not reset_password_with_token(token, "changed-password")
    with engine.connect() as conn:
        assert conn.execute(select(req.c.user_name, req.c.user_email)).one() == (
            "Nytt namn",
            NEW_EMAIL,
        )
    with pytest.raises(people.PeopleError) as error:
        people.update_contact(
            "active",
            person_id,
            name="Inaktuellt namn",
            email=EMAIL,
            version=original["version"],
            admin=16,
        )
    assert error.value.status == 409


@pytest.mark.parametrize("db_fixture", ["people_db", "admin_postgres"], ids=["sqlite", "postgresql"])
@pytest.mark.parametrize(("pending", "spelling"), [
    (True, "hash"),
    (False, "spaces"),
    (True, "control"),
    (False, "hash-control"),
])
def test_contact_rejects_duplicate_and_invalid_email(request, db_fixture, pending, spelling):
    engine = request.getfixturevalue(db_fixture)
    person_id = _account(engine)
    stored = {
        "hash": hash_value(NEW_EMAIL),
        "spaces": f" {NEW_EMAIL.upper()} ",
        "control": f"\t{NEW_EMAIL.upper()}\r\n",
        "hash-control": f"\u00a0{hash_value(NEW_EMAIL).upper()}\t",
    }[spelling]
    _account(engine, pending=pending, email=stored, personnummer=OTHER_PERSONNUMMER)
    original = people.person_detail("active", person_id)
    for email, status in (("x @example.com", 400), ("x@@example.com", 400), (NEW_EMAIL, 409)):
        with pytest.raises(people.PeopleError) as error:
            people.update_contact(
                "active",
                person_id,
                name="Nytt namn",
                email=email,
                version=original["version"],
                admin=15,
            )
        assert (error.value.field, error.value.status) == ("email", status)
    assert people.person_detail("active", person_id) == original
    assert _audit_rows(engine) == []


def test_contact_concurrent_edits_keep_one_change(people_db):
    engine = people_db
    person_id = _account(engine)
    ready = Barrier(2, timeout=5)
    version = people.person_detail("active", person_id)["version"]

    def save(change):
        admin_id, name = change
        ready.wait()
        try:
            return people.update_contact(
                "active",
                person_id,
                name=name,
                email=EMAIL,
                version=version,
                admin=admin_id,
            )
        except people.PeopleError as exc:
            return exc.status

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(save, ((15, "Första ändring"), (16, "Andra ändring"))))
    assert sorted(outcomes) == [True, 409]
    assert len(_audit_rows(engine)) == 1


def test_exact_lookup_protects_identity_and_stops_conflicts(people_db):
    engine = people_db
    person_id = _account(engine, email=hash_value(EMAIL))
    result = people.lookup_person("19900101-1234")
    assert result == {"id": person_id, "status": "active", "name": "Testperson", "email": None}
    assert people.list_people(query=EMAIL) == ([result], 1)
    with pytest.raises(people.PeopleError):
        people.list_people(query="19900101-1234")
    _account(engine, pending=True)
    with pytest.raises(people.PeopleError) as error:
        people.lookup_person(PERSONNUMMER)
    assert error.value.status == 409


def test_completes_matching_legacy_contact_and_references(people_db):
    engine = people_db
    old_reference = hash_value(EMAIL)
    person_id = _account(engine, email=old_reference)
    req = database.organization_link_requests_table
    with engine.begin() as conn:
        conn.execute(
            insert(req).values(
                orgnr_normalized="5569668337",
                user_personnummer=hash_value(PERSONNUMMER),
                user_name="Testperson",
                user_email=old_reference,
                status="approved",
            )
        )
    original = people.person_detail("active", person_id)

    def update_contact(email, proof):
        return people.update_contact(
            "active",
            person_id,
            name="Testperson",
            email=email,
            personnummer=proof,
            version=original["version"],
            admin=15,
        )

    with pytest.raises(people.PeopleError) as error:
        update_contact(EMAIL, OTHER_PERSONNUMMER)
    assert error.value.field == "personnummer"
    with pytest.raises(people.PeopleError) as error:
        update_contact(NEW_EMAIL, PERSONNUMMER)
    assert error.value.field == "email"
    assert update_contact(EMAIL, PERSONNUMMER)
    detail = people.person_detail("active", person_id)
    assert not detail["legacy_email"]
    assert detail["email"] == EMAIL
    with engine.connect() as conn:
        assert conn.scalar(select(req.c.user_email)) == EMAIL


def test_notes_survive_activation_and_are_deleted_with_account(people_db):
    engine = people_db
    pending_id = _account(engine, pending=True)
    people.add_note(
        "person",
        pending_id,
        status="pending",
        author_id=15,
        admin="Handläggare",
        body="Intern uppföljning",
        follow_up=True,
    )
    audit_id = people.person_detail("pending", pending_id)["audit_id"]
    assert activate_private_test_account("secret-password", hash_value(PERSONNUMMER))
    active = people.lookup_person(PERSONNUMMER)
    notes = people.list_notes("person", active["id"], status="active")
    assert [row["body"] for row in notes] == ["Intern uppföljning"]
    assert notes[0]["follow_up"]
    assert people.person_detail("active", active["id"])["audit_id"] == audit_id
    people.close_note("person", active["id"], notes[0]["id"], status="active", admin=15)
    assert not people.list_notes("person", active["id"], status="active")[0]["follow_up"]
    with engine.begin() as conn:
        conn.execute(
            insert(database.companies_table).values(
                id=audit_id,
                name="Testföretag",
                orgnr="5569668337",
            )
        )
    people.add_note(
        "company",
        audit_id,
        author_id=15,
        admin="Handläggare 15",
        body="Företagets anteckning",
        follow_up=False,
    )

    detail = people.person_detail("active", active["id"])
    summary = people.delete_person(
        "active",
        active["id"],
        version=detail["deletion_version"],
        admin=15,
    )
    assert summary["notes"] == 1
    assert people.lookup_person(PERSONNUMMER) is None
    history = _audit_rows(engine)
    assert all(entry[-1] == audit_id for entry in history)
    assert all("Intern uppföljning" not in entry[2] for entry in history)
    assert people.list_notes("company", audit_id)[0]["body"] == "Företagets anteckning"
    replacement_id = _account(engine)
    assert people.list_notes("person", replacement_id, status="active") == []


@pytest.mark.parametrize(("pending", "notify"), [(False, True), (True, True), (False, False)])
def test_chosen_deletion_notice_uses_the_stored_address_after_commit(
    people_db, monkeypatch, pending, notify
):
    status = "pending" if pending else "active"
    person = _account(people_db, pending=pending, email=f" {EMAIL.upper()} ")
    preview = people.person_detail(status, person)
    assert preview["deletion_notice_email"] == EMAIL
    in_flight = []

    def send(recipient, subject, body):
        assert people.person_detail(status, person) is None
        assert len(_audit_rows(people_db)) == 1
        in_flight.append((recipient, subject, body))
        return True

    monkeypatch.setattr(people.email_service, "send_email", send)
    result = people.delete_person_with_notice(
        status, person, version=preview["deletion_version"], admin=15, notify=notify
    )
    assert result.notice_status == ("accepted" if notify else "not_requested")
    assert result.summary["company_link_proposals"] == 0
    expected = [(EMAIL, "Ditt konto har raderats")] if notify else []
    assert [row[:2] for row in in_flight] == expected
    assert people.person_detail(status, person) is None
    audit = _audit_rows(people_db, object_types=("person", "raderingsbesked"))
    assert len(audit) == (2 if notify else 1)
    assert EMAIL not in str(audit)


@pytest.mark.parametrize(
    ("smtp_code", "expected"),
    [(None, "disabled"), ("smtp_mottagare_avvisad", "rejected"), ("smtp_osakert", "uncertain")],
)
def test_saved_deletion_has_a_separate_notice_outcome(people_db, monkeypatch, smtp_code, expected):
    person = _account(people_db)
    preview = people.person_detail("active", person)

    def send(*args):
        if smtp_code is not None:
            raise people.email_service.EmailDeliveryError(smtp_code, "Syntetiskt SMTP-besked")
        return False

    monkeypatch.setattr(people.email_service, "send_email", send)
    result = people.delete_person_with_notice(
        "active", person, version=preview["deletion_version"], admin=15, notify=True
    )
    assert result.notice_status == expected
    assert people.person_detail("active", person) is None


@pytest.mark.parametrize("duplicate_email", ["hash", "uppercase"])
def test_deletion_notice_rechecks_duplicate_representations(
    people_db, monkeypatch, duplicate_email
):
    person = _account(people_db)
    original = people.person_detail("active", person)
    assert original["deletion_notice_email"] == EMAIL
    other = _account(
        people_db,
        pending=True,
        email=hash_value(EMAIL) if duplicate_email == "hash" else f" {EMAIL.upper()} ",
        personnummer=OTHER_PERSONNUMMER,
    )
    assert people.person_detail("active", person)["deletion_notice_email"] is None
    monkeypatch.setattr(
        people.email_service, "send_email", lambda *args: pytest.fail("Ny adresskonflikt")
    )

    result = people.delete_person_with_notice(
        "active", person, version=original["deletion_version"], admin=15, notify=True
    )
    assert result.notice_status == "unavailable"
    assert people.person_detail("active", person) is None
    assert people.person_detail("pending", other) is not None


@pytest.mark.parametrize("notify", [False, True])
def test_deletion_never_notifies_a_hash_only_address(people_db, monkeypatch, notify):
    person = _account(people_db, email=hash_value(EMAIL))
    preview = people.person_detail("active", person)
    assert preview["deletion_notice_email"] is None
    monkeypatch.setattr(
        people.email_service, "send_email", lambda *args: pytest.fail("Hashad adress")
    )

    result = people.delete_person_with_notice(
        "active", person, version=preview["deletion_version"], admin=15, notify=notify
    )
    assert result.notice_status == ("unavailable" if notify else "not_requested")
    assert people.person_detail("active", person) is None


def test_deletion_notice_does_not_send_on_an_outdated_form_or_rollback(people_db, monkeypatch):
    person = _account(people_db)
    earlier = people.person_detail("active", person)
    people.update_contact(
        "active", person, name=earlier["name"], email=NEW_EMAIL, version=earlier["version"], admin=15
    )
    monkeypatch.setattr(
        people.email_service, "send_email", lambda *args: pytest.fail("Raderingen har inte sparats")
    )
    with pytest.raises(people.PeopleError) as error:
        people.delete_person_with_notice(
            "active", person, version=earlier["deletion_version"], admin=15, notify=True
        )
    assert error.value.status == 409
    current = people.person_detail("active", person)
    assert current["deletion_notice_email"] == NEW_EMAIL

    def reject_audit(*args, **kwargs):
        raise RuntimeError("Syntetiskt skrivfel")

    before = _audit_rows(people_db)
    monkeypatch.setattr(people, "log_admin_action", reject_audit)
    with pytest.raises(RuntimeError, match="Syntetiskt skrivfel"):
        people.delete_person_with_notice(
            "active", person, version=current["deletion_version"], admin=15, notify=True
        )
    assert people.person_detail("active", person) == current
    assert _audit_rows(people_db) == before


def test_note_updates_are_scoped_to_company(people_db):
    engine = people_db
    with engine.begin() as conn:
        first = conn.execute(
            insert(database.companies_table).values(
                name="Första Testföretaget",
                orgnr="5569668337",
            )
        ).inserted_primary_key[0]
        second = conn.execute(
            insert(database.companies_table).values(
                name="Andra Testföretaget",
                orgnr="5566778890",
            )
        ).inserted_primary_key[0]
    people.add_note(
        "company",
        first,
        author_id=15,
        admin="Handläggare",
        body="Kontrollpunkt",
        follow_up=True,
    )
    note = people.list_notes("company", first)[0]
    with pytest.raises(people.PeopleError):
        people.close_note("company", second, note["id"], admin=15)
    assert people.list_notes("company", second) == []
    with engine.begin() as conn:
        assert people.delete_company_notes(conn, first) == 1
    assert people.list_notes("company", first) == []


def test_active_person_history_ignores_reset_for_another_person_with_same_id(people_db):
    person_id = _account(people_db)
    users = database.users_table
    with people_db.begin() as conn:
        old = outbound_mail.queue_account_mail(
            conn, "private_reset", person_id, request_key=token_urlsafe(16),
        )
        conn.execute(update(users).where(users.c.id == person_id).values(
            personnummer=hash_value(OTHER_PERSONNUMMER),
        ))
        current = outbound_mail.queue_account_mail(
            conn, "private_reset", person_id, request_key=token_urlsafe(16),
        )
    assert current != old
    detail = people.person_detail("active", person_id)
    assert [item["id"] for item in detail["tracked_messages"]] == [current]


def test_person_page_distinguishes_registration_and_application_activations(people_db):
    register_standard_account("Testperson", EMAIL, PERSONNUMMER, before_commit=lambda _: True)
    application_id = applications.create_application_request(
        "standard", "Annan person", NEW_EMAIL, "", None, None, personnummer=OTHER_PERSONNUMMER,
    )
    with people_db.begin() as conn:
        applications.approve_application_request(application_id, "Handläggare", conn=conn)
        outbound_mail.queue_application_mail(conn, application_id, activated_account_needed=True)
        pending = database.pending_users_table.c
        accounts = dict(conn.execute(select(pending.email, pending.id)).all())

    # Ansökans ID och det väntande kontots ID är olika.
    assert application_id != accounts[NEW_EMAIL]
    client = app.test_client()
    sign_in_admin(client)
    registration = client.get(f"/admin/konton/pending/{accounts[EMAIL]}")
    application = client.get(f"/admin/konton/pending/{accounts[NEW_EMAIL]}")
    assert registration.status_code == application.status_code == 200
    first = registration.get_data(as_text=True)
    second = application.get_data(as_text=True)
    assert "Aktivering vid privat registrering" in first
    assert "Accepterat av e-postservern" in first
    assert "Godkännande och privat aktivering" not in first
    assert "Godkännande och privat aktivering" in second
    assert "Väntar på sändning" in second
    assert "Aktivering vid privat registrering" not in second


@pytest.mark.parametrize("change_identity", [False, True])
def test_person_history_requires_current_identity_and_generation(people_db, change_identity):
    person_id = _account(people_db, pending=True)
    pending = database.pending_users_table
    with people_db.begin() as conn:
        outbound_mail.record_registration_activation(conn, person_id, sent=True)
        # Samma rad-ID och antingen en ny person eller en ny länkgeneration.
        changes = (
            {"personnummer": hash_value(OTHER_PERSONNUMMER)}
            if change_identity else {"activation_generation": token_urlsafe(16)}
        )
        conn.execute(update(pending).where(pending.c.id == person_id).values(**changes))
        current = outbound_mail.queue_account_mail(
            conn, "private_activation", person_id, request_key=token_urlsafe(16),
        )
    detail = people.person_detail("pending", person_id)
    assert [item["id"] for item in detail["tracked_messages"]] == [current]


@pytest.mark.parametrize(
    ("state", "minutes_left", "label"),
    [
        ("skickar", 5, "Sändning pågår"),
        ("skickar", None, "Osäkert utfall"),
        ("skickar", -5, "Osäkert utfall"),
        ("osakert", None, "Osäkert utfall"),
        ("misslyckat", None, "Misslyckat"),
        ("ej_aktuellt", None, "Inte längre aktuellt"),
    ],
)
def test_person_page_uses_activation_queue_status(people_db, state, minutes_left, label):
    person_id = _account(people_db, pending=True)
    deadline = (
        datetime.now(timezone.utc) + timedelta(minutes=minutes_left)
        if minutes_left is not None else None
    )
    with people_db.begin() as conn:
        job_id = queue_activation(conn, person_id)
        conn.execute(
            update(internal_activations_table)
            .where(internal_activations_table.c.id == job_id)
            .values(state=state, claimed_until=deadline)
        )

    (queued,), _ = list_activation_history(pending_user_id=person_id)
    (message,) = people.person_detail("pending", person_id)["messages"]
    assert message["status"] == queued.status
    client = app.test_client()
    sign_in_admin(client)
    response = client.get(f"/admin/konton/pending/{person_id}")
    assert response.status_code == 200
    body = response.get_data(as_text=True)
    assert "Intern kontoaktivering" in body
    assert f" · {label}</li>" in body


def test_internal_activation_reuses_worker_and_suppresses_duplicate_request(people_db, monkeypatch):
    engine = people_db
    pending_id = _account(engine, pending=True)
    activations = internal_activations_table
    with engine.begin() as conn:
        job_id = queue_activation(conn, pending_id)
        original_invitation = conn.scalar(select(activations.c.invitation_id))
        conn.execute(
            update(activations).where(activations.c.id == job_id).values(state="misslyckat")
        )

    def request_activation():
        return people.send_person_message(
            "pending",
            pending_id,
            action="activation",
            admin=15,
            request_key="test-key",
        )

    monkeypatch.setenv("DISABLE_EMAILS", "true")
    with pytest.raises(people.PeopleError) as error:
        request_activation()
    assert error.value.status == 409
    with engine.connect() as conn:
        assert conn.scalar(select(activations.c.invitation_id)) == original_invitation
        assert conn.scalar(select(activations.c.manual_retries)) == 0
    assert _audit_rows(engine) == []

    monkeypatch.setenv("DISABLE_EMAILS", "false")
    assert request_activation() == {"mail_id": None, "status": "queued"}
    with engine.connect() as conn:
        invitation = conn.scalar(select(activations.c.invitation_id))
        assert invitation != original_invitation
        assert conn.scalar(select(activations.c.id)) == job_id
    assert request_activation() == {"mail_id": None, "status": "queued"}
    with engine.connect() as conn:
        assert conn.scalar(select(activations.c.invitation_id)) == invitation
    assert len(_audit_rows(engine)) == 1


def test_reset_queue_checks_contact_and_sends_only_account_id(people_db, monkeypatch):
    engine = people_db
    person_id = _account(engine)
    version = people.person_detail("active", person_id)["version"]
    mail = ModuleType("functions.outbound_mail")
    calls = []

    def queue(conn, kind, account_id, *, request_key):
        assert conn.in_transaction()
        calls.append((kind, account_id, request_key))
        return 12

    mail.queue_account_mail = queue
    monkeypatch.setitem(sys.modules, "functions.outbound_mail", mail)

    def request_reset(contact_version):
        return people.send_person_message(
            "active",
            person_id,
            action="reset",
            admin=15,
            request_key="test-key",
            version=contact_version,
        )

    with pytest.raises(people.PeopleError) as error:
        request_reset("invalid-version")
    assert error.value.status == 409
    assert request_reset(version) == {"mail_id": 12, "status": "queued"}
    assert calls == [("private_reset", person_id, "test-key")]
    assert _audit_rows(engine)[0][1] == "Begärde lösenordsåterställning"
    _account(engine, pending=True, email=hash_value(EMAIL), personnummer=OTHER_PERSONNUMMER)
    with pytest.raises(people.PeopleError) as error:
        request_reset(version)
    assert error.value.status == 409
    assert len(calls) == 1


# Copyright (c) Liam Suorsa and Mika Suorsa
