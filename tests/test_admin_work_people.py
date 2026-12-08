import sys
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from types import ModuleType

import pytest
from sqlalchemy import insert, select, update

from functions import database, users
from functions.hashing import hash_value
from functions.internal_activation import internal_activations_table, queue_activation
from functions.password_resets import create_password_reset_token, reset_password_with_token
from services import admin_work_people as people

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


def _audit_rows(engine):
    log = database.admin_audit_log_table.c
    with engine.connect() as conn:
        return conn.execute(
            select(log.admin_id, log.action, log.details, log.object_type, log.object_id)
            .order_by(log.id)
            .where(log.object_type.in_(("person", "company")))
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
    assert saved["certificates"][0]["person_id"] == person_id
    assert saved["certificates"][0]["filename"] == "Underlag.pdf"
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


def test_contact_rejects_duplicate_and_invalid_email(people_db):
    engine = people_db
    person_id = _account(engine)
    _account(engine, pending=True, email=hash_value(NEW_EMAIL), personnummer=OTHER_PERSONNUMMER)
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
    assert users.user_create_user("secret-password", hash_value(PERSONNUMMER))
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


def test_internal_activation_reuses_worker_and_suppresses_duplicate_request(people_db):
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
