from threading import Event

import pytest
from sqlalchemy import select, update

from functions.database import supervisor_connections_table as connections
from functions.database import supervisors_table
from functions.hashing import email_lookup_values, hash_password
from functions.private_account_lock import lock_private_account_writes
from functions.supervisors import (
    get_supervisor_credential,
    supervisor_remove_connection,
    user_remove_supervisor_connection_by_id,
)
from test_organization_link_decision_locking import (
    ORGNR,
    _company_with_active_login,
    _decision_during_deletion,
)
from test_supervisor_features import _supervisor_client, _user_client

PERSON = "1" * 64
OTHER_PERSON = "2" * 64
ADDRESS = "kontakt@example.test"
UNRELATED_ADDRESS = "annat-foretag@example.test"


def _insert_link(conn, personnummer, reference):
    result = conn.execute(
        connections.insert().values(user_personnummer=personnummer, supervisor_email=reference)
    )
    return result.inserted_primary_key[0]


def _legacy_supervisor_client(engine):
    _company_with_active_login()
    plain, hashed = email_lookup_values(ADDRESS)
    with engine.begin() as conn:
        conn.execute(
            update(supervisors_table).where(supervisors_table.c.email == plain).values(email=hashed)
        )
    return _supervisor_client(hashed, "Testkontakt", ORGNR), plain, hashed


@pytest.mark.parametrize("legacy_id", (False, True), ids=("plaintext", "legacy-hash"))
def test_private_portal_revokes_all_aliases_for_its_owned_relation(empty_db, legacy_id):
    plain, hashed = email_lookup_values(ADDRESS)
    with empty_db.begin() as conn:
        plain_id = _insert_link(conn, PERSON, plain)
        hashed_id = _insert_link(conn, PERSON, hashed)
        _insert_link(conn, PERSON, ADDRESS.upper())
        unrelated_id = _insert_link(conn, PERSON, UNRELATED_ADDRESS)
        other_person_id = _insert_link(conn, OTHER_PERSON, hashed)

    client = _user_client(PERSON, "Testperson")
    selected_id = hashed_id if legacy_id else plain_id
    response = client.post(f"/dashboard/kopplingar/id/{selected_id}/ta-bort")

    assert response.status_code == 302
    assert response.headers["Location"].endswith("/dashboard")
    with empty_db.connect() as conn:
        assert set(conn.scalars(select(connections.c.id))) == {unrelated_id, other_person_id}


def test_private_portal_revoke_keeps_all_links_for_unowned_or_unknown_id(empty_db):
    plain, hashed = email_lookup_values(ADDRESS)
    with empty_db.begin() as conn:
        plain_id = _insert_link(conn, PERSON, plain)
        hashed_id = _insert_link(conn, PERSON, hashed)
        other_person_id = _insert_link(conn, OTHER_PERSON, plain)

    assert not user_remove_supervisor_connection_by_id(PERSON, other_person_id)
    assert not user_remove_supervisor_connection_by_id(PERSON, other_person_id + 100)
    with empty_db.connect() as conn:
        assert set(conn.scalars(select(connections.c.id))) == {plain_id, hashed_id, other_person_id}


def test_legacy_private_route_revokes_all_aliases_for_its_owned_relation(empty_db):
    plain, hashed = email_lookup_values(ADDRESS)
    with empty_db.begin() as conn:
        _insert_link(conn, PERSON, plain)
        _insert_link(conn, PERSON, hashed)
        other_person_id = _insert_link(conn, OTHER_PERSON, hashed)

    client = _user_client(PERSON, "Testperson")
    response = client.post(f"/dashboard/kopplingar/{hashed}/ta-bort")

    assert response.status_code == 302
    assert response.headers["Location"].endswith("/dashboard")
    with empty_db.connect() as conn:
        assert set(conn.scalars(select(connections.c.id))) == {other_person_id}


def test_supervisor_route_revokes_all_aliases_of_existing_portal_access(empty_db):
    client, plain, hashed = _legacy_supervisor_client(empty_db)
    with empty_db.begin() as conn:
        _insert_link(conn, PERSON, plain)
        _insert_link(conn, PERSON, hashed)
        other_person_id = _insert_link(conn, OTHER_PERSON, hashed)
        unrelated_id = _insert_link(conn, PERSON, UNRELATED_ADDRESS)

    response = client.post(f"/foretagskonto/kopplingar/{PERSON}/ta-bort")

    assert response.status_code == 302
    with empty_db.connect() as conn:
        assert set(conn.scalars(select(connections.c.id))) == {other_person_id, unrelated_id}


def test_supervisor_route_does_not_remove_an_alias_outside_its_portal_access(empty_db):
    client, plain, _ = _legacy_supervisor_client(empty_db)
    with empty_db.begin() as conn:
        plain_id = _insert_link(conn, PERSON, plain)

    response = client.post(f"/foretagskonto/kopplingar/{PERSON}/ta-bort")

    assert response.status_code == 302
    with client.session_transaction() as session:
        assert ("error", "Kopplingen kunde inte tas bort.") in session["_flashes"]
    with empty_db.connect() as conn:
        assert set(conn.scalars(select(connections.c.id))) == {plain_id}


def test_supervisor_revocation_refuses_changed_credentials(empty_db):
    _, plain, hashed = _legacy_supervisor_client(empty_db)
    credential = get_supervisor_credential(hashed)
    assert credential is not None
    with empty_db.begin() as conn:
        plain_id = _insert_link(conn, PERSON, plain)
        hashed_id = _insert_link(conn, PERSON, hashed)
        conn.execute(
            update(supervisors_table)
            .where(supervisors_table.c.id == credential.id)
            .values(password=hash_password("Ändrat tillfälligt testlösenord 2"))
        )

    assert not supervisor_remove_connection(
        hashed,
        PERSON,
        supervisor_id=credential.id,
        supervisor_password_hash=credential.password_hash,
    )
    with empty_db.connect() as conn:
        assert set(conn.scalars(select(connections.c.id))) == {plain_id, hashed_id}


def test_postgres_private_revocation_uses_same_lock_as_other_writes_for_person(admin_postgres):
    plain, hashed = email_lookup_values(ADDRESS)
    with admin_postgres.begin() as conn:
        plain_id = _insert_link(conn, PERSON, plain)

    writer_locked = Event()
    finish_writer = Event()

    def write_matching_alias():
        with admin_postgres.begin() as conn:
            lock_private_account_writes(conn, PERSON)
            writer_locked.set()
            assert finish_writer.wait(timeout=10)
            _insert_link(conn, PERSON, hashed)

    assert _decision_during_deletion(
        admin_postgres,
        write_matching_alias,
        lambda: user_remove_supervisor_connection_by_id(PERSON, plain_id),
        writer_locked,
        finish_writer,
        lock_type="advisory",
    )
    with admin_postgres.connect() as conn:
        assert conn.scalar(select(connections.c.id)) is None


# Copyright (c) Liam Suorsa and Mika Suorsa
