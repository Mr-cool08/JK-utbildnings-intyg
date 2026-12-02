from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest
from sqlalchemy import select

from functions.database import (
    admin_audit_log_table,
    companies_table,
    company_users_table,
    supervisor_connections_table,
    supervisor_link_requests_table,
    supervisors_table,
    users_table,
)
from functions.hashing import _hash_personnummer, hash_value
from functions.supervisors import admin_move_supervisor_connection


PERSONNUMMER = "999999-0000"
SOURCE_ORGNR = "0000000018"
TARGET_ORGNR = "0000000026"
OTHER_ORGNR = "0000000034"
SOURCE_EMAIL = "source@example.test"
TARGET_EMAIL = "target@example.test"
OTHER_EMAIL = "other@example.test"


def _seed_companies(engine):
    personnummer_hash = _hash_personnummer(PERSONNUMMER)
    with engine.begin() as conn:
        conn.execute(
            users_table.insert().values(
                username="Testkonto",
                email="account@example.test",
                password="testvärde",
                personnummer=personnummer_hash,
            )
        )
        for orgnr, email in (
            (SOURCE_ORGNR, SOURCE_EMAIL),
            (TARGET_ORGNR, TARGET_EMAIL),
            (OTHER_ORGNR, OTHER_EMAIL),
        ):
            result = conn.execute(companies_table.insert().values(name="Testbolag", orgnr=orgnr))
            conn.execute(
                company_users_table.insert().values(
                    company_id=result.inserted_primary_key[0],
                    role="foretagskonto",
                    name="Testkontakt",
                    email=email,
                )
            )
            conn.execute(
                supervisors_table.insert().values(
                    name="Testkontakt", email=hash_value(email), password="testvärde"
                )
            )
        conn.execute(
            supervisor_connections_table.insert().values(
                supervisor_email=SOURCE_EMAIL,
                user_personnummer=personnummer_hash,
            )
        )
        conn.execute(
            supervisor_link_requests_table.insert().values(
                supervisor_email=TARGET_EMAIL, user_personnummer=personnummer_hash
            )
        )


def _snapshot(engine):
    with engine.connect() as conn:
        connections = set(conn.scalars(select(supervisor_connections_table.c.supervisor_email)))
        pending = set(conn.scalars(select(supervisor_link_requests_table.c.supervisor_email)))
        revisions = conn.execute(select(admin_audit_log_table)).fetchall()
    return connections, pending, revisions


@pytest.fixture(params=["empty_db", "postgres_admin_db"])
def company_db(request):
    db = request.getfixturevalue(request.param)
    _seed_companies(db)
    return db


def test_company_connection_moves_with_revision_and_clears_pending_request(company_db):
    result = admin_move_supervisor_connection(
        SOURCE_ORGNR, TARGET_ORGNR, PERSONNUMMER, admin="test_admin"
    )

    assert result == "changed"
    connections, pending, revisions = _snapshot(company_db)
    assert connections == {hash_value(TARGET_EMAIL)}
    assert pending == set()
    assert len(revisions) == 1
    assert revisions[0].action == "ändrade företagskoppling"
    assert revisions[0].admin == "test_admin"
    assert PERSONNUMMER not in revisions[0].details
    assert _hash_personnummer(PERSONNUMMER) not in revisions[0].details


def test_company_connection_move_rolls_back_when_audit_insert_fails(company_db, monkeypatch):
    def fail_audit(*args, **kwargs):
        raise RuntimeError("Simulerat fel i revisionsloggen")

    monkeypatch.setattr("functions.supervisors.log_admin_action", fail_audit)
    with pytest.raises(RuntimeError, match="Simulerat fel"):
        admin_move_supervisor_connection(
            SOURCE_ORGNR, TARGET_ORGNR, PERSONNUMMER, admin="test_admin"
        )

    assert _snapshot(company_db) == ({SOURCE_EMAIL}, {TARGET_EMAIL}, [])


def test_company_connection_move_preserves_both_links_when_target_already_exists(company_db):
    with company_db.begin() as conn:
        conn.execute(
            supervisor_connections_table.insert().values(
                supervisor_email=TARGET_EMAIL,
                user_personnummer=_hash_personnummer(PERSONNUMMER),
            )
        )

    result = admin_move_supervisor_connection(
        SOURCE_ORGNR, TARGET_ORGNR, PERSONNUMMER, admin="test_admin"
    )

    assert result == "exists"
    assert _snapshot(company_db) == ({SOURCE_EMAIL, TARGET_EMAIL}, {TARGET_EMAIL}, [])


def test_concurrent_company_connection_moves_apply_once_in_postgres(postgres_admin_db):
    _seed_companies(postgres_admin_db)
    start = Barrier(2, timeout=5)

    def move(to_orgnr):
        start.wait()
        return admin_move_supervisor_connection(
            SOURCE_ORGNR, to_orgnr, PERSONNUMMER, admin="test_admin"
        )

    with ThreadPoolExecutor(max_workers=2) as workers:
        results = list(workers.map(move, (TARGET_ORGNR, OTHER_ORGNR)))

    assert sorted(results) == ["changed", "missing_connection"]
    connections, _, revisions = _snapshot(postgres_admin_db)
    assert connections in ({hash_value(TARGET_EMAIL)}, {hash_value(OTHER_EMAIL)})
    assert len(revisions) == 1


# Copyright (c) Liam Suorsa and Mika Suorsa
