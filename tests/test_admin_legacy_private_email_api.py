import pytest
from sqlalchemy import event, select

from admin_test_helpers import sign_in_admin
from app import app
from functions.database import (
    application_requests_table,
    organization_link_requests_table,
    password_resets_table,
    pending_users_table,
    users_table,
)
from functions.hashing import hash_value


_COMPLETE = "/admin/api/epost-hashar/komplettera"
_ADDRESS = "aldre-privatkonto@example.test"
_TABLES = (
    users_table,
    pending_users_table,
    password_resets_table,
    organization_link_requests_table,
    application_requests_table,
)


@pytest.fixture
def private_legacy_data(empty_db):
    identity = hash_value("9001011234")
    other_identity = hash_value("9202029876")
    email_hash = hash_value(_ADDRESS)
    with empty_db.begin() as conn:
        conn.execute(
            users_table.insert().values(
                username="Äldre testkonto",
                email=email_hash,
                password=hash_value("syntetiskt testvärde"),
                personnummer=identity,
            )
        )
        for index, person in enumerate((identity, other_identity)):
            conn.execute(
                password_resets_table.insert().values(
                    email=email_hash,
                    personnummer=person,
                    token_hash=hash_value(f"syntetisk testpost {index}"),
                )
            )
            conn.execute(
                organization_link_requests_table.insert().values(
                    orgnr_normalized="5591111111",
                    user_personnummer=person,
                    user_name="Testperson",
                    user_email=email_hash,
                )
            )
            conn.execute(
                application_requests_table.insert().values(
                    account_type="standardkonto",
                    name="Testperson",
                    email=email_hash,
                    orgnr_normalized="5591111111",
                    company_name="Testorganisation",
                    personnummer_hash=person,
                )
            )

    return {
        "reference_type": "standardkonto",
        "email_hash": email_hash,
        "personnummer_hash": identity,
        "email": f" {_ADDRESS.upper()} ",
    }


@pytest.fixture
def legacy_admin(_empty_db):
    client = app.test_client()
    sign_in_admin(client, csrf_token="test-token")
    return client


def _snapshot(engine):
    with engine.connect() as conn:
        return [conn.execute(select(table).order_by(table.c.id)).all() for table in _TABLES]


def test_legacy_private_email_completes_only_the_verified_account(
    empty_db, private_legacy_data, legacy_admin
):
    response = legacy_admin.post(
        _COMPLETE, json=private_legacy_data, headers={"X-CSRF-Token": "test-token"}
    )

    assert response.status_code == 200
    assert response.get_json() == {
        "status": "success",
        "message": "E-postadressen har kompletterats.",
        "data": {
            "users": 1,
            "pending_users": 0,
            "password_resets": 1,
            "organization_link_requests": 1,
            "application_requests": 1,
        },
    }
    with empty_db.connect() as conn:
        assert conn.scalars(select(users_table.c.email)).all() == [_ADDRESS]
        for table, field in (
            (password_resets_table, password_resets_table.c.email),
            (organization_link_requests_table, organization_link_requests_table.c.user_email),
            (application_requests_table, application_requests_table.c.email),
        ):
            assert conn.scalars(select(field).order_by(table.c.id)).all() == [
                _ADDRESS, private_legacy_data["email_hash"]
            ]


@pytest.mark.parametrize(
    ("field", "value", "status", "message"),
    [
        ("email_hash", "ogiltig", 400, "Ogiltig e-postreferens."),
        ("personnummer_hash", "ogiltig", 400, "Ogiltig personnummerreferens."),
        ("email", "annan@example.test", 400, "E-postadressen matchar inte den valda hashen."),
        ("personnummer_hash", "a" * 64, 404, "Referensen hittades inte."),
    ],
)
def test_legacy_private_email_keeps_old_validation_status(
    empty_db, private_legacy_data, legacy_admin, field, value, status, message
):
    before = _snapshot(empty_db)
    response = legacy_admin.post(
        _COMPLETE,
        json={**private_legacy_data, field: value},
        headers={"X-CSRF-Token": "test-token"},
    )

    assert response.status_code == status
    assert response.get_json() == {"status": "error", "message": message}
    assert _snapshot(empty_db) == before


def test_legacy_private_email_conflict_leaves_account_and_references_intact(
    empty_db, private_legacy_data, legacy_admin
):
    with empty_db.begin() as conn:
        conn.execute(
            pending_users_table.insert().values(
                username="Annat privatkonto", email=_ADDRESS, personnummer=hash_value("9202029876")
            )
        )
    before = _snapshot(empty_db)
    response = legacy_admin.post(
        _COMPLETE, json=private_legacy_data, headers={"X-CSRF-Token": "test-token"}
    )

    assert response.status_code == 409
    assert response.get_json() == {
        "status": "error",
        "message": "E-postadressen används redan av ett annat konto.",
    }
    assert _snapshot(empty_db) == before


def test_legacy_private_email_rolls_back_after_writing_account_and_references(
    empty_db, private_legacy_data, legacy_admin
):
    with empty_db.begin() as conn:
        conn.exec_driver_sql(
            """
            CREATE TRIGGER reject_late_private_email_change
            BEFORE UPDATE OF email ON application_requests
            WHEN EXISTS (
                SELECT 1 FROM users
                WHERE users.personnummer = OLD.personnummer_hash AND users.email = NEW.email
            ) AND EXISTS (
                SELECT 1 FROM password_resets
                WHERE personnummer = OLD.personnummer_hash AND email = NEW.email
            ) AND EXISTS (
                SELECT 1 FROM organization_link_requests
                WHERE user_personnummer = OLD.personnummer_hash AND user_email = NEW.email
            )
            BEGIN
                SELECT RAISE(ABORT, 'Syntetiskt slutskrivfel');
            END
            """
        )
    before = _snapshot(empty_db)
    write_errors = []

    def observe_write_error(context):
        write_errors.append(str(context.original_exception))

    event.listen(empty_db, "handle_error", observe_write_error)
    try:
        response = legacy_admin.post(
            _COMPLETE, json=private_legacy_data, headers={"X-CSRF-Token": "test-token"}
        )
    finally:
        event.remove(empty_db, "handle_error", observe_write_error)

    assert response.status_code == 500
    assert write_errors == ["Syntetiskt slutskrivfel"]
    assert _snapshot(empty_db) == before


# Copyright (c) Liam Suorsa and Mika Suorsa
