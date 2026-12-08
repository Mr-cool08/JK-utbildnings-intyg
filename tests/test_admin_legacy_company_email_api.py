from secrets import token_urlsafe

import pytest
from sqlalchemy import event, select
from sqlalchemy.sql import Update

from admin_test_helpers import sign_in_admin
from app import app
from functions.database import (
    admin_audit_log_table,
    application_requests_table,
    companies_table,
    company_users_table,
    organization_link_requests_table,
    pending_supervisors_table,
    pending_users_table,
    supervisor_connections_table,
    supervisor_link_requests_table,
    supervisor_password_resets_table,
    supervisors_table,
    users_table,
)
from functions.hashing import hash_password, hash_value, verify_password
from functions.outbound_mail import mail_deliveries_table
from functions.supervisors import (
    get_company_portal_logins,
    get_supervisor_credential,
    get_supervisor_login_details_for_orgnr,
    supervisor_has_access,
)


_ROUTE = "/admin/api/epost-hashar/komplettera"
_ADDRESS = "kontakt@example.test"
_FIRST_ORGNR = "5569668337"
_SECOND_ORGNR = "5566778899"
_FIRST_PERSON = "1" * 64
_SECOND_PERSON = "2" * 64
_PASSWORD = token_urlsafe(24)
_SECOND_PASSWORD = token_urlsafe(24)
_CSRF_TOKEN = "test-token"
_REFERENCE_COLUMNS = {
    supervisors_table: "email",
    application_requests_table: "email",
    company_users_table: "email",
    supervisor_connections_table: "supervisor_email",
    supervisor_link_requests_table: "supervisor_email",
    supervisor_password_resets_table: "email",
    organization_link_requests_table: "handled_by_supervisor_email",
}


def _insert_membership(conn, orgnr, name, reference):
    company = conn.execute(companies_table.insert().values(orgnr=orgnr, name=name))
    conn.execute(
        company_users_table.insert().values(
            company_id=company.inserted_primary_key[0],
            role="foretagskonto",
            email=reference,
            name=name,
        )
    )


@pytest.fixture
def hashed_company(empty_db):
    reference = hash_value(_ADDRESS)
    with empty_db.begin() as conn:
        _insert_membership(conn, _FIRST_ORGNR, "Första företaget", reference)
        conn.execute(
            supervisors_table.insert().values(
                email=reference,
                name="Första kontakten",
                password=hash_password(_PASSWORD),
            )
        )
        conn.execute(
            users_table.insert(),
            [
                {
                    "personnummer": _FIRST_PERSON,
                    "email": "forsta@example.test",
                    "username": "Testperson ett",
                    "password": _PASSWORD,
                },
                {
                    "personnummer": _SECOND_PERSON,
                    "email": "andra@example.test",
                    "username": "Testperson två",
                    "password": _PASSWORD,
                },
            ],
        )
        conn.execute(
            supervisor_connections_table.insert().values(
                supervisor_email=reference,
                user_personnummer=_FIRST_PERSON,
            )
        )
        conn.execute(
            supervisor_link_requests_table.insert().values(
                supervisor_email=reference,
                user_personnummer=_SECOND_PERSON,
            )
        )
        conn.execute(
            supervisor_password_resets_table.insert().values(
                email=reference,
                token_hash=hash_value("testreferens for gammal aterstallning"),
            )
        )
        conn.execute(
            organization_link_requests_table.insert().values(
                orgnr_normalized=_FIRST_ORGNR,
                user_personnummer=_FIRST_PERSON,
                user_name="Testperson ett",
                user_email="forsta@example.test",
                status="approved",
                handled_by_supervisor_email=reference,
            )
        )
        conn.execute(
            application_requests_table.insert().values(
                account_type="foretagskonto",
                name="Första kontakten",
                email=reference,
                orgnr_normalized=_FIRST_ORGNR,
                company_name="Första företaget",
                invoice_address="Exempelgatan 1",
                invoice_contact="Första kontakten",
                invoice_reference="Prov",
                status="approved",
            )
        )
    return reference


def _complete(reference):
    client = app.test_client()
    sign_in_admin(client, csrf_token=_CSRF_TOKEN)
    return client.post(
        _ROUTE,
        json={
            "reference_type": "foretagskonto",
            "email_hash": reference,
            "email": _ADDRESS,
            "csrf_token": _CSRF_TOKEN,
        },
    )


def _snapshot(engine):
    tables = (
        *_REFERENCE_COLUMNS,
        admin_audit_log_table,
        companies_table,
        mail_deliveries_table,
        pending_supervisors_table,
        pending_users_table,
        users_table,
    )
    with engine.connect() as conn:
        return {
            table.name: conn.execute(select(table).order_by(table.c.id)).all() for table in tables
        }


def _portal_access(orgnr, password):
    details = get_supervisor_login_details_for_orgnr(orgnr)
    if details is None:
        return None, False, False
    reference = details["email_hash"]
    credential = get_supervisor_credential(reference)
    assert credential is not None and verify_password(credential.password_hash, password)
    return (
        reference,
        supervisor_has_access(reference, _FIRST_PERSON, orgnr),
        supervisor_has_access(reference, _SECOND_PERSON, orgnr),
    )


@pytest.mark.parametrize("second_credential", (False, True), ids=("membership-only", "two-logins"))
def test_company_email_completion_preserves_distinct_memberships(
    empty_db,
    hashed_company,
    second_credential,
):
    with empty_db.begin() as conn:
        _insert_membership(conn, _SECOND_ORGNR, "Andra företaget", _ADDRESS)
        conn.execute(
            supervisor_connections_table.insert().values(
                supervisor_email=_ADDRESS,
                user_personnummer=_SECOND_PERSON,
            )
        )
        if second_credential:
            conn.execute(
                supervisors_table.insert().values(
                    email=_ADDRESS,
                    name="Andra kontakten",
                    password=hash_password(_SECOND_PASSWORD),
                )
            )
        company_ids = tuple(
            conn.scalars(select(companies_table.c.id).order_by(companies_table.c.id))
        )
        selected_before = get_company_portal_logins(conn, company_ids)
    portal_credentials = ((_FIRST_ORGNR, _PASSWORD), (_SECOND_ORGNR, _SECOND_PASSWORD))
    expected_access = (
        ((hashed_company, True, False), (_ADDRESS, False, True))
        if second_credential
        else ((None, False, False), (None, False, False))
    )
    assert (
        tuple(_portal_access(*credentials) for credentials in portal_credentials) == expected_access
    )
    before = _snapshot(empty_db)

    response = _complete(hashed_company)

    assert response.status_code == 409
    assert response.get_json()["status"] == "error"
    assert _snapshot(empty_db) == before
    with empty_db.connect() as conn:
        assert get_company_portal_logins(conn, company_ids) == selected_before
    assert (
        tuple(_portal_access(*credentials) for credentials in portal_credentials) == expected_access
    )


def test_company_email_completion_migrates_all_references_for_one_company(empty_db, hashed_company):
    assert _portal_access(_FIRST_ORGNR, _PASSWORD) == (hashed_company, True, False)

    response = _complete(hashed_company)

    assert response.status_code == 200
    result = response.get_json()
    assert result["status"] == "success"
    with empty_db.connect() as conn:
        for table, field in _REFERENCE_COLUMNS.items():
            assert conn.scalars(select(table.c[field])).all() == [_ADDRESS]
            assert result["data"][table.name] == 1
    assert _portal_access(_FIRST_ORGNR, _PASSWORD) == (_ADDRESS, True, False)


def test_company_email_completion_does_not_convert_private_reference(empty_db):
    reference = hash_value(_ADDRESS)
    with empty_db.begin() as conn:
        conn.execute(
            pending_users_table.insert().values(
                personnummer=_FIRST_PERSON,
                email=reference,
                username="Privat testperson",
            )
        )
    before = _snapshot(empty_db)

    response = _complete(reference)

    assert response.status_code == 404
    assert response.get_json() == {"status": "error", "message": "Referensen hittades inte."}
    assert _snapshot(empty_db) == before


def test_company_email_completion_rolls_back_after_late_integrity_error(empty_db, hashed_company):
    with empty_db.begin() as conn:
        conn.exec_driver_sql("""
            CREATE TRIGGER reject_late_business_email_completion
            BEFORE UPDATE OF handled_by_supervisor_email ON organization_link_requests
            WHEN OLD.handled_by_supervisor_email <> NEW.handled_by_supervisor_email
            BEGIN
                SELECT RAISE(ABORT, 'sent integritetsfel i test');
            END
        """)
    before = _snapshot(empty_db)
    successful_writes = []

    def observe_credential_update(_conn, cursor, _sql, _params, context, _executemany):
        statement = context.compiled.statement if context.compiled else None
        if isinstance(statement, Update) and statement.table.name == supervisors_table.name:
            successful_writes.append(cursor.rowcount)

    event.listen(empty_db, "after_cursor_execute", observe_credential_update)
    try:
        response = _complete(hashed_company)
    finally:
        event.remove(empty_db, "after_cursor_execute", observe_credential_update)

    assert successful_writes == [1]
    assert response.status_code == 409
    assert response.get_json()["status"] == "error"
    assert _snapshot(empty_db) == before
    assert _portal_access(_FIRST_ORGNR, _PASSWORD) == (hashed_company, True, False)


# Copyright (c) Liam Suorsa and Mika Suorsa
