from datetime import datetime, timedelta, timezone
from secrets import token_urlsafe

import pytest
from sqlalchemy import select

from admin_test_helpers import sign_in_admin
from app import app
from functions.database import (
    application_requests_table,
    companies_table,
    company_users_table,
    supervisors_table,
)
from functions.hashing import hash_password, hash_value
from functions.outbound_mail import COMPANY_APPLICATION_RESET, mail_deliveries_table
from functions.supervisors import get_supervisor_login_details_for_orgnr


_ADDRESS = "aldre@example.test"
_PREFERRED = "portal@example.test"
_ORGNR = "5569668337"
_ENDPOINT = "/admin/api/epost-hashar/komplettera"


def _request_completion():
    client = app.test_client()
    sign_in_admin(client)
    return client.post(
        _ENDPOINT,
        json={
            "reference_type": "foretagskonto",
            "email_hash": hash_value(_ADDRESS),
            "email": _ADDRESS,
            "csrf_token": "test-token",
        },
    )


def test_legacy_company_completion_keeps_running_mail_conflict(empty_db):
    with empty_db.begin() as conn:
        credential_id = conn.execute(
            supervisors_table.insert().values(
                name="Äldre testkontakt",
                email=hash_value(_ADDRESS),
                password=hash_password(token_urlsafe(24)),
            )
        ).inserted_primary_key[0]
        application_id = conn.execute(
            application_requests_table.insert().values(
                account_type="foretagskonto",
                name="Äldre testkontakt",
                email=hash_value(_ADDRESS),
                company_name="Exempelföretag",
                orgnr_normalized=_ORGNR,
                status="approved",
            )
        ).inserted_primary_key[0]
        conn.execute(
            mail_deliveries_table.insert().values(
                operation_key=token_urlsafe(24),
                kind=COMPANY_APPLICATION_RESET,
                object_id=application_id,
                account_id=credential_id,
                state="running",
                attempts=1,
                last_attempt_at=datetime.now(timezone.utc),
            )
        )

    response = _request_completion()
    assert response.status_code == 409
    assert "Ett utskick pågår" in response.get_json()["message"]
    with empty_db.connect() as conn:
        credential = supervisors_table.c
        application = application_requests_table.c
        assert conn.scalar(
            select(credential.email).where(credential.id == credential_id)
        ) == hash_value(_ADDRESS)
        assert conn.scalar(
            select(application.email).where(application.id == application_id)
        ) == hash_value(_ADDRESS)
        assert conn.scalar(select(mail_deliveries_table.c.state)) == "running"


@pytest.mark.parametrize("database", ["empty_db", "admin_postgres"], ids=["sqlite", "postgresql"])
def test_legacy_company_completion_preserves_portal_login_priority(request, database):
    engine = request.getfixturevalue(database)
    older_time = datetime.now(timezone.utc) - timedelta(days=70)
    newer_time = older_time + timedelta(days=30)
    with engine.begin() as conn:
        company_id = conn.execute(
            companies_table.insert().values(
                name="Exempelföretag",
                orgnr=_ORGNR,
            )
        ).inserted_primary_key[0]
        for address, name, changed in (
            (hash_value(_ADDRESS), "Äldre testkontakt", older_time),
            (_PREFERRED, "Vald testkontakt", newer_time),
        ):
            conn.execute(
                company_users_table.insert().values(
                    company_id=company_id,
                    role="foretagskonto",
                    name=name,
                    email=address,
                    updated_at=changed,
                )
            )
            conn.execute(
                supervisors_table.insert().values(
                    name=name,
                    email=address,
                    password=hash_password(token_urlsafe(24)),
                )
            )
    before = get_supervisor_login_details_for_orgnr(_ORGNR)
    assert before and before["email_hash"] == _PREFERRED
    members = company_users_table.c
    with engine.connect() as conn:
        changed_at = conn.scalar(
            select(members.updated_at).where(
                members.email == hash_value(_ADDRESS),
            )
        )

    response = _request_completion()
    assert response.status_code == 200
    assert response.get_json()["data"]["company_users"] == 1
    assert get_supervisor_login_details_for_orgnr(_ORGNR) == before
    with engine.connect() as conn:
        assert (
            conn.scalar(select(members.updated_at).where(members.email == _ADDRESS)) == changed_at
        )


# Copyright (c) Liam Suorsa and Mika Suorsa
