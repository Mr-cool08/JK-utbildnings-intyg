from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest
from sqlalchemy import select

from functions.companies import ensure_company, ensure_company_account
from functions.database import (
    companies_table,
    company_users_table,
    pending_supervisors_table,
    supervisors_table,
)
from functions.hashing import hash_value
from functions.supervisors import get_pending_supervisor_email_by_token


EMAIL = "nytt.foretag@example.test"
ORGANIZATION = "0000000018"
ANOTHER_ORGANIZATION = "0000000026"


def test_company_registration_creates_membership_and_activation_together(empty_db):
    with empty_db.begin() as conn:
        company_id, created, _ = ensure_company(conn, ORGANIZATION, "Exempelbolaget")
        result = ensure_company_account(conn, company_id=company_id, email=EMAIL, name="Ny kontakt")

    assert created and result.pending_created and result.activation_required
    assert result.activation_token
    assert get_pending_supervisor_email_by_token(result.activation_token) == EMAIL
    assert result.activation_token not in repr(result)
    with empty_db.connect() as conn:
        membership = conn.execute(select(company_users_table)).one()
        assert membership.id == result.account_id
        assert membership.company_id == company_id
        assert membership.email == EMAIL


def test_approval_preserves_pending_legacy_activation_link(empty_db):
    legacy_email = hash_value(EMAIL)
    with empty_db.begin() as conn:
        conn.execute(
            pending_supervisors_table.insert().values(
                email=legacy_email, name="Tidigare kontakt", activation_token="testlank"
            )
        )
        company_id, _, _ = ensure_company(conn, ORGANIZATION, "Exempelbolaget")
        result = ensure_company_account(
            conn, company_id=company_id, email=EMAIL, name="Ny kontakt", reuse_existing=True
        )

    assert not result.pending_created
    assert result.email_reference == legacy_email
    assert result.activation_token == "testlank"
    assert get_pending_supervisor_email_by_token("testlank") == legacy_email


def test_approval_preserves_active_legacy_credentials(empty_db):
    legacy_email = hash_value(EMAIL)
    with empty_db.begin() as conn:
        conn.execute(
            supervisors_table.insert().values(
                email=legacy_email, name="Befintlig kontakt", password="skyddat-testvärde"
            )
        )
        company_id, _, _ = ensure_company(conn, ORGANIZATION, "Exempelbolaget")
        result = ensure_company_account(
            conn, company_id=company_id, email=EMAIL, name="Ny kontakt", reuse_existing=True
        )

    assert not result.pending_created
    assert not result.activation_required
    assert result.email_reference == legacy_email
    with empty_db.connect() as conn:
        assert conn.scalar(select(supervisors_table.c.password)) == "skyddat-testvärde"
        assert not conn.execute(select(pending_supervisors_table)).first()


@pytest.mark.parametrize("organizations", [(ORGANIZATION, ORGANIZATION), (ORGANIZATION, ANOTHER_ORGANIZATION)])
def test_concurrent_company_registration_rejects_duplicate_email_postgres(
    postgres_admin_db, organizations
):
    start = Barrier(2, timeout=5)

    def register(orgnr):
        start.wait()
        try:
            with postgres_admin_db.begin() as conn:
                company_id, _, _ = ensure_company(conn, orgnr, "Exempelbolaget")
                ensure_company_account(conn, company_id=company_id, email=EMAIL, name="Ny kontakt")
        except ValueError as exc:
            return str(exc)
        return "Skapat"

    with ThreadPoolExecutor(max_workers=2) as workers:
        results = list(workers.map(register, organizations))

    assert set(results) == {"Skapat", "E-postadressen är redan registrerad."}
    with postgres_admin_db.connect() as conn:
        company = conn.execute(select(companies_table)).one()
        membership = conn.execute(select(company_users_table)).one()
        pending = conn.execute(select(pending_supervisors_table)).one()
    assert membership.company_id == company.id
    assert membership.email == pending.email == EMAIL


# Copyright (c) Liam Suorsa and Mika Suorsa
