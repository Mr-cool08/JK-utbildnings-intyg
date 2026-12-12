from secrets import token_urlsafe

import pytest

from app import app
from functions import supervisors
from services.admin_work_companies import add_login, create_company, delete_login, get_company


@pytest.mark.parametrize("recreate_login", [False, True])
def test_admin_company_login_removal_revokes_open_portal_session(empty_db, recreate_login):
    orgnr = "556966-8337"
    address = "kontakt@example.test"
    company_id = create_company({
        "orgnr": orgnr, "name": "Exempelbolag", "email": address,
        "login_name": "Testkontakt", "invoice_address": "Exempelgatan 1",
        "invoice_contact": "Testkontakt", "invoice_reference": "Prov",
    }, actor=1)
    password = token_urlsafe(24)
    assert supervisors.supervisor_activate_account(address, password)

    client = app.test_client()
    assert client.get("/foretagskonto/login").status_code == 200
    with client.session_transaction() as state:
        csrf = state["csrf_token"]
    assert client.post("/foretagskonto/login", data={
        "orgnr": orgnr, "password": password, "csrf_token": csrf,
    }).status_code == 302
    assert client.get("/foretagskonto").status_code == 200

    company = get_company(company_id)
    login = company["logins"][0]
    delete_login(company_id, login["id"], actor=1, version=login["version"])
    if recreate_login:
        add_login(company_id, {"name": "Ny testkontakt", "email": address}, actor=1)
        assert supervisors.supervisor_activate_account(address, password)

        fresh = app.test_client()
        assert fresh.get("/foretagskonto/login").status_code == 200
        with fresh.session_transaction() as state:
            fresh_csrf = state["csrf_token"]
        assert fresh.post("/foretagskonto/login", data={
            "orgnr": orgnr, "password": password, "csrf_token": fresh_csrf,
        }).status_code == 302
        assert fresh.get("/foretagskonto").status_code == 200
    stale = client.get("/foretagskonto")
    assert stale.status_code == 302
    assert stale.headers["Location"].endswith("/foretagskonto/login")
    with client.session_transaction() as state:
        assert "supervisor_logged_in" not in state


# Copyright (c) Liam Suorsa and Mika Suorsa
