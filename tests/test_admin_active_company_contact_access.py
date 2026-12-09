import re
from secrets import token_urlsafe

import pytest
from sqlalchemy import select

from admin_test_helpers import sign_in_admin
from app import app
from functions.database import (
    admin_audit_log_table,
    companies_table,
    company_users_table,
    supervisors_table,
    supervisor_connections_table,
    user_pdfs_table,
    users_table,
)
from functions.hashing import hash_password, hash_value


_ORG = "5569668337"
_OLD = "kontakt@example.test"
_NEW = "ny-kontakt@example.test"
_FILENAME = "Syntetiskt intyg.pdf"
_PDF_CONTENT = b"%PDF-1.4 synthetic"


@pytest.fixture(params=["empty_db", "admin_postgres"], ids=["sqlite", "postgresql"])
def company_db(request):
    return request.getfixturevalue(request.param)


def _seed_active_contact(engine, member, credential, *, relation=None):
    password = token_urlsafe(24)
    person = hash_value("9001011234")
    with engine.begin() as conn:
        company_id = conn.execute(
            companies_table.insert().values(name="Syntetiskt företag", orgnr=_ORG)
        ).inserted_primary_key[0]
        login_id = conn.execute(
            company_users_table.insert().values(
                company_id=company_id, role="foretagskonto",
                name="Testkontakt", email=member,
            )
        ).inserted_primary_key[0]
        conn.execute(supervisors_table.insert().values(
            name="Testkontakt", email=credential, password=hash_password(password),
        ))
        conn.execute(users_table.insert().values(
            username="Syntetisk privatkund", email="privat@example.test",
            password=hash_password(token_urlsafe(24)), personnummer=person,
        ))
        pdf_id = conn.execute(user_pdfs_table.insert().values(
            personnummer=person, filename=_FILENAME, content=_PDF_CONTENT,
        )).inserted_primary_key[0]
        if relation is not None:
            conn.execute(supervisor_connections_table.insert().values(
                supervisor_email=relation, user_personnummer=person,
            ))
    pdf_url = f"/foretagskonto/standardkonto/{person}/pdf/{pdf_id}"
    return company_id, login_id, password, pdf_url


def _company_contact_form(company_id, login_id, new_address):
    client = app.test_client()
    csrf = token_urlsafe(24)
    sign_in_admin(client, csrf_token=csrf)
    path = f"/admin/foretag/{company_id}"
    detail = client.get(path)
    assert detail.status_code == 200
    contents = detail.get_data(as_text=True)
    edit_form = contents.split('name="action" value="login">', maxsplit=1)[1].split("</form>")[0]
    version = re.search(r'name="version" value="([^"]+)"', edit_form)
    assert version and f'name="login_id" value="{login_id}"' in edit_form
    return client.post(path, data={
        "csrf_token": csrf, "action": "login", "login_id": str(login_id),
        "version": version[1], "name": "Ny kontakt", "email": new_address,
    })


def _portal_login(password):
    client = app.test_client()
    page = client.get("/foretagskonto/login")
    assert page.status_code == 200
    with client.session_transaction() as session:
        csrf = session["csrf_token"]
    login = client.post("/foretagskonto/login", data={
        "csrf_token": csrf, "orgnr": _ORG, "password": password,
    })
    return client, login


def _open_company_portal(password):
    client, login = _portal_login(password)
    assert login.status_code == 302 and login.location == "/foretagskonto"
    return client


def _assert_portal_login_denied(password, pdf_url):
    client, login = _portal_login(password)
    assert login.status_code == 200
    assert "Ogiltiga inloggningsuppgifter." in login.get_data(as_text=True)
    dashboard = client.get("/foretagskonto")
    assert dashboard.status_code == 302 and dashboard.location == "/foretagskonto/login"
    assert client.get(pdf_url).status_code == 403


def _dashboard(client):
    page = client.get("/foretagskonto")
    assert page.status_code == 200
    return page.get_data(as_text=True)


def _snapshot(engine):
    tables = (
        companies_table, company_users_table, supervisors_table, supervisor_connections_table,
        users_table, user_pdfs_table, admin_audit_log_table,
    )
    with engine.connect() as conn:
        return tuple(conn.execute(select(table).order_by(table.c.id)).all() for table in tables)


def _assert_updated_contact(engine, *, address, connection):
    with engine.connect() as conn:
        assert conn.execute(select(company_users_table.c.name, company_users_table.c.email)).one() == (
            "Ny kontakt", address,
        )
        assert conn.execute(
            select(supervisors_table.c.name, supervisors_table.c.email)
        ).one() == ("Ny kontakt", address)
        assert conn.scalars(select(supervisor_connections_table.c.supervisor_email)).all() == (
            [] if connection is None else [connection]
        )


def test_active_contact_change_rejects_dormant_certificate_without_writes(company_db):
    reference = hash_value(_OLD)
    company_id, login_id, password, pdf_url = _seed_active_contact(
        company_db, reference, _OLD, relation=reference,
    )
    _assert_portal_login_denied(password, pdf_url)
    before = _snapshot(company_db)

    response = _company_contact_form(company_id, login_id, _OLD)

    assert response.status_code == 409
    assert "återaktivera" in response.get_data(as_text=True)
    assert _snapshot(company_db) == before
    _assert_portal_login_denied(password, pdf_url)


def test_active_contact_repair_without_dormant_connection_keeps_access_unchanged(company_db):
    company_id, login_id, password, pdf_url = _seed_active_contact(
        company_db, hash_value(_OLD), _OLD,
    )
    _assert_portal_login_denied(password, pdf_url)

    response = _company_contact_form(company_id, login_id, _OLD)

    assert response.status_code == 303
    _assert_updated_contact(company_db, address=_OLD, connection=None)
    portal = _open_company_portal(password)
    assert _FILENAME not in _dashboard(portal)
    assert portal.get(pdf_url).status_code == 404


def test_active_contact_address_change_preserves_normal_certificate_access(company_db):
    company_id, login_id, password, pdf_url = _seed_active_contact(
        company_db, _OLD, _OLD, relation=_OLD,
    )
    portal = _open_company_portal(password)
    assert _FILENAME in _dashboard(portal)
    download = portal.get(pdf_url)
    assert download.status_code == 200 and download.data == _PDF_CONTENT

    response = _company_contact_form(company_id, login_id, _NEW)

    assert response.status_code == 303
    _assert_updated_contact(company_db, address=_NEW, connection=_NEW)
    portal = _open_company_portal(password)
    assert _FILENAME in _dashboard(portal)
    download = portal.get(pdf_url)
    assert download.status_code == 200 and download.data == _PDF_CONTENT


# Copyright (c) Liam Suorsa and Mika Suorsa
