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
from services import account_email_changes


_ORG = "5569668337"
_OLD = "kontakt@example.test"
_NEW = "ny-kontakt@example.test"
_FILENAME = "Syntetiskt intyg.pdf"
_PDF_CONTENT = b"%PDF-1.4 synthetic"


@pytest.fixture(params=["empty_db", "admin_postgres"], ids=["sqlite", "postgresql"])
def company_db(request):
    return request.getfixturevalue(request.param)


@pytest.fixture
def change_links(monkeypatch):
    links = {}

    def send(_address, token, *, owner):
        links[owner] = token
        return True

    monkeypatch.setattr(account_email_changes, "_send", send)
    return links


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


def _company_login_action(company_id, login_id, action, **data):
    client = app.test_client()
    csrf = token_urlsafe(24)
    sign_in_admin(client, csrf_token=csrf)
    path = f"/admin/foretag/{company_id}"
    detail = client.get(path)
    assert detail.status_code == 200
    contents = detail.get_data(as_text=True)
    forms = contents.split(f'name="action" value="{action}">')[1:]
    form_bodies = (part.split("</form>", 1)[0] for part in forms)
    edit_form = next(
        form for form in form_bodies if f'name="login_id" value="{login_id}"' in form
    )
    version = re.search(r'name="version" value="([^"]+)"', edit_form)
    assert version
    return client.post(path, data={
        "csrf_token": csrf, "action": action, "login_id": str(login_id),
        "version": version[1], **data,
    })


def _company_contact_form(company_id, login_id, new_address, links):
    response = _company_login_action(
        company_id, login_id, "login_email", email=new_address,
    )
    assert response.status_code == 303
    recipient = app.test_client()
    with app.app_context():
        assert not account_email_changes.confirm_link(links[True])
    new_path = f"/kontouppgifter/epostbyte/{links[False]}"
    assert recipient.get(new_path).status_code == 200
    with recipient.session_transaction() as session:
        csrf = session["csrf_token"]
    return recipient.post(new_path, data={"csrf_token": csrf})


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
            "Testkontakt", address,
        )
        assert conn.execute(
            select(supervisors_table.c.name, supervisors_table.c.email)
        ).one() == ("Testkontakt", address)
        assert conn.scalars(select(supervisor_connections_table.c.supervisor_email)).all() == (
            [] if connection is None else [connection]
        )


def test_active_contact_change_rejects_dormant_certificate_without_writes(company_db, change_links):
    reference = hash_value(_OLD)
    company_id, login_id, password, pdf_url = _seed_active_contact(
        company_db, reference, _OLD, relation=reference,
    )
    _assert_portal_login_denied(password, pdf_url)
    before = _snapshot(company_db)

    response = _company_contact_form(company_id, login_id, _OLD, change_links)

    assert response.status_code == 409
    assert "kunde inte ändras" in response.get_data(as_text=True)
    assert _snapshot(company_db)[:-1] == before[:-1]
    _assert_portal_login_denied(password, pdf_url)


def test_active_contact_repair_without_dormant_connection_keeps_access_unchanged(
    company_db, change_links,
):
    company_id, login_id, password, pdf_url = _seed_active_contact(
        company_db, hash_value(_OLD), _OLD,
    )
    _assert_portal_login_denied(password, pdf_url)

    response = _company_contact_form(company_id, login_id, _OLD, change_links)

    assert response.status_code == 200
    _assert_updated_contact(company_db, address=_OLD, connection=None)
    portal = _open_company_portal(password)
    assert _FILENAME not in _dashboard(portal)
    assert portal.get(pdf_url).status_code == 404


def test_active_contact_address_change_preserves_normal_certificate_access(company_db, change_links):
    company_id, login_id, password, pdf_url = _seed_active_contact(
        company_db, _OLD, _OLD, relation=_OLD,
    )
    portal = _open_company_portal(password)
    assert _FILENAME in _dashboard(portal)
    download = portal.get(pdf_url)
    assert download.status_code == 200 and download.data == _PDF_CONTENT

    response = _company_contact_form(company_id, login_id, _NEW, change_links)

    assert response.status_code == 200
    _assert_updated_contact(company_db, address=_NEW, connection=_NEW)
    portal = _open_company_portal(password)
    assert _FILENAME in _dashboard(portal)
    download = portal.get(pdf_url)
    assert download.status_code == 200 and download.data == _PDF_CONTENT


def test_company_address_change_accepts_reauthenticated_portal_owner(company_db, change_links):
    company_id, login_id, password, pdf_url = _seed_active_contact(
        company_db, _OLD, _OLD, relation=_OLD,
    )
    route = "/kontouppgifter/epostbyte"
    link = f'href="{route}"'
    portal = _open_company_portal(password)
    assert link not in _dashboard(portal)

    assert _company_login_action(company_id, login_id, "login_email", email=_NEW).status_code == 303
    assert link in _dashboard(portal)
    page = portal.get(route)
    assert page.status_code == 200 and _NEW in page.get_data(as_text=True)
    operation = re.search(r'name="request_id" value="([0-9]+)"', page.get_data(as_text=True))
    assert operation
    with portal.session_transaction() as session:
        csrf = session["csrf_token"]
    assert portal.post(route, data={
        "request_id": operation[1], "password": password, "csrf_token": csrf,
    }).status_code == 200
    _assert_updated_contact(company_db, address=_OLD, connection=_OLD)
    assert link not in _dashboard(portal)

    with app.app_context():
        assert account_email_changes.confirm_link(change_links[False])
    _assert_updated_contact(company_db, address=_NEW, connection=_NEW)
    assert _open_company_portal(password).get(pdf_url).status_code == 200


def test_company_dashboard_hides_expired_email_change(company_db, change_links, monkeypatch):
    company_id, login_id, password, _ = _seed_active_contact(company_db, _OLD, _OLD)
    portal = _open_company_portal(password)
    assert _company_login_action(company_id, login_id, "login_email", email=_NEW).status_code == 303
    assert "Bekräfta e-postbyte" in _dashboard(portal)

    with company_db.connect() as conn:
        expiry = conn.scalar(select(account_email_changes._CHANGES.c.expires_at))
    monkeypatch.setattr(account_email_changes, "time", lambda: expiry)
    assert "Bekräfta e-postbyte" not in _dashboard(portal)


@pytest.mark.parametrize("hashed_credential", [True, False], ids=["hash", "plaintext"])
def test_active_contact_change_rejects_dormant_link_before_later_portal_change(
    company_db, hashed_credential, change_links,
):
    reference = hash_value(_OLD)
    credential = reference if hashed_credential else _OLD
    company_id, older_login, older_password, pdf_url = _seed_active_contact(
        company_db, reference, credential, relation=_OLD,
    )
    preferred_address = "huvudkontakt@example.test"
    preferred_password = token_urlsafe(24)
    with company_db.begin() as conn:
        preferred_login = conn.execute(
            company_users_table.insert().values(
                company_id=company_id, role="foretagskonto",
                name="Huvudkontakt", email=preferred_address,
            )
        ).inserted_primary_key[0]
        conn.execute(supervisors_table.insert().values(
            name="Huvudkontakt", email=preferred_address,
            password=hash_password(preferred_password),
        ))
    assert _open_company_portal(preferred_password).get(pdf_url).status_code == 404
    before = _snapshot(company_db)

    response = _company_contact_form(company_id, older_login, _OLD, change_links)

    assert response.status_code == 409
    assert "kunde inte ändras" in response.get_data(as_text=True)
    assert _snapshot(company_db)[:-1] == before[:-1]
    assert _open_company_portal(preferred_password).get(pdf_url).status_code == 404

    removed = _company_login_action(company_id, preferred_login, "delete_login", confirm="yes")

    assert removed.status_code == 303
    if hashed_credential:
        fallback_portal = _open_company_portal(older_password)
        assert _FILENAME not in _dashboard(fallback_portal)
        assert fallback_portal.get(pdf_url).status_code == 404
    else:
        _assert_portal_login_denied(older_password, pdf_url)


# Copyright (c) Liam Suorsa and Mika Suorsa
