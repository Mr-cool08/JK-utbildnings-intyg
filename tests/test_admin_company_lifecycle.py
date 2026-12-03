from conftest import bind_test_admin_session
import csv
import io
import re
from concurrent.futures import ThreadPoolExecutor
from secrets import token_urlsafe
from threading import Barrier

import pytest
from sqlalchemy import select

import app
import functions
from functions.company_administration import (
    add_company_account_connection,
    attach_legacy_company_account,
    list_admin_companies,
    list_legacy_company_accounts,
    move_company_membership,
    register_admin_company_account,
    remove_company_account_connection,
    save_admin_company,
    search_company_targets,
    set_company_account_blocked,
)
from functions.database import (
    admin_audit_log_table,
    admin_mail_attempts_table,
    companies_table,
    company_users_table,
    organization_link_requests_table,
    pending_supervisors_table,
    supervisor_connections_table,
    supervisor_link_requests_table,
    supervisors_table,
    users_table,
)
from functions.hashing import hash_value
from functions.link_requests import cancel_admin_link_request, list_admin_link_requests


ORGNR = "0000000018"
OTHER_ORGNR = "0000000026"
FIRST_EMAIL = "forsta@example.test"
SECOND_EMAIL = "andra@example.test"
PASSWORD = "syntetiskt-lösenord"
UNUSED_PASSWORD = token_urlsafe(16)


def _company(orgnr=ORGNR, name="Exempelbolaget"):
    return save_admin_company(
        admin="test_admin", company_id=None, orgnr=orgnr, name=name,
        invoice_address="Exempelvägen 1", invoice_contact="Kontakt", invoice_reference="Testreferens",
    )


def _account(company_id, email=FIRST_EMAIL, activate=True):
    account = register_admin_company_account(admin="test_admin", company_id=company_id, name=email, email=email)
    if activate:
        assert functions.supervisor_activate_account(email, PASSWORD)
    return account


def _admin_client():
    client = app.app.test_client()
    with client.session_transaction() as state:
        bind_test_admin_session(state, "test_admin")
        state["csrf_token"] = "test-token"
    return client


def _login(client, email="", password=PASSWORD):
    client.get("/foretagskonto/login")
    with client.session_transaction() as state:
        csrf = state["csrf_token"]
    return client.post("/foretagskonto/login", data={
        "orgnr": ORGNR, "email": email, "password": password, "csrf_token": csrf,
    })


def _add_standard_user(db):
    identity = hash_value("9999990000")
    with db.begin() as conn:
        result = conn.execute(users_table.insert().values(
            username="Testanvändare",
            email="anvandare@example.test",
            personnummer=identity,
            password=UNUSED_PASSWORD,
        ))
        return result.inserted_primary_key[0], identity


def test_company_detail_keeps_search_and_sort_after_save(empty_db):
    company_id = _company()
    _company(OTHER_ORGNR, "Annat bolag")
    with _admin_client() as client:
        listing = client.get("/admin/foretagskonto?q=Exempelbolaget&sort=orgnr")
        target = re.search(
            rf'href="(/admin/foretag/{company_id}\?lista=([^"]+))"',
            listing.get_data(as_text=True),
        )
        assert target is not None
        saved = client.post(
            target[1],
            data={"csrf_token": "test-token", "action": "spara", "name": "Exempelbolaget AB"},
            follow_redirects=True,
        )
        assert saved.status_code == 200
        return_url = f"/admin/foretagskonto?lista={target[2]}"
        assert f'href="{return_url}"' in saved.get_data(as_text=True)
        returned = client.get(return_url).get_data(as_text=True)
        assert 'value="Exempelbolaget"' in returned
        assert 'value="orgnr" selected>' in returned
        assert "Exempelbolaget AB" in returned
        assert "Annat bolag" not in returned


def test_company_accounts_login_individually_and_blocking_revokes_old_session(empty_db):
    company_id = _company()
    _account(company_id)
    second = _account(company_id, SECOND_EMAIL)
    old_member = app.app.test_client()
    new_member = app.app.test_client()

    assert _login(old_member).status_code == 302
    assert _login(new_member, SECOND_EMAIL).status_code == 302
    assert old_member.get("/foretagskonto").status_code == 200
    assert new_member.get("/foretagskonto").status_code == 200
    with old_member.session_transaction() as state:
        assert state["supervisor_email_hash"] == FIRST_EMAIL
    with new_member.session_transaction() as state:
        current_version = state["supervisor_session_version"]
        assert state["supervisor_email_hash"] == SECOND_EMAIL

    set_company_account_blocked(company_id, second.account_id, True, admin="test_admin")
    assert new_member.get("/foretagskonto").status_code == 403
    assert _login(app.app.test_client(), SECOND_EMAIL).status_code == 200
    set_company_account_blocked(company_id, second.account_id, False, admin="test_admin")
    with new_member.session_transaction() as state:
        state.update(
            supervisor_email_hash=SECOND_EMAIL, supervisor_orgnr=ORGNR,
            supervisor_session_version=current_version, supervisor_logged_in=True,
        )
    assert new_member.get("/foretagskonto").status_code == 403
    assert _login(new_member, SECOND_EMAIL).status_code == 302


def test_pending_company_blocking_preserves_but_blocks_existing_activation_url(empty_db):
    company_id = _company()
    account = _account(company_id, activate=False)
    assert account.activation_token
    token = account.activation_token
    set_company_account_blocked(company_id, account.account_id, True, admin="test_admin")
    assert functions.get_pending_supervisor_email_by_token(token) is None
    assert not functions.supervisor_activate_account(FIRST_EMAIL, PASSWORD)

    set_company_account_blocked(company_id, account.account_id, False, admin="test_admin")
    assert functions.get_pending_supervisor_email_by_token(token) == FIRST_EMAIL
    assert functions.supervisor_activate_account(FIRST_EMAIL, PASSWORD)


def test_company_account_survives_smtp_failure_and_resend_reuses_activation(empty_db, monkeypatch):
    company_id = _company()
    mail_attempts = []

    def fake_send(email, link):
        mail_attempts.append((email, link))
        if len(mail_attempts) == 1:
            raise RuntimeError("Simulerat SMTP-fel")

    monkeypatch.setattr(app.email_service, "should_disable_email_sending", lambda: False)
    monkeypatch.setattr(app.email_service, "send_creation_email", fake_send)
    client = _admin_client()
    response = client.post("/admin/api/foretagskonto/skapa", json={
        "orgnr": ORGNR, "email": FIRST_EMAIL, "name": "Testkonto",
    }, headers={"X-CSRF-Token": "test-token"})
    assert response.status_code == 200
    result = response.get_json()
    assert result["email_status"] == "misslyckat"
    assert mail_attempts[0][1] not in response.text

    account_id = result["account_id"]
    resent = client.post(f"/admin/foretag/{company_id}/konto/{account_id}", data={
        "csrf_token": "test-token", "action": "aktivering",
    })
    assert resent.status_code == 303
    assert mail_attempts == [mail_attempts[0], mail_attempts[0]]
    with empty_db.connect() as conn:
        assert conn.scalar(select(company_users_table.c.id)) == account_id
        assert len(conn.execute(select(pending_supervisors_table.c.id)).all()) == 1
        attempts = conn.execute(select(admin_mail_attempts_table.c.state).order_by(admin_mail_attempts_table.c.id))
        assert list(attempts.scalars()) == ["misslyckat", "accepterat_av_smtp"]


def test_admin_repairs_legacy_company_membership_without_replacing_password(empty_db):
    company_id = _company()
    legacy = hash_value(FIRST_EMAIL)
    with empty_db.begin() as conn:
        credential_id = conn.execute(supervisors_table.insert().values(
            email=legacy, name="Äldre konto", password=functions.hash_password(PASSWORD),
        )).inserted_primary_key[0]
    assert attach_legacy_company_account("aktiv", credential_id, ORGNR, admin="test_admin") == company_id
    assert _login(app.app.test_client(), FIRST_EMAIL).status_code == 302


def test_company_membership_repair_requires_remediating_existing_data_access(empty_db):
    source = _company()
    target = _company(OTHER_ORGNR)
    membership = _account(source)
    user_id, _ = _add_standard_user(empty_db)
    add_company_account_connection(source, membership.account_id, user_id, admin="test_admin", reason="bekraftad")
    with pytest.raises(ValueError, match="Hantera kontots användarkopplingar"):
        move_company_membership(source, membership.account_id, OTHER_ORGNR, admin="test_admin")
    with empty_db.connect() as conn:
        relation_id = conn.scalar(select(supervisor_connections_table.c.id))
    remove_company_account_connection(
        source, membership.account_id, relation_id, admin="test_admin", reason="rattelse",
    )
    assert move_company_membership(source, membership.account_id, OTHER_ORGNR, admin="test_admin") == target
    assert functions.get_supervisor_login_details_for_orgnr(ORGNR) is None
    assert functions.get_supervisor_login_details_for_orgnr(OTHER_ORGNR)["email"] == FIRST_EMAIL
    assert functions.verify_supervisor_credentials(FIRST_EMAIL, PASSWORD)


@pytest.mark.parametrize("method", ["GET", "POST"])
@pytest.mark.parametrize("company_name", ["=Testbolag", "＝Testbolag"])
def test_invoicing_export_counts_users_once_and_prevents_formulas(empty_db, method, company_name):
    company_id = _company(name=company_name)
    first = _account(company_id)
    _account(company_id, SECOND_EMAIL, activate=False)
    user_id, identity = _add_standard_user(empty_db)
    add_company_account_connection(company_id, first.account_id, user_id, admin="test_admin", reason="bekraftad")
    with empty_db.begin() as conn:
        conn.execute(supervisor_connections_table.insert().values(supervisor_email=SECOND_EMAIL, user_personnummer=identity))

    client = _admin_client()
    page = client.get("/admin/fakturering?q=Testbolag")
    assert page.status_code == 200
    assert "Väntar på aktivering (1)" in page.text
    assert client.head("/admin/fakturering?q=Testbolag&export=csv").status_code == 200
    if method == "POST":
        export = client.post("/admin/fakturering", data={
            "q": "Testbolag", "export": "csv", "csrf_token": "test-token",
        })
    else:
        export = client.get("/admin/fakturering?q=Testbolag&export=csv")
    assert export.status_code == 200
    assert export.mimetype == "text/csv"
    rows = list(csv.DictReader(io.StringIO(export.data.decode("utf-8-sig")), delimiter=";"))
    assert rows[0]["Företag"] == "'" + company_name
    assert rows[0]["Företagskonton"] == "2"
    assert rows[0]["Unika kopplade användare"] == "1"
    assert rows[0]["Aktivt"] == "1"
    assert rows[0]["Väntar på aktivering"] == "1"
    audit = admin_audit_log_table.c
    with empty_db.connect() as conn:
        entry = conn.execute(
            select(audit.admin_account_id, audit.admin_account_username, audit.details)
            .where(audit.action == "exporterade fakturaunderlag")
        ).one()
    assert entry.admin_account_id is not None and entry.admin_account_username == "test_admin"
    assert entry.details == "antal_företag=1"
    audit_page = client.post("/admin/revisionshistorik", data={
        "omrade": "fakturering", "csrf_token": "test-token",
    })
    assert "exporterade fakturaunderlag" in audit_page.text


def test_move_existing_link_requires_reviewed_consent_and_preserves_service_id(empty_db):
    source_company = _company()
    target_company = _company(OTHER_ORGNR)
    source = _account(source_company)
    target = _account(target_company, SECOND_EMAIL)
    user_id, identity = _add_standard_user(empty_db)
    add_company_account_connection(source_company, source.account_id, user_id, admin="test_admin", reason="bekraftad")
    with empty_db.connect() as conn:
        connection_id = conn.scalar(select(supervisor_connections_table.c.id))

    with _admin_client() as client:
        detail = client.get(f"/admin/foretag/{source_company}").get_data(as_text=True)
        assert f'id="move-target-{connection_id}"' not in detail
        results = client.post(
            f"/admin/foretag/{source_company}/standardkonton",
            data={
                "csrf_token": "test-token", "target_connection": connection_id,
                "target_q": OTHER_ORGNR,
            },
        )
        assert results.status_code == 200
        html = results.get_data(as_text=True)
        assert f'id="company-connection-{connection_id}" open' in html
        assert f'id="move-target-{connection_id}"' in html
        assert f'· {SECOND_EMAIL}</option>' in html
        assert f'· {FIRST_EMAIL}</option>' not in html

    with pytest.raises(ValueError, match="samtycket"):
        remove_company_account_connection(
            source_company, source.account_id, connection_id, target_account_id=target.account_id,
            admin="test_admin", reason="rattelse",
        )
    remove_company_account_connection(
        source_company, source.account_id, connection_id, target_account_id=target.account_id,
        admin="test_admin", reason="bekraftad",
    )
    with empty_db.connect() as conn:
        relation = conn.execute(select(supervisor_connections_table)).one()
    assert relation.id == connection_id
    assert relation.supervisor_email == SECOND_EMAIL
    assert relation.user_personnummer == identity


@pytest.fixture(params=["empty_db", "postgres_admin_db"])
def company_list_db(request):
    return request.getfixturevalue(request.param)


def test_company_target_search_bounds_active_results_and_matches_legacy_reference(company_list_db):
    company_id = _company()
    accounts = []
    with company_list_db.begin() as conn:
        for index in range(5):
            address = f"syntetisk-{index}@example.test"
            account = conn.execute(company_users_table.insert().values(
                name=f"Testkonto {index}", company_id=company_id, email=address,
                role="foretagskonto",
            )).inserted_primary_key[0]
            accounts.append(account)
            conn.execute(supervisors_table.insert().values(
                name=f"Testkonto {index}", email=hash_value(address) if index == 1 else address,
                password=UNUSED_PASSWORD, blocked=index == 2,
            ))
    results, truncated = search_company_targets(
        "Exempelbolaget", exclude_account_id=accounts[0], limit=2,
    )
    assert [row["id"] for row in results] == [accounts[1], accounts[3]]
    assert truncated


def test_company_pages_keep_status_and_legacy_matches_in_order(company_list_db):
    company_id = _company(name="Bästbolaget")
    other_id = _company(OTHER_ORGNR, "Allabolaget")
    _account(company_id)
    _account(other_id, SECOND_EMAIL)
    with company_list_db.begin() as conn:
        conn.execute(companies_table.insert(), [
            {"name": f"A {index:03}", "orgnr": f"{8000 + index:010d}"}
            for index in range(103)
        ])
    first, has_next = list_admin_companies("", "aktiv", "name", 1, page_size=1)
    assert [row["id"] for row in first] == [other_id]
    assert has_next
    second, has_next = list_admin_companies("", "aktiv", "name", 2, page_size=1)
    assert [row["id"] for row in second] == [company_id]
    assert not has_next

    with company_list_db.begin() as conn:
        conn.execute(supervisors_table.insert().values(
            name="Dold dubblerad referens",
            email=hash_value(FIRST_EMAIL),
            password=UNUSED_PASSWORD,
        ))
        conn.execute(supervisors_table.insert().values(
            name="Test Aktiv",
            email="fristaaende-aktiv@example.test",
            password=UNUSED_PASSWORD,
        ))
        conn.execute(pending_supervisors_table.insert().values(
            name="Test Väntande", email="fristaaende-vantande@example.test",
        ))
    first, has_next = list_legacy_company_accounts("", 1, 1)
    second, last_has_next = list_legacy_company_accounts("", 2, 1)
    assert [row["kind"] for row in first] == ["aktiv"]
    assert [row["kind"] for row in second] == ["vantande"]
    assert has_next and not last_has_next


def _pending_requests(db):
    _, identity = _add_standard_user(db)
    with db.begin() as conn:
        organization = conn.execute(organization_link_requests_table.insert().values(
            orgnr_normalized=ORGNR, user_personnummer=identity, user_name="Testanvändare",
            user_email="anvandare@example.test",
        )).inserted_primary_key[0]
        company = conn.execute(supervisor_link_requests_table.insert().values(
            supervisor_email=FIRST_EMAIL, user_personnummer=identity,
        )).inserted_primary_key[0]
    return organization, company


def test_admin_link_request_list_tracks_both_types_and_cancelled_history(empty_db):
    _account(_company())
    organization, company = _pending_requests(empty_db)
    client = _admin_client()
    page = client.get(f"/admin/kopplingsforfragningar?status=pending&orgnr={ORGNR}")
    assert page.status_code == 200
    assert page.text.count("Avbryt förfrågan") == 2
    for kind, identifier in (("organisation", organization), ("foretag", company)):
        response = client.post(f"/admin/kopplingsforfragningar/{kind}/{identifier}/avbryt", data={
            "csrf_token": "test-token", "confirm": "yes", "reason": "inaktuell",
        })
        assert response.status_code == 303
    history = client.get("/admin/kopplingsforfragningar?status=cancelled")
    assert history.status_code == 200
    assert history.text.count('class="admin-status">Avbruten</span>') == 2
    assert "anvandare@example.test" not in history.text


def test_cancellation_and_public_org_approval_conflict_postgres(postgres_admin_db):
    _account(_company())
    request_id, _ = _pending_requests(postgres_admin_db)
    gate = Barrier(2, timeout=5)

    def cancel():
        gate.wait()
        try:
            cancel_admin_link_request("organisation", request_id, admin="test_admin", reason="inaktuell")
        except ValueError:
            return False
        return True

    def approve():
        gate.wait()
        result, _, _ = functions.approve_organization_link_request(request_id, FIRST_EMAIL, ORGNR)
        return result

    with ThreadPoolExecutor(max_workers=2) as workers:
        cancelled = workers.submit(cancel)
        approved = workers.submit(approve)
    assert cancelled.result() != approved.result()
    matching = "approved" if approved.result() else "cancelled"
    history, _ = list_admin_link_requests(matching, "", ORGNR, "latest", 1)
    assert len(history) == 1 and history[0]["status"] == matching
    with postgres_admin_db.connect() as conn:
        assert bool(conn.scalar(select(supervisor_connections_table.c.id))) == approved.result()


# Copyright (c) Liam Suorsa and Mika Suorsa
