import re

import pytest
from sqlalchemy import func, select

from admin_test_helpers import decide_admin_link_for_test, sign_in_admin
from app import app
from functions import outbound_mail
from functions.applications import create_application_request
from functions.database import (
    admin_audit_log_table,
    admin_case_notes_table,
    companies_table,
    company_users_table,
    pending_supervisors_table,
    users_table,
)
from functions.hashing import hash_value
from functions.supervisors import supervisor_activate_account, supervisor_has_access
from services import admin_work_companies, admin_work_people


@pytest.fixture
def records_db(empty_db):
    with empty_db.begin() as conn:
        admin_work_people.migrate(conn)
        admin_work_companies.migrate(conn)
        outbound_mail.mail_deliveries_table.create(conn, checkfirst=True)
    return empty_db


def _company_application():
    return create_application_request(
        "foretagskonto", "Testperson", "kontakt@example.com", "556677-8899",
        "Testbolag AB", None, "Testgatan 1", "Testkontakt", "Testreferens",
    )


def test_records_are_admin_only_and_mutations_require_csrf(records_db):
    client = app.test_client()
    application_id = _company_application()
    detail = f"/admin/ansokningar/{application_id}"
    assert client.get(detail).status_code == 302
    sign_in_admin(client)
    assert client.get(detail).status_code == 200
    assert client.post(detail, data={"action": "approved", "confirm": "yes"}).status_code == 400
    assert client.get("/admin/ansokningar/987654").status_code == 404


def test_application_failure_and_retry_keep_one_decision_and_account(records_db, monkeypatch):
    client = app.test_client()
    actor = sign_in_admin(client)
    application_id = _company_application()
    url = f"/admin/ansokningar/{application_id}"
    attempts = []

    def smtp(_recipient, _link):
        attempts.append(True)
        if len(attempts) == 1:
            raise outbound_mail.email_service.EmailDeliveryError(
                "smtp_anslutningsfel", "Syntetiskt anslutningsfel",
            )
        return True

    monkeypatch.setattr(outbound_mail.email_service, "should_disable_email_sending", lambda: False)
    monkeypatch.setattr(outbound_mail.email_service, "send_creation_email", smtp)
    decision = {"action": "approved", "confirm": "yes", "csrf_token": "test-token"}
    assert client.post(url, data=decision).status_code == 303
    assert client.post(url, data=decision).status_code == 409
    detail = client.get(url).get_data(as_text=True)
    assert "Godkänd" in detail and "Misslyckat" in detail
    assert "Granska och försök skicka mejlet" in detail
    with records_db.connect() as conn:
        table = outbound_mail.mail_deliveries_table
        job_id = conn.scalar(select(table.c.id).where(table.c.object_id == application_id))
    preview = client.post("/admin/utskick/forhandsgranska", data={
        "selected": str(job_id), "csrf_token": "test-token",
    })
    assert preview.status_code == 200
    confirmation = re.search(
        r'name="confirmation"\s+value="([^"]+)"', preview.get_data(as_text=True),
    )
    assert confirmation
    retry = client.post("/admin/utskick/aterforsok", data={
        "confirmation": confirmation.group(1), "csrf_token": "test-token",
    })
    assert retry.status_code == 200
    assert len(attempts) == 2
    assert "Accepterat" in client.get(url).get_data(as_text=True)
    with records_db.connect() as conn:
        assert conn.scalar(select(func.count()).select_from(companies_table)) == 1
        assert conn.scalar(select(func.count()).select_from(pending_supervisors_table)) == 1
        audit = admin_audit_log_table.c
        assert conn.scalars(select(audit.admin_id).where(
            audit.object_type == "application", audit.object_id == application_id,
        )).all() == [actor]


def test_account_search_and_name_update_keep_personal_details_private(records_db):
    number = "199001011234"
    with records_db.begin() as conn:
        conn.execute(users_table.insert().values(
            username="Testperson", email="testperson@example.com",
            password="befintlig-testhash", personnummer=hash_value("9001011234"),
        ))
    client = app.test_client()
    sign_in_admin(client)
    blocked = client.post("/admin/konton/sok", data={
        "q": number, "csrf_token": "test-token",
    })
    assert blocked.status_code == 400
    assert number not in blocked.get_data(as_text=True)
    response = client.post("/admin/konton/sok", data={
        "q": "Testperson", "csrf_token": "test-token",
    })
    assert response.status_code == 303 and number not in response.location
    assert response.headers["Cache-Control"] == "no-store"
    detail = "/admin/konton/active/1"
    assert detail in client.get(response.location).get_data(as_text=True)
    current = admin_work_people.person_detail("active", 1)
    assert current is not None
    form = {
        "action": "contact", "csrf_token": "test-token", "version": current["version"],
        "name": "",
    }
    assert client.post(detail, data=form).status_code == 400
    form["name"] = "Korrigerat namn"
    assert client.post(detail, data=form).status_code == 303
    assert client.post(detail, data={**form, "name": "Inaktuell ändring"}).status_code == 409
    result = client.get(detail).get_data(as_text=True)
    assert "Korrigerat namn" in result and number not in result
    assert client.post(detail, data={
        "action": "note", "csrf_token": "test-token", "body": "<b>Syntetisk anteckning</b>",
        "follow_up": "yes",
    }).status_code == 400
    with records_db.connect() as conn:
        assert conn.scalar(select(admin_case_notes_table.c.author_id)) is None
        audit_details = conn.scalars(select(admin_audit_log_table.c.details)).all()
        assert all("testperson@example.com" not in text and number not in text for text in audit_details)


def test_invoice_fields_are_optional_only_in_admin_company_form(records_db):
    client = app.test_client()
    public_form = client.get("/ansok/foretagskonto").get_data(as_text=True)
    sign_in_admin(client)
    admin_form = client.get("/admin/foretag/nytt").get_data(as_text=True)

    for key in ("invoice_address", "invoice_contact", "invoice_reference"):
        field = re.compile(rf'<(?:input|textarea)\b[^>]*\bname="{key}"[^>]*>')
        public = field.search(public_form)
        admin = field.search(admin_form)
        assert public and "required" in public.group()
        assert admin and "required" not in admin.group()


@pytest.mark.parametrize("invoice", [{}, {"invoice_contact": "Ekonomiavdelningen"}])
def test_admin_can_create_company_with_incomplete_invoice_details(records_db, invoice):
    client = app.test_client()
    sign_in_admin(client)
    response = client.post("/admin/foretag/nytt", data={
        "csrf_token": "test-token", "name": "Testbolag", "orgnr": "5566778899",
        "login_name": "Kontaktperson", "email": "kontakt@example.com",
        **invoice,
    })

    assert response.status_code == 303
    with records_db.connect() as conn:
        company = conn.execute(select(companies_table)).one()
        login = conn.execute(select(company_users_table)).one()
    assert login.company_id == company.id
    assert company.invoice_contact == invoice.get("invoice_contact", "")
    assert company.invoice_address == ""
    assert company.invoice_reference == ""


def test_company_detail_offers_login_creation_only_without_login(records_db):
    with records_db.begin() as conn:
        company_id = conn.execute(companies_table.insert().values(
            name="Testbolag", orgnr="5566778899",
        )).inserted_primary_key[0]
    client = app.test_client()
    sign_in_admin(client)
    detail_url = f"/admin/foretag/{company_id}"
    form = {
        "action": "add_login", "csrf_token": "test-token",
        "name": "Kontaktperson", "email": "kontakt@example.com",
    }

    empty_detail = client.get(detail_url)
    assert empty_detail.status_code == 200
    assert 'value="add_login"' in empty_detail.get_data(as_text=True)
    assert client.post(detail_url, data=form).status_code == 303

    existing_detail = client.get(detail_url).get_data(as_text=True)
    assert 'value="add_login"' not in existing_detail
    assert "Spara namn" in existing_detail
    assert "Starta e-postbyte" in existing_detail
    stale_form = client.post(detail_url, data={**form, "email": "annan@example.com"})
    assert stale_form.status_code == 409
    assert "Företaget har redan en inloggning." in stale_form.get_data(as_text=True)
    assert 'value="add_login"' not in stale_form.get_data(as_text=True)


def test_company_detail_surfaces_portal_identity_conflict(records_db):
    client = app.test_client()
    actor = sign_in_admin(client)
    address = "verifiering@example.test"
    company_id = admin_work_companies.create_company({
        "name": "Testbolag", "orgnr": "5566778899", "invoice_address": "Testgatan 1",
        "invoice_contact": "Testkontakt", "invoice_reference": "Prov",
        "login_name": "Portalkontakt", "email": address,
    }, actor=actor)
    assert supervisor_activate_account(address, "Tillfälligt testlösenord 1")
    with records_db.begin() as conn:
        duplicate_id = conn.execute(companies_table.insert().values(
            name="Annat testbolag", orgnr="5569668337",
        )).inserted_primary_key[0]
        conn.execute(company_users_table.insert().values(
            company_id=duplicate_id, role="foretagskonto",
            name="Annan kontakt", email=hash_value(address),
        ))

    company = client.get(f"/admin/foretag/{company_id}")
    assert company.status_code == 200
    body = company.get_data(as_text=True)
    assert "Portalinloggning med identitetskonflikt" in body
    assert "Utred portalinloggningens identitet" in body
    assert 'name="action" value="add"' not in body


@pytest.mark.parametrize("recipient_changes", [False, True])
def test_company_move_confirms_current_portal_recipient(records_db, recipient_changes):
    client = app.test_client()
    actor = sign_in_admin(client)
    addresses = ("kalla@example.test", "mal@example.test")
    company_ids = []
    for label, orgnr, email in (
        ("Källbolaget", "5566778899", addresses[0]),
        ("Målbolaget", "5569668337", addresses[1]),
    ):
        company_ids.append(admin_work_companies.create_company({
            "name": label, "orgnr": orgnr, "invoice_address": "Testgatan 1",
            "invoice_contact": "Testkontakt", "invoice_reference": "Prov",
            "login_name": f"Portalkontakt {label}", "email": email,
        }, actor=actor))
        assert supervisor_activate_account(email, "Tillfälligt testlösenord 1")
    source_id, target_id = company_ids
    identity = hash_value("9001011234")
    with records_db.begin() as conn:
        person_id = conn.execute(users_table.insert().values(
            username="Syntetisk privatperson", email="person@example.test",
            password="testhash", personnummer=identity,
        )).inserted_primary_key[0]
    admin_work_companies.change_connection(
        source_id, actor=actor, operation="add", person_id=person_id, reason="Testkoppling",
    )
    decide_admin_link_for_test(person_id, source_id)
    source = admin_work_companies.get_company(source_id)
    connection = source["connections"][0]
    detail_url = f"/admin/foretag/{source_id}"
    person = client.get(f"/admin/konton/active/{person_id}")
    assert person.status_code == 200
    assert f'href="{detail_url}?person={person_id}&amp;person_kind=active#kopplingar"' in person.get_data(
        as_text=True,
    )
    assert "Aktiv åtkomst i företagsportalen" in person.get_data(as_text=True)
    form = {
        "action": "preview_move", "csrf_token": "test-token", "connection_id": connection["id"],
        "connection_version": connection["version"], "target_company_id": target_id,
    }

    bypass = client.post(detail_url, data={
        **form, "action": "move", "confirm": "yes", "reason": "En verifierad rättning",
    })
    assert bypass.status_code == 400
    preview = client.post(detail_url, data=form)
    assert preview.status_code == 200
    body = preview.get_data(as_text=True)
    assert "Målbolaget" in body
    assert "5569668337" in body
    assert "Portalkontakt Målbolaget" in body
    assert "godkänner flytten" in body
    assert supervisor_has_access(addresses[0], identity)
    assert not supervisor_has_access(addresses[1], identity)
    move = re.search(r'name="move_confirmation"\s+value="([^"]+)"', body)
    assert move is not None
    assert re.search(r'<textarea[^>]+name="reason"[^>]+maxlength="500"', body)
    detail = client.get(detail_url).get_data(as_text=True)
    limits = re.findall(r'name="reason"[^>]+maxlength="(\d+)"', detail)
    assert limits and set(limits) == {"500"}
    reason = "Privatkontot har bytt arbetsgivare. Överför åtkomsten till Målbolaget."
    unconfirmed = client.post(detail_url, data={
        "action": "move", "move_confirmation": move.group(1), "csrf_token": "test-token",
        "reason": reason,
    })
    assert unconfirmed.status_code == 400
    assert "Bekräfta åtgärden" in unconfirmed.get_data(as_text=True)
    assert f">{reason}</textarea>" in unconfirmed.get_data(as_text=True)

    long_reason = "å" * 501
    rejected = client.post(detail_url, data={
        "action": "move", "move_confirmation": move.group(1), "csrf_token": "test-token",
        "confirm": "yes", "reason": long_reason,
    })
    assert rejected.status_code == 400
    correction = rejected.get_data(as_text=True)
    assert "Motivering får innehålla högst 500 tecken." in correction
    assert 'aria-invalid="true"' in correction
    assert f'aria-describedby="record-error">{long_reason}</textarea>' in correction
    assert f'name="move_confirmation" value="{move.group(1)}"' in correction
    assert "Målbolaget" in correction
    assert supervisor_has_access(addresses[0], identity)
    assert not supervisor_has_access(addresses[1], identity)

    if recipient_changes:
        login = admin_work_companies.get_company(target_id)["logins"][0]
        admin_work_companies.update_login(
            target_id, login["id"], {"name": login["name"], "email": "nytt-mal@example.test"},
            actor=actor, version=login["version"],
        )
    saved = client.post(detail_url, data={
        "action": "move", "move_confirmation": move.group(1), "csrf_token": "test-token",
        "confirm": "yes", "reason": "å" * 500,
    })

    assert saved.status_code == (409 if recipient_changes else 303)
    assert supervisor_has_access(addresses[0], identity)
    assert not supervisor_has_access(addresses[1], identity)
    if not recipient_changes:
        decide_admin_link_for_test(person_id, target_id)
        assert not supervisor_has_access(addresses[0], identity)
        assert supervisor_has_access(addresses[1], identity)
    assert not supervisor_has_access("nytt-mal@example.test", identity)


def test_billing_export_filters_and_neutralizes_spreadsheet_formula(records_db):
    with records_db.begin() as conn:
        conn.execute(companies_table.insert().values(
            name="=1+1", orgnr="5566778899", invoice_address="Testgatan 1",
            invoice_contact="Testperson", invoice_reference="Referens",
        ))
    client = app.test_client()
    actor = sign_in_admin(client)
    admin_work_companies.add_login(1, {"name": "Kontakt", "email": "kontakt@example.com"}, actor=actor)
    assert client.get("/admin/foretag/1").status_code == 200
    assert client.get("/admin/fakturering").status_code == 200
    assert client.get("/admin/fakturering/1").status_code == 200
    response = client.get("/admin/fakturering/export")
    assert response.status_code == 200 and response.mimetype == "text/csv"
    assert "'=1+1" in response.get_data(as_text=True)
    assert "'=1+1" not in client.get("/admin/fakturering/export?missing=yes").get_data(as_text=True)


# Copyright (c) Liam Suorsa and Mika Suorsa
