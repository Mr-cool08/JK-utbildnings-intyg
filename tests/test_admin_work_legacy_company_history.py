from secrets import token_urlsafe

import pytest
from flask import url_for
from sqlalchemy import select

from admin_test_helpers import sign_in_admin
from app import app
from functions.database import (
    admin_audit_log_table,
    companies_table,
    company_users_table,
    pending_supervisors_table,
    supervisors_table,
)
from functions.hashing import hash_password
from services import admin_work_legacy_company_logins as legacy_logins


@pytest.mark.parametrize(
    ("status", "label"),
    [
        ("active", "Aktiv"),
        ("pending", "Väntar på aktivering"),
    ],
)
def test_attachment_history_identifies_exact_standalone_login(empty_db, status, label):
    orgnr = "5569668337"
    address = "kontakt@example.test"
    login_table = supervisors_table if status == "active" else pending_supervisors_table
    internal_id = 27
    attributes = (
        {"password": hash_password(token_urlsafe(24))}
        if status == "active"
        else {"activation_token": token_urlsafe(24)}
    )
    with empty_db.begin() as conn:
        company_id = conn.execute(
            companies_table.insert().values(
                name="Exempelbolag",
                orgnr=orgnr,
            )
        ).inserted_primary_key[0]
        conn.execute(
            login_table.insert().values(
                id=internal_id,
                name="Testkontakt",
                email=address,
                **attributes,
            )
        )
        old_membership_id = conn.execute(
            company_users_table.insert().values(
                id=14,
                company_id=None,
                role="foretagskonto",
                name="Äldre testkontakt",
                email=address,
            )
        ).inserted_primary_key[0]

    client = app.test_client()
    actor = sign_in_admin(client)
    detail = client.get(f"/admin/foretag/aldre-inloggningar/{status}/{internal_id}")
    assert detail.status_code == 200
    detail_html = detail.get_data(as_text=True)
    assert "Befintlig företagsmedlemsrad" in detail_html
    assert "Radera fristående inloggning" not in detail_html
    original = legacy_logins.get_login(status, internal_id)
    destination = legacy_logins.get_attach_target(orgnr)
    assert original
    membership_id = legacy_logins.attach_login(
        status,
        internal_id,
        company_id,
        actor=actor,
        version=original["version"],
        company_version=destination["version"],
        reason="Verifierad kontakt för Exempelbolag.",
    )
    assert membership_id == old_membership_id

    page = client.get(f"/admin/foretag/{company_id}")
    assert page.status_code == 200
    html = page.get_data(as_text=True)
    assert f"Fristående inloggning · Internt ID {internal_id} · {label}" in html
    assert "Verifierad kontakt för Exempelbolag." not in html
    with app.test_request_context():
        audit_url = url_for(
            "admin_work.audit",
            typ=f"company_login_{status}",
            post=internal_id,
        )
    assert f'href="{audit_url.replace("&", "&amp;")}">Visa inloggningens historik</a>' in html
    audit = client.get(audit_url)
    assert audit.status_code == 200
    assert "fristående företagsinloggning" in audit.get_data(as_text=True)
    with empty_db.connect() as conn:
        member = conn.execute(
            select(company_users_table).where(
                company_users_table.c.id == membership_id,
            )
        ).one()
        assert member.company_id == company_id
        log = admin_audit_log_table.c
        source = conn.execute(
            select(log.action, log.details).where(
                log.object_type == f"company_login_{status}",
                log.object_id == internal_id,
            )
        ).one()
        assert "fristående företagsinloggning" in source.action
        assert address not in source.details
        assert all(value not in source.details for value in attributes.values())


# Copyright (c) Liam Suorsa and Mika Suorsa
