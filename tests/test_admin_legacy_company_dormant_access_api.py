from secrets import token_urlsafe
from threading import Event

import pytest
from sqlalchemy import select
from test_organization_link_decision_locking import _decision_during_deletion

from admin_test_helpers import sign_in_admin
from app import app
from functions.database import (
    admin_audit_log_table,
    application_requests_table,
    companies_table,
    company_users_table,
    organization_link_requests_table,
    pending_supervisors_table,
    supervisor_connections_table,
    supervisor_link_requests_table,
    supervisor_password_resets_table,
    supervisors_table,
    user_pdfs_table,
    users_table,
)
from functions.hashing import hash_password, hash_value, normalize_email
from functions.pdf_storage import store_pdf_blob
from functions.supervisors import get_supervisor_login_details_for_orgnr, supervisor_has_access
from functions.users import complete_legacy_email_reference


_ENDPOINT = "/admin/api/epost-hashar/komplettera"
_ADDRESS = "kontakt@example.test"
_ORGNR = "5569668337"
_PASSWORD = token_urlsafe(24)
_PERSON = "1" * 64
_OTHER_PERSON = "2" * 64
_CSRF = "test-token"
_CONFLICT = (
    "Granska äldre kopplingar, förfrågningar och återställningar innan e-postadressen kompletteras."
)


def _seed_company(engine, *, pending=False, address=_ADDRESS):
    reference = hash_value(address)
    with engine.begin() as conn:
        company_id = conn.execute(
            companies_table.insert().values(name="Exempelföretaget", orgnr=_ORGNR)
        ).inserted_primary_key[0]
        conn.execute(
            company_users_table.insert().values(
                company_id=company_id,
                role="foretagskonto",
                name="Testkontakt",
                email=reference,
            )
        )
        if pending:
            conn.execute(
                pending_supervisors_table.insert().values(
                    name="Testkontakt",
                    email=reference,
                    activation_token=token_urlsafe(24),
                )
            )
        else:
            conn.execute(
                supervisors_table.insert().values(
                    name="Testkontakt",
                    email=reference,
                    password=hash_password(_PASSWORD),
                )
            )
        conn.execute(
            application_requests_table.insert().values(
                account_type="foretagskonto",
                name="Testkontakt",
                email=reference,
                orgnr_normalized=_ORGNR,
                company_name="Exempelföretaget",
                invoice_address="Exempelgatan 1",
                invoice_contact="Testkontakt",
                invoice_reference="Prov",
                status="approved",
            )
        )
        for person, email in (
            (_PERSON, "forsta@example.test"),
            (_OTHER_PERSON, "andra@example.test"),
        ):
            conn.execute(
                users_table.insert().values(
                    personnummer=person,
                    email=email,
                    username="Privat testperson",
                    password=token_urlsafe(24),
                )
            )
    return reference


def _complete(reference, address=_ADDRESS):
    client = app.test_client()
    sign_in_admin(client, csrf_token=_CSRF)
    return client.post(
        _ENDPOINT,
        json={
            "reference_type": "foretagskonto",
            "email_hash": reference,
            "email": address,
            "csrf_token": _CSRF,
        },
    )


def _snapshot(engine):
    tables = (
        admin_audit_log_table,
        application_requests_table,
        companies_table,
        company_users_table,
        organization_link_requests_table,
        pending_supervisors_table,
        supervisor_connections_table,
        supervisor_link_requests_table,
        supervisor_password_resets_table,
        supervisors_table,
        user_pdfs_table,
        users_table,
    )
    with engine.connect() as conn:
        return {
            table.name: conn.execute(select(table).order_by(table.c.id)).all() for table in tables
        }


def _assert_unchanged(engine, before):
    after = _snapshot(engine)
    changed = [table for table, rows in before.items() if after[table] != rows]
    assert changed == []


def _company_portal(reference):
    client = app.test_client()
    assert client.get("/foretagskonto/login").status_code == 200
    with client.session_transaction() as session:
        csrf = session["csrf_token"]
    response = client.post(
        "/foretagskonto/login",
        data={
            "orgnr": _ORGNR,
            "password": _PASSWORD,
            "csrf_token": csrf,
        },
    )
    assert response.status_code == 302
    with client.session_transaction() as session:
        assert session["supervisor_email_hash"] == reference
    return client


def _download(client, person, pdf_id):
    return client.get(f"/foretagskonto/standardkonto/{person}/pdf/{pdf_id}")


def _private_dashboard(person):
    client = app.test_client()
    with client.session_transaction() as session:
        session.update(user_logged_in=True, personnummer=person, username="Privat testperson")
    response = client.get("/dashboard")
    assert response.status_code == 200
    return response.get_data(as_text=True)


@pytest.mark.parametrize("pending", (False, True), ids=("active", "pending"))
def test_company_completion_keeps_plaintext_only_certificate_access_dormant(empty_db, pending):
    reference = _seed_company(empty_db, pending=pending)
    with empty_db.begin() as conn:
        conn.execute(
            supervisor_connections_table.insert(),
            [
                {"user_personnummer": _PERSON, "supervisor_email": _ADDRESS},
                {"user_personnummer": _OTHER_PERSON, "supervisor_email": reference},
            ],
        )
    dormant_pdf = store_pdf_blob(_PERSON, "Vilande intyg.pdf", b"%PDF-1.4 test")
    visible_pdf = store_pdf_blob(_OTHER_PERSON, "Befintligt intyg.pdf", b"%PDF-1.4 test")
    if pending:
        assert get_supervisor_login_details_for_orgnr(_ORGNR) is None
    else:
        portal = _company_portal(reference)
        assert _download(portal, _PERSON, dormant_pdf).status_code == 404
        assert _download(portal, _OTHER_PERSON, visible_pdf).status_code == 200
    before = _snapshot(empty_db)

    response = _complete(reference)

    assert response.status_code == 409
    assert response.get_json() == {"status": "error", "message": _CONFLICT}
    _assert_unchanged(empty_db, before)
    if pending:
        assert get_supervisor_login_details_for_orgnr(_ORGNR) is None
    else:
        portal = _company_portal(reference)
        assert _download(portal, _PERSON, dormant_pdf).status_code == 404
        assert _download(portal, _OTHER_PERSON, visible_pdf).status_code == 200


def test_company_completion_keeps_request_for_pending_company_unapprovable(empty_db):
    reference = _seed_company(empty_db, pending=True)
    with empty_db.begin() as conn:
        request_id = conn.execute(
            supervisor_link_requests_table.insert().values(
                user_personnummer=_PERSON,
                supervisor_email=_ADDRESS,
            )
        ).inserted_primary_key[0]
        conn.execute(
            supervisor_link_requests_table.insert().values(
                user_personnummer=_OTHER_PERSON,
                supervisor_email=reference,
            )
        )
        conn.execute(
            supervisor_connections_table.insert().values(
                user_personnummer=_PERSON,
                supervisor_email=reference,
            )
        )
    approve_url = f'/dashboard/kopplingsforfragan/id/{request_id}/godkann"'
    reject_url = f'/dashboard/kopplingsforfragan/id/{request_id}/avsla"'
    before_dashboard = _private_dashboard(_PERSON)
    assert reject_url in before_dashboard
    assert approve_url not in before_dashboard
    before = _snapshot(empty_db)

    response = _complete(reference)

    assert response.status_code == 409
    assert response.get_json() == {"status": "error", "message": _CONFLICT}
    _assert_unchanged(empty_db, before)
    dashboard = _private_dashboard(_PERSON)
    assert reject_url in dashboard
    assert approve_url not in dashboard


def test_company_completion_keeps_request_with_unicode_alias_conflict_unapprovable(empty_db):
    address = "äldrekontakt@example.test"
    raw_alias = "Äldrekontakt@example.test"
    assert normalize_email(raw_alias) == address
    reference = _seed_company(empty_db, address=address)
    with empty_db.begin() as conn:
        conn.execute(
            supervisors_table.insert().values(
                name="Äldre kontakt",
                email=raw_alias,
                password=hash_password("Äldre testlösenord"),
            )
        )
        conn.execute(
            supervisor_link_requests_table.insert().values(
                user_personnummer=_PERSON,
                supervisor_email=raw_alias,
            )
        )
        request_id = conn.execute(
            supervisor_link_requests_table.insert().values(
                user_personnummer=_PERSON,
                supervisor_email=address,
            )
        ).inserted_primary_key[0]
    approve_url = f'/dashboard/kopplingsforfragan/id/{request_id}/godkann"'
    reject_url = f'/dashboard/kopplingsforfragan/id/{request_id}/avsla"'
    dashboard = _private_dashboard(_PERSON)
    rejection_visible = reject_url in dashboard
    approval_visible = approve_url in dashboard
    assert rejection_visible and not approval_visible
    before = _snapshot(empty_db)

    response = _complete(reference, address=address)

    assert response.status_code == 409
    assert response.get_json() == {"status": "error", "message": _CONFLICT}
    _assert_unchanged(empty_db, before)
    dashboard = _private_dashboard(_PERSON)
    rejection_visible = reject_url in dashboard
    approval_visible = approve_url in dashboard
    assert rejection_visible and not approval_visible


@pytest.mark.parametrize(
    "has_hash_request", (False, True), ids=("clear-request", "request-aliases")
)
def test_company_completion_preserves_existing_acl_and_approvable_request(
    empty_db, has_hash_request
):
    reference = _seed_company(empty_db)
    with empty_db.begin() as conn:
        conn.execute(
            supervisor_connections_table.insert(),
            [
                {"user_personnummer": _PERSON, "supervisor_email": reference},
                {"user_personnummer": _PERSON, "supervisor_email": _ADDRESS},
            ],
        )
        request_id = conn.execute(
            supervisor_link_requests_table.insert().values(
                user_personnummer=_OTHER_PERSON,
                supervisor_email=_ADDRESS,
            )
        ).inserted_primary_key[0]
        if has_hash_request:
            conn.execute(
                supervisor_link_requests_table.insert().values(
                    user_personnummer=_OTHER_PERSON,
                    supervisor_email=reference,
                )
            )
    pdf_id = store_pdf_blob(_PERSON, "Befintligt intyg.pdf", b"%PDF-1.4 test")
    assert _download(_company_portal(reference), _PERSON, pdf_id).status_code == 200
    approve_url = f'/dashboard/kopplingsforfragan/id/{request_id}/godkann"'
    assert approve_url in _private_dashboard(_OTHER_PERSON)

    response = _complete(reference)

    assert response.status_code == 200
    assert response.get_json()["status"] == "success"
    with empty_db.connect() as conn:
        assert conn.scalars(select(supervisor_connections_table.c.supervisor_email)).all() == [
            _ADDRESS
        ]
        requests = supervisor_link_requests_table.c
        assert conn.execute(select(requests.id, requests.supervisor_email)).all() == [
            (request_id, _ADDRESS)
        ]
    assert approve_url in _private_dashboard(_OTHER_PERSON)
    assert _download(_company_portal(_ADDRESS), _PERSON, pdf_id).status_code == 200


def test_postgres_completion_rechecks_access_after_concurrent_revocation(admin_postgres):
    reference = _seed_company(admin_postgres)
    links = supervisor_connections_table.c
    with admin_postgres.begin() as conn:
        conn.execute(
            supervisor_connections_table.insert(),
            [
                {"user_personnummer": _PERSON, "supervisor_email": reference},
                {"user_personnummer": _PERSON, "supervisor_email": _ADDRESS},
            ],
        )
    assert supervisor_has_access(reference, _PERSON, _ORGNR)

    deletion_in_progress = Event()
    finish_deletion = Event()

    def revoke_readable_reference():
        with admin_postgres.begin() as conn:
            conn.execute(
                supervisor_connections_table.delete().where(
                    links.user_personnummer == _PERSON,
                    links.supervisor_email == reference,
                )
            )
            deletion_in_progress.set()
            assert finish_deletion.wait(timeout=10)

    outcome = _decision_during_deletion(
        admin_postgres,
        revoke_readable_reference,
        lambda: complete_legacy_email_reference("foretagskonto", reference, _ADDRESS),
        deletion_in_progress,
        finish_deletion,
    )

    assert outcome == (False, None, "legacy_access_conflict")
    with admin_postgres.connect() as conn:
        assert conn.scalars(select(links.supervisor_email)).all() == [_ADDRESS]
        assert conn.scalar(select(supervisors_table.c.email)) == reference
        assert conn.scalar(select(company_users_table.c.email)) == reference
    assert not supervisor_has_access(reference, _PERSON, _ORGNR)


# Copyright (c) Liam Suorsa and Mika Suorsa
