from io import BytesIO

import pytest
from sqlalchemy import select

from admin_test_helpers import activate_private_test_account, sign_in_admin
from app import app, pdf
from course_categories import COURSE_CATEGORIES
from functions import admin_create_user, hash_value, store_pdf_blob
from functions.database import user_pdfs_table, users_table
from functions.pdf_storage import PdfBlob
from services.admin_work_people import person_detail


PERSONNUMMER = "9001011234"
EMAIL = "konto@example.test"
PASSWORD = "Syntetiskt testlösenord"


def _create_user(engine):
    identity = hash_value(PERSONNUMMER)
    assert admin_create_user(EMAIL, "Testkonto", PERSONNUMMER)
    assert activate_private_test_account(PASSWORD, identity)
    with engine.connect() as conn:
        return conn.scalar(select(users_table.c.id).where(users_table.c.personnummer == identity))


def _private_client():
    client = app.test_client()
    assert client.get("/login").status_code == 200
    with client.session_transaction() as state:
        csrf = state["csrf_token"]
    assert client.post("/login", data={
        "personnummer": PERSONNUMMER, "password": PASSWORD, "csrf_token": csrf,
    }).status_code == 302
    return client, csrf


@pytest.mark.parametrize(("method", "path"), [
    ("POST", "/admin/api/oversikt"),
    ("GET", "/admin/api/konton/lista"),
    ("GET", "/admin/api/epost-hashar/lista"),
    ("POST", "/admin/api/epost-hashar/komplettera"),
    ("POST", "/admin/api/konton/losenord-status"),
    ("POST", "/admin/api/foretagskonto/oversikt"),
    ("POST", "/admin/api/intyg/verifiera"),
])
def test_legacy_admin_endpoints_expose_no_account_data(empty_db, method, path):
    _create_user(empty_db)
    client = app.test_client()
    sign_in_admin(client)

    response = client.open(path, method=method, headers={"X-CSRF-Token": "test-token"}, json={
        "personnummer": PERSONNUMMER, "email": EMAIL,
    })

    assert response.status_code == 410
    assert set(response.json) == {"status", "message"}
    assert response.headers["Cache-Control"] == "no-store"


def test_delete_blocks_old_session_even_after_account_is_recreated(empty_db):
    person_id = _create_user(empty_db)
    identity = hash_value(PERSONNUMMER)
    filename = "Sparat-intyg.pdf"
    pdf_id = store_pdf_blob(identity, filename, b"syntetiskt intyg")
    private, _ = _private_client()
    assert private.get(f"/my_pdfs/{pdf_id}").status_code == 200

    client = app.test_client()
    sign_in_admin(client)
    path = f"/admin/konton/active/{person_id}"
    detail = client.get(path).get_data(as_text=True)
    assert "Raderingen går inte att ångra" in detail
    assert filename not in detail
    assert PERSONNUMMER not in detail and identity not in detail
    assert "Lösenord skapat" not in detail
    assert "/admin/intyg/ladda-upp" in detail
    form = {
        "action": "delete", "csrf_token": "test-token",
        "version": person_detail("active", person_id)["deletion_version"],
    }
    assert client.post(path, data=form).status_code == 400
    assert client.post(path, data={**form, "confirm": "yes"}).status_code == 303

    assert _create_user(empty_db) == person_id
    replacement_id = store_pdf_blob(identity, "Nytt-intyg.pdf", b"nytt syntetiskt intyg")
    response = private.get(f"/my_pdfs/{replacement_id}")
    assert response.status_code == 302 and response.location == "/login"
    with private.session_transaction() as state:
        assert "private_proof" not in state and "personnummer_raw" not in state


def test_upload_cannot_restore_deleted_accounts_certificates(empty_db, monkeypatch):
    person_id = _create_user(empty_db)
    private, csrf = _private_client()
    admin = app.test_client()
    sign_in_admin(admin)

    def delete_account_during_scan(_file, name, _mime, categories, *_args):
        version = person_detail("active", person_id)["deletion_version"]
        result = admin.post(f"/admin/konton/active/{person_id}", data={
            "action": "delete", "csrf_token": "test-token", "confirm": "yes", "version": version,
        })
        assert result.status_code == 303
        return PdfBlob(name, b"syntetiskt intyg", categories)

    monkeypatch.setattr(pdf, "_prepare_pdf_blob", delete_account_during_scan)
    response = private.post("/dashboard/ladda-upp", data={
        "category": COURSE_CATEGORIES[0][0], "csrf_token": csrf,
        "certificate": (BytesIO(b"%PDF-1.7"), "Test.pdf"),
    }, headers={"X-Requested-With": "XMLHttpRequest"})

    assert response.status_code == 409
    with empty_db.connect() as conn:
        assert conn.scalar(select(user_pdfs_table.c.id)) is None


# Copyright (c) Liam Suorsa and Mika Suorsa
