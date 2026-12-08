# Copyright (c) Liam Suorsa and Mika Suorsa
import io
import re

from werkzeug.datastructures import MultiDict

import app
import functions
from admin_test_helpers import sign_in_admin
from course_categories import COURSE_CATEGORIES


UPLOAD_URL = "/admin/intyg/ladda-upp"
CSRF_HEADERS = {"X-CSRF-Token": "test-token"}
FIRST_CATEGORY = COURSE_CATEGORIES[0][0]
SECOND_CATEGORY = COURSE_CATEGORIES[1][0]


def _admin_client():
    client = app.app.test_client()
    sign_in_admin(client, "testadmin", csrf_token="test-token")
    return client


def _rows(engine, table):
    with engine.connect() as conn:
        return conn.execute(table.select()).all()


def _insert_existing_user(engine):
    with engine.begin() as conn:
        return conn.execute(
            functions.users_table.insert().values(
                username="Existing",
                email=functions.hash_value("exist@example.com"),
                password=functions.hash_password("secret"),
                personnummer=functions.hash_value("9001011234"),
            )
        ).inserted_primary_key[0]


def _upload_data(client, files, *, owner_kind, owner_id=None, common_category="", new_account=None):
    target = {"owner_kind": owner_kind}
    if owner_id is not None:
        target["owner_id"] = owner_id
    page = client.get(UPLOAD_URL, query_string=target)
    assert page.status_code == 200
    token = re.search(rb'name="upload_token" value="([^"]+)"', page.data)
    assert token is not None
    data = MultiDict(target)
    data.add("upload_token", token.group(1).decode())
    data.add("common_category", common_category)
    if new_account:
        data.update(new_account)
    for index, (filename, content, category) in enumerate(files):
        data.add("row", str(index))
        data.add(f"file_{index}", (io.BytesIO(content), filename))
        if category:
            data.add(f"category_{index}", category)
    return data


def _assert_saved_pdf(row, personnummer, filename, content, category):
    owner_hash = functions.hash_value(functions.normalize_personnummer(personnummer))
    assert row.personnummer == owner_hash
    assert row.categories == category
    assert row.filename == filename
    assert functions.get_pdf_content(owner_hash, row.id) == (filename, content)


def test_request_entity_too_large_treats_admin_prefix_as_json():
    with app.app.test_request_context("/admin/api/ansokningar/1/godkann", method="POST"):
        response, status_code = app.request_entity_too_large(None)

    assert status_code == 413
    assert response.get_json() == {
        "status": "error",
        "message": app.UPLOAD_TOO_LARGE_MESSAGE,
    }


def test_legacy_admin_upload_is_gone_with_valid_admin_csrf(empty_db):
    owner_id = _insert_existing_user(empty_db)
    data = {
        "email": "exist@example.com",
        "username": "Existing",
        "personnummer": "19900101-1234",
        "pdf": (io.BytesIO(b"%PDF-1.4 test"), "doc.pdf"),
        "categories": FIRST_CATEGORY,
    }
    with _admin_client() as client:
        assert (
            client.get(
                UPLOAD_URL, query_string={"owner_kind": "active", "owner_id": owner_id}
            ).status_code
            == 200
        )
        response = client.post("/admin", data=data, headers=CSRF_HEADERS)

    assert response.status_code == 410
    assert _rows(empty_db, functions.user_pdfs_table) == []
    assert _rows(empty_db, functions.pending_users_table) == []


def test_admin_upload_existing_user_only_saves_pdf(empty_db):
    owner_id = _insert_existing_user(empty_db)
    pdf_bytes = b"%PDF-1.4 test"
    with _admin_client() as client:
        data = _upload_data(
            client,
            [("doc.pdf", pdf_bytes, "")],
            owner_kind="active",
            owner_id=owner_id,
            common_category=FIRST_CATEGORY,
        )
        response = client.post(UPLOAD_URL, data=data, headers=CSRF_HEADERS)

    assert response.status_code == 200
    assert "Filen sparades." in response.get_data(as_text=True)
    assert len(_rows(empty_db, functions.users_table)) == 1
    assert _rows(empty_db, functions.pending_users_table) == []
    (row,) = _rows(empty_db, functions.user_pdfs_table)
    _assert_saved_pdf(row, "19900101-1234", "doc.pdf", pdf_bytes, FIRST_CATEGORY)


def test_admin_upload_rejects_existing_email_for_a_different_identity(empty_db):
    owner_id = _insert_existing_user(empty_db)
    with _admin_client() as client:
        data = _upload_data(
            client,
            [("doc.pdf", b"%PDF-1.4 test", SECOND_CATEGORY)],
            owner_kind="new",
            new_account={
                "email": "exist@example.com",
                "username": "Existing",
                "personnummer": "20000101-9999",
            },
        )
        response = client.post(UPLOAD_URL, data=data, headers=CSRF_HEADERS)

    assert response.status_code == 200
    assert "Personnumret eller e-postadressen finns redan." in response.get_data(as_text=True)
    (existing,) = _rows(empty_db, functions.users_table)
    assert existing.id == owner_id
    assert existing.personnummer == functions.hash_value("9001011234")
    assert _rows(empty_db, functions.pending_users_table) == []
    assert _rows(empty_db, functions.user_pdfs_table) == []


def test_admin_upload_rejects_duplicate_and_saves_other_file(user_db):
    (owner,) = _rows(user_db, functions.users_table)
    filename = "Befintligt intyg.pdf"
    original = b"%PDF-1.4 original"
    accepted = b"%PDF-1.4 new"
    pdf_id = functions.store_pdf_blob(owner.personnummer, filename, original, [FIRST_CATEGORY])

    with _admin_client() as client:
        data = _upload_data(
            client,
            [("annat.pdf", accepted, ""), (filename, b"%PDF-1.4 duplicate", "")],
            owner_kind="active",
            owner_id=owner.id,
            common_category=FIRST_CATEGORY,
        )
        response = client.post(UPLOAD_URL, data=data, headers=CSRF_HEADERS)

    assert response.status_code == 200
    page = response.get_data(as_text=True)
    assert "Filen sparades." in page
    assert "Det finns redan ett intyg med det här filnamnet." in page
    assert functions.count_user_pdfs(owner.personnummer) == 2
    assert functions.get_pdf_content(owner.personnummer, pdf_id) == (filename, original)
    rows = {row.filename: row for row in _rows(user_db, functions.user_pdfs_table)}
    assert set(rows) == {filename, "annat.pdf"}
    _assert_saved_pdf(rows["annat.pdf"], "19900101-1234", "annat.pdf", accepted, FIRST_CATEGORY)


def test_admin_upload_pending_user(empty_db):
    personnummer = "19900101-1234"
    assert functions.admin_create_user("pending@example.com", "Pending", personnummer)
    (pending,) = _rows(empty_db, functions.pending_users_table)
    pdf_bytes = b"%PDF-1.4 pending"

    with _admin_client() as client:
        data = _upload_data(
            client,
            [("doc.pdf", pdf_bytes, FIRST_CATEGORY)],
            owner_kind="pending",
            owner_id=pending.id,
        )
        response = client.post(UPLOAD_URL, data=data, headers=CSRF_HEADERS)

    assert response.status_code == 200
    page = response.get_data(as_text=True)
    assert "Väntar på aktivering" in page
    assert "Filen sparades." in page
    assert _rows(empty_db, functions.users_table) == []
    assert _rows(empty_db, functions.pending_users_table) == [pending]
    (row,) = _rows(empty_db, functions.user_pdfs_table)
    _assert_saved_pdf(row, personnummer, "doc.pdf", pdf_bytes, FIRST_CATEGORY)


def test_admin_upload_multiple_pdfs_with_individual_categories(empty_db):
    personnummer = "19991231-0000"
    assert functions.admin_create_user("multi@example.com", "Multi", personnummer)
    (pending,) = _rows(empty_db, functions.pending_users_table)
    files = [
        ("first.pdf", b"%PDF-1.4 first", FIRST_CATEGORY),
        ("second.pdf", b"%PDF-1.4 second", SECOND_CATEGORY),
    ]

    with _admin_client() as client:
        data = _upload_data(client, files, owner_kind="pending", owner_id=pending.id)
        response = client.post(UPLOAD_URL, data=data, headers=CSRF_HEADERS)

    assert response.status_code == 200
    assert response.get_data(as_text=True).count("Filen sparades.") == 2
    rows = {row.filename: row for row in _rows(empty_db, functions.user_pdfs_table)}
    assert set(rows) == {"first.pdf", "second.pdf"}
    for filename, content, category in files:
        _assert_saved_pdf(rows[filename], personnummer, filename, content, category)


def test_admin_upload_requires_category(empty_db):
    with _admin_client() as client:
        data = _upload_data(
            client,
            [("doc.pdf", b"%PDF-1.4 test", "")],
            owner_kind="new",
            new_account={
                "email": "new@example.com",
                "username": "Ny",
                "personnummer": "19900101-5678",
            },
        )
        response = client.post(UPLOAD_URL, data=data, headers=CSRF_HEADERS)

    assert response.status_code == 200
    assert "Välj en kurskategori." in response.get_data(as_text=True)
    assert _rows(empty_db, functions.pending_users_table) == []
    assert _rows(empty_db, functions.user_pdfs_table) == []


def test_admin_upload_rejects_request_over_global_limit(empty_db, monkeypatch):
    owner_id = _insert_existing_user(empty_db)
    with _admin_client() as client:
        data = _upload_data(
            client,
            [("doc.pdf", b"%PDF-1.4 test", FIRST_CATEGORY)],
            owner_kind="active",
            owner_id=owner_id,
        )
        monkeypatch.setitem(app.app.config, "MAX_CONTENT_LENGTH", 1)
        response = client.post(UPLOAD_URL, data=data, headers=CSRF_HEADERS)

    assert response.status_code == 413
    assert response.get_json() == {
        "status": "error",
        "message": app.UPLOAD_TOO_LARGE_MESSAGE,
    }
    assert _rows(empty_db, functions.user_pdfs_table) == []
