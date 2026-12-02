# Copyright (c) Liam Suorsa and Mika Suorsa
from conftest import bind_test_admin_session
from concurrent.futures import ThreadPoolExecutor
import io
from threading import Barrier
from uuid import uuid4

import pytest
from sqlalchemy import event

import app
import functions
import internal_api
from course_categories import COURSE_CATEGORIES
from functions import admin_certificate_uploads
from functions.database import certificate_imports_table
from functions.private_accounts import find_or_register_private_account
from functions.security import CSRF_SESSION_KEY
from werkzeug.datastructures import MultiDict


def _admin_client():
    client = app.app.test_client()
    client.environ_base["HTTP_X_CSRF_TOKEN"] = "test-certificate-upload-csrf-token"
    with client.session_transaction() as sess:
        bind_test_admin_session(sess)
        sess[CSRF_SESSION_KEY] = "test-certificate-upload-csrf-token"
    return client


def test_request_entity_too_large_treats_admin_prefix_as_json():
    with app.app.test_request_context("/admin/api/ansokningar/1/godkann", method="POST"):
        response, status_code = app.request_entity_too_large(None)

    assert status_code == 413
    assert response.get_json() == {
        "status": "error",
        "message": app.UPLOAD_TOO_LARGE_MESSAGE,
    }


def test_admin_upload_existing_user_only_saves_pdf(empty_db):
    engine = empty_db
    with engine.begin() as conn:
        conn.execute(
            functions.users_table.insert().values(
                username="Existing",
                email=functions.hash_value("exist@example.com"),
                password=functions.hash_password("secret"),
                personnummer=functions.hash_value("9001011234"),
            )
        )

    pdf_bytes = b"%PDF-1.4 test"
    data = {
        "email": "exist@example.com",
        "username": "Existing",
        "personnummer": "19900101-1234",
        "pdf": (io.BytesIO(pdf_bytes), "doc.pdf"),
        # FIX: only slug, not tuple
        "categories": COURSE_CATEGORIES[0][0],
    }

    with _admin_client() as client:
        response = client.post("/admin", data=data, content_type="multipart/form-data")
    assert response.status_code == 200
    assert response.get_json()["status"] == "success"

    pnr_hash = functions.hash_value("9001011234")
    with engine.connect() as conn:
        rows = list(
            conn.execute(
                functions.user_pdfs_table.select().where(
                    functions.user_pdfs_table.c.personnummer == pnr_hash
                )
            )
        )
    assert len(rows) == 1
    assert rows[0].categories == COURSE_CATEGORIES[0][0]
    filename, decrypted = functions.get_pdf_content(pnr_hash, rows[0].id)
    assert filename == rows[0].filename
    assert decrypted == pdf_bytes


@pytest.mark.parametrize("pending", [False, True])
@pytest.mark.parametrize("conflicting_field", ["personnummer", "email"])
def test_admin_upload_rejects_mismatched_account(empty_db, pending, conflicting_field):
    engine = empty_db
    table = functions.pending_users_table if pending else functions.users_table
    original = {
        "username": "Existing",
        "email": functions.hash_value("exist@example.com"),
        "personnummer": functions.hash_value("9001011234"),
    }
    if not pending:
        original["password"] = functions.hash_password("secret")
    with engine.begin() as conn:
        conn.execute(table.insert().values(**original))

    pdf_bytes = b"%PDF-1.4 test"
    data = {
        "email": "exist@example.com",
        "username": "Existing",
        "personnummer": "19900101-1234",
        "pdf": (io.BytesIO(pdf_bytes), "doc.pdf"),
        "categories": COURSE_CATEGORIES[1][0],
    }
    data[conflicting_field] = {
        "email": "other@example.com", "personnummer": "20000101-9999"
    }[conflicting_field]

    with _admin_client() as client:
        response = client.post("/admin", data=data, content_type="multipart/form-data")
    # En redan upptagen e-postadress får inte skapa ett intyg för en annan identitet.
    assert response.status_code == 409
    assert response.get_json()["status"] == "error"

    with engine.connect() as conn:
        assert conn.execute(functions.user_pdfs_table.select()).first() is None
        assert conn.execute(functions.admin_audit_log_table.select()).first() is None
        assert len(conn.execute(table.select()).all()) == 1


def test_admin_upload_with_duplicate_filename_saves_no_files(user_db):
    personnummer_hash = functions.hash_value("9001011234")
    filename = "Befintligt intyg.pdf"
    pdf_content = b"%PDF-1.4 original"
    category = COURSE_CATEGORIES[0][0]
    pdf_id = functions.store_pdf_blob(personnummer_hash, filename, pdf_content, [category])
    data = MultiDict(
        [
            ("email", "test@example.com"),
            ("username", "Test"),
            ("personnummer", "19900101-1234"),
            ("pdf", (io.BytesIO(b"%PDF-1.4 new"), "annat.pdf")),
            ("pdf", (io.BytesIO(b"%PDF-1.4 duplicate"), filename)),
            ("categories", category),
            ("categories", category),
        ]
    )

    with _admin_client() as client:
        response = client.post("/admin", data=data)

    assert response.status_code == 409
    assert response.get_json() == {
        "status": "error",
        "message": "Det finns redan ett intyg med det här filnamnet.",
    }
    assert functions.count_user_pdfs(personnummer_hash) == 1
    assert functions.get_pdf_content(personnummer_hash, pdf_id) == (filename, pdf_content)


def test_admin_upload_pending_user(empty_db):
    engine = empty_db
    email = "pending@example.com"
    username = "Pending"
    personnummer = "19900101-1234"

    assert functions.admin_create_user(email, username, personnummer)

    pdf_bytes = b"%PDF-1.4 pending"
    data = {
        "email": email,
        "username": username,
        "personnummer": personnummer,
        "pdf": (io.BytesIO(pdf_bytes), "doc.pdf"),
        "categories": COURSE_CATEGORIES[0][0],
    }

    with _admin_client() as client:
        response = client.post("/admin", data=data, content_type="multipart/form-data")

    assert response.status_code == 200
    payload = response.get_json()
    assert payload["status"] == "success"
    assert (
        payload["message"]
        == "Standardkontot väntar redan på aktivering. PDF:er uppladdade."
    )

    pnr_hash = functions.hash_value(functions.normalize_personnummer(personnummer))
    with engine.connect() as conn:
        rows = list(
            conn.execute(
                functions.user_pdfs_table.select().where(
                    functions.user_pdfs_table.c.personnummer == pnr_hash
                )
            )
        )
    assert len(rows) == 1
    assert rows[0].categories == COURSE_CATEGORIES[0][0]
    filename, decrypted = functions.get_pdf_content(pnr_hash, rows[0].id)
    assert filename == rows[0].filename
    assert decrypted == pdf_bytes


def test_admin_upload_multiple_pdfs_with_individual_categories(empty_db):
    engine = empty_db
    email = "multi@example.com"
    username = "Multi"
    personnummer = "19991231-0000"

    assert functions.admin_create_user(email, username, personnummer)

    pdf_first = b"%PDF-1.4 first"
    pdf_second = b"%PDF-1.4 second"

    data = MultiDict(
        (
            ("email", email),
            ("username", username),
            ("personnummer", personnummer),
        )
    )
    data.add("pdf", (io.BytesIO(pdf_first), "first.pdf"))
    data.add("pdf", (io.BytesIO(pdf_second), "second.pdf"))
    data.add("categories", COURSE_CATEGORIES[0][0])
    data.add("categories", COURSE_CATEGORIES[1][0])

    with _admin_client() as client:
        response = client.post("/admin", data=data, content_type="multipart/form-data")

    assert response.status_code == 200
    payload = response.get_json()
    assert payload["status"] == "success"

    personnummer_hash = functions.hash_value(
        functions.normalize_personnummer(personnummer)
    )
    with engine.connect() as conn:
        rows = list(
            conn.execute(
                functions.user_pdfs_table.select().where(
                    functions.user_pdfs_table.c.personnummer == personnummer_hash
                )
            )
        )

    assert len(rows) == 2
    decrypted_by_category = {}
    for row in rows:
        filename, decrypted = functions.get_pdf_content(personnummer_hash, row.id)
        assert filename == row.filename
        decrypted_by_category[row.categories] = decrypted

    assert decrypted_by_category == {
        COURSE_CATEGORIES[0][0]: pdf_first,
        COURSE_CATEGORIES[1][0]: pdf_second,
    }


def test_admin_upload_requires_category(empty_db):
    pdf_bytes = b"%PDF-1.4 test"
    data = {
        "email": "new@example.com",
        "username": "Ny",
        "personnummer": "19900101-5678",
        "pdf": (io.BytesIO(pdf_bytes), "doc.pdf"),
    }

    with _admin_client() as client:
        response = client.post("/admin", data=data, content_type="multipart/form-data")

    assert response.status_code == 400
    payload = response.get_json()
    assert payload["status"] == "error"
    assert payload["message"] == "Välj kategori för varje PDF."


def test_admin_upload_rejects_request_over_global_limit(empty_db, monkeypatch):
    monkeypatch.setitem(app.app.config, "MAX_CONTENT_LENGTH", 1)
    pdf_bytes = b"%PDF-1.4 test"
    data = {
        "email": "new@example.com",
        "username": "Ny",
        "personnummer": "19900101-5678",
        "pdf": (io.BytesIO(pdf_bytes), "doc.pdf"),
        "categories": COURSE_CATEGORIES[0][0],
    }

    with _admin_client() as client:
        response = client.post("/admin", data=data, content_type="multipart/form-data")

    assert response.status_code == 413
    payload = response.get_json()
    assert payload["status"] == "error"
    assert payload["message"] == "Uppladdningen är för stor. Max 50 MB tillåts."


def _new_upload(second_pdf=b"%PDF-1.4 second"):
    category = COURSE_CATEGORIES[0][0]
    return MultiDict(
        [
            ("username", "Test för intygsuppladdning"),
            ("email", "new@example.invalid"),
            ("personnummer", "19900101-0001"),
            ("pdf", (io.BytesIO(b"%PDF-1.4 first"), "first.pdf")),
            ("categories", category),
            ("pdf", (io.BytesIO(second_pdf), "second.pdf")),
            ("categories", category),
        ]
    )


def _assert_nothing_was_saved(engine):
    with engine.connect() as conn:
        for table in (
            functions.pending_users_table,
            functions.user_pdfs_table,
            functions.admin_audit_log_table,
        ):
            assert conn.execute(table.select()).first() is None


def test_admin_upload_validates_entire_batch_before_registration(empty_db):
    with _admin_client() as client:
        response = client.post("/admin", data=_new_upload(b"wrong file format"))

    assert response.status_code == 400
    _assert_nothing_was_saved(empty_db)


@pytest.mark.parametrize("operation", ["user_pdfs", "admin_audit_log"])
def test_admin_upload_rolls_back_batch_and_account_on_second_write_failure(
    empty_db, operation
):
    calls = 0

    def fail_second_insert(_conn, _cursor, statement, _params, _context, _executemany):
        nonlocal calls
        if statement.startswith(f"INSERT INTO {operation} "):
            calls += 1
            if calls == 2:
                raise RuntimeError("Synthetic database failure")

    event.listen(empty_db, "before_cursor_execute", fail_second_insert)
    try:
        with _admin_client() as client:
            response = client.post("/admin", data=_new_upload())
    finally:
        event.remove(empty_db, "before_cursor_execute", fail_second_insert)

    assert calls == 2
    assert response.status_code == 500
    _assert_nothing_was_saved(empty_db)


def test_admin_upload_reports_saved_batch_when_activation_email_fails(empty_db, monkeypatch):
    def fail_smtp(address, link):
        assert address == "new@example.invalid"
        assert link.startswith("http://localhost/create_user/")
        raise RuntimeError("Synthetic SMTP failure")

    monkeypatch.setattr(app.email_service, "send_creation_email", fail_smtp)

    with _admin_client() as client:
        response = client.post("/admin", data=_new_upload())

    assert response.status_code == 200
    payload = response.get_json()
    assert payload["status"] == "success"
    assert "kunde inte skickas" in payload["email_warning"]
    assert "link" not in payload
    with empty_db.connect() as conn:
        for table, count in (
            (functions.pending_users_table, 1),
            (functions.user_pdfs_table, 2),
            (functions.admin_audit_log_table, 2),
        ):
            assert len(conn.execute(table.select()).all()) == count


@pytest.mark.parametrize("match", [True, False])
def test_admin_and_internal_import_serialize_email_conflict_postgres(
    postgres_admin_db, monkeypatch, match
):
    barrier = Barrier(2, timeout=10)

    def race_account_registration(conn, identity, email, name):
        barrier.wait()
        return find_or_register_private_account(conn, identity, email, name)

    monkeypatch.setattr(
        admin_certificate_uploads, "find_or_register_private_account", race_account_registration
    )
    monkeypatch.setattr(internal_api, "find_or_register_private_account", race_account_registration)
    monkeypatch.setattr(app.email_service, "send_creation_email", lambda *_args: None)
    api_key = uuid4().hex
    api = internal_api.create_app(api_key=api_key)

    def admin_upload():
        with _admin_client() as client:
            return client.post("/admin", data=_new_upload())

    def api_upload():
        with api.test_client() as client:
            return client.post(
                "/internt/v1/intyg",
                headers={"Authorization": f"Bearer {api_key}", "Idempotency-Key": str(uuid4())},
                data={
                    "personnummer": "19900101-0001" if match else "19800101-0002",
                    "epost": "new@example.invalid",
                    "namn": "Intern testimport",
                    "kategori": COURSE_CATEGORIES[0][0],
                    "intyg": (io.BytesIO(b"%PDF-1.4 import"), "import.pdf"),
                },
            )

    with ThreadPoolExecutor(max_workers=2) as workers:
        admin_request = workers.submit(admin_upload)
        api_request = workers.submit(api_upload)
        admin_response = admin_request.result(timeout=20)
        api_response = api_request.result(timeout=20)

    statuses = admin_response.status_code, api_response.status_code
    if match:
        assert statuses == (200, 201)
    else:
        assert statuses in {(200, 409), (409, 201)}

    with postgres_admin_db.connect() as conn:
        account = conn.execute(functions.pending_users_table.select()).one()
        pdfs = conn.execute(functions.user_pdfs_table.select()).all()
        imports = conn.execute(certificate_imports_table.select()).all()
    assert len(pdfs) == 2 * (statuses[0] == 200) + (statuses[1] == 201)
    assert {pdf.personnummer for pdf in pdfs} == {account.personnummer}
    assert len(imports) == (statuses[1] == 201)
    if imports:
        assert imports[0].pdf_id in {pdf.id for pdf in pdfs}



