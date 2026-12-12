# Copyright (c) Liam Suorsa and Mika Suorsa
import io
import logging
import os
import re
from secrets import token_urlsafe
import sys

import pytest
import werkzeug

if not hasattr(werkzeug, "__version__"):
    werkzeug.__version__ = "3.0.0"

project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if project_root not in sys.path:
    sys.path.insert(0, project_root)

import app  # noqa: E402
import functions  # noqa: E402
from app import save_pdf_for_user  # noqa: E402
from course_categories import COURSE_CATEGORIES  # noqa: E402
from werkzeug.datastructures import FileStorage  # noqa: E402


def _file_storage(data: bytes, filename: str) -> FileStorage:
    return FileStorage(stream=io.BytesIO(data), filename=filename, content_type="application/pdf")


from admin_test_helpers import sign_in_admin


def _admin_client():
    client = app.app.test_client()
    sign_in_admin(client, "testadmin", csrf_token="test-token")
    return client


@pytest.mark.usefixtures("empty_db")
def test_save_pdf_logging_masks_personnummer(caplog):
    pdf = _file_storage(b"%PDF-1.4 masked", "199001011234_certificate.pdf")
    category = COURSE_CATEGORIES[0][0]
    normalized = functions.normalize_personnummer("19900101-1234")
    hashed = functions.hash_value(normalized)

    caplog.set_level(logging.DEBUG, logger="functions")
    with caplog.at_level(logging.DEBUG, logger="app"):
        save_pdf_for_user("19900101-1234", pdf, [category])

    log_text = caplog.text
    assert "19900101-1234" not in log_text
    assert normalized not in log_text
    assert hashed not in log_text


def test_login_logging_masks_personnummer(user_db, caplog):
    client = app.app.test_client()
    normalized = functions.normalize_personnummer("9001011234")
    hashed = functions.hash_value(normalized)
    with client.session_transaction() as sess:
        sess["csrf_token"] = "test-token"

    caplog.set_level(logging.DEBUG, logger="functions")
    with caplog.at_level(logging.DEBUG, logger="app"):
        response = client.post(
            "/login",
            data={
                "personnummer": "9001011234",
                "password": "secret",
                "csrf_token": "test-token",
            },
            follow_redirects=False,
        )

    assert response.status_code == 302
    log_text = caplog.text
    assert "9001011234" not in log_text
    assert normalized not in log_text
    assert hashed not in log_text


def test_admin_upload_logging_masks_sensitive_data(empty_db, caplog):
    personnummer = "19900101-1234"
    email = "new.user@example.com"
    normalized_pnr = functions.normalize_personnummer(personnummer)
    hashed_pnr = functions.hash_value(normalized_pnr)
    normalized_email = functions.normalize_email(email)
    hashed_email = functions.hash_value(normalized_email)

    with empty_db.begin() as conn:
        owner_id = conn.execute(
            functions.users_table.insert().values(
                username="Ny Användare",
                email=hashed_email,
                password=functions.hash_password("hemligt"),
                personnummer=hashed_pnr,
            )
        ).inserted_primary_key[0]

    caplog.set_level(logging.DEBUG, logger="functions")
    with caplog.at_level(logging.DEBUG, logger="app"):
        with _admin_client() as client:
            lookup = client.post("/admin/konton/personnummer", data={
                "personnummer": personnummer, "csrf_token": "test-token",
            })
            assert lookup.status_code == 410
            upload = "/admin/intyg/ladda-upp"
            owner = {"owner_kind": "active", "owner_id": owner_id}
            page = client.get(upload, query_string=owner)
            assert page.status_code == 200
            token = re.search(r'name="upload_token" value="([^"]+)"', page.get_data(as_text=True))
            assert token is not None
            response = client.post(upload, data={
                **owner,
                "csrf_token": "test-token", "upload_token": token.group(1),
                "common_category": COURSE_CATEGORIES[0][0], "row": "0",
                "file_0": (io.BytesIO(b"%PDF-1.4 admin"), "upload.pdf"),
            })

    assert response.status_code == 200
    with empty_db.connect() as conn:
        uploads = conn.execute(functions.user_pdfs_table.select()).all()
    assert len(uploads) == 1
    log_text = caplog.text
    assert personnummer not in log_text
    assert normalized_pnr not in log_text
    assert hashed_pnr not in log_text
    assert email not in log_text
    assert normalized_email not in log_text
    assert hashed_email not in log_text


@pytest.mark.parametrize(
    "link_template",
    [
        "/create_user/{token}", "/foretagskonto/skapa/{token}",
        "/create_user/personreferens?activation_token={token}",
        "/aktivera-privatkonto?token={token}", "/aterstall-losenord/{token}",
        "/foretagskonto/aterstall-losenord/{token}",
        "/foretagskonto/skapa/{token}/saknas",
    ],
)
def test_account_link_value_omitted_from_access_and_error_logs(
    empty_db, caplog, monkeypatch, link_template,
):
    monkeypatch.setattr(app, "_is_pytest_running", lambda: False)
    monkeypatch.setattr(app.logger, "propagate", True)
    caplog.set_level(logging.DEBUG, logger="app")
    token = token_urlsafe(24)
    response = app.app.test_client().get(link_template.format(token=token))

    assert response.status_code in {200, 404}
    assert response.headers["Cache-Control"] == "no-store"
    assert response.headers["Referrer-Policy"] == "no-referrer"
    assert token not in caplog.text


@pytest.mark.parametrize("link_template", [
    "/aterstall-losenord/{token}", "/create_user/personreferens?activation_token={token}",
])
def test_account_link_is_omitted_from_referrer_logs(empty_db, caplog, monkeypatch, link_template):
    monkeypatch.setattr(app, "_is_pytest_running", lambda: False)
    monkeypatch.setattr(app.logger, "propagate", True)
    caplog.set_level(logging.DEBUG, logger="app")
    token = token_urlsafe(24)
    response = app.app.test_client().get("/", headers={
        "Referer": "https://example.test" + link_template.format(token=token),
    })
    assert response.status_code == 200
    assert "Begäran headers" in caplog.text
    assert "'Referer': '***'" in caplog.text
    assert token not in caplog.text


@pytest.mark.parametrize("link_template", [
    "/aterstall-losenord/{token}", "/create_user/personreferens?activation_token={token}",
])
def test_direct_server_access_log_omits_account_link(monkeypatch, link_template):
    messages = []
    handler = object.__new__(app.AccessLogRequestHandler)
    token = token_urlsafe(24)
    handler.command = "GET"
    handler.request_version = "HTTP/1.1"
    handler.path = link_template.format(token=token)
    handler.requestline = f"GET {handler.path} HTTP/1.1"
    monkeypatch.setattr(handler, "log", lambda _level, fmt, *values: messages.append(fmt % values))

    handler.log_request(200, 125)

    assert messages == ['"GET HTTP/1.1" 200 125']
