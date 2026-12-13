from concurrent.futures import ThreadPoolExecutor
from datetime import date
from io import BytesIO
from threading import Barrier
from unittest.mock import Mock
from urllib.parse import urlsplit

import pytest
from flask import Response
from PIL import Image
from sqlalchemy import select
from werkzeug.datastructures import MultiDict

from admin_test_helpers import PDF_CONTENT, FormInputs, sign_in_admin
from app import app
from course_categories import COURSE_CATEGORIES
from functions import admin_certificate_writes, outbound_mail
from functions.admin_workspace import certificates
from functions.database import (
    admin_audit_log_table,
    pending_users_table,
    user_pdfs_table,
    users_table,
)
from functions.emails import service as email_service
from functions.hashing import hash_value
from functions.pdf import service as pdf
from services import admin_work_people as people
from services.pdf_scanner import ScanVerdict


CREATE_URL = "/admin/konton/nytt"
EMAIL = "testkonto@example.com"
PERSONNUMMER = "19900101-1239"
COMMON_CATEGORY, OTHER_CATEGORY = (slug for slug, _ in COURSE_CATEGORIES[:2])
PDF = (PDF_CONTENT, "kurs.pdf")


@pytest.fixture
def admin_client(empty_db):
    client = app.test_client()
    sign_in_admin(client)
    return client


@pytest.fixture
def outbox(monkeypatch):
    send = Mock(return_value=True)
    monkeypatch.setattr(email_service, "send_email", send)
    # Driftlarm från avsiktligt framkallade databasfel hör inte till kontots mejl.
    monkeypatch.setattr("functions.notifications.critical_events.send_unified_notification", Mock())
    monkeypatch.setenv("DISABLE_EMAILS", "false")
    monkeypatch.setenv("BASE_URL", "http://localhost")
    return send


def _create(client, files=(), **fields):
    page = client.get(CREATE_URL)
    assert page.status_code == 200
    data = MultiDict(
        {
            "csrf_token": FormInputs(page).values["csrf_token"],
            "name": "Testperson",
            "email": EMAIL.upper(),
            "personnummer": PERSONNUMMER,
        }
    )
    for key, value in fields.items():
        data[key] = value
    if files:
        data["common_category"] = COMMON_CATEGORY
    for index, (content, name) in enumerate(files):
        data.add("row", str(index))
        data.add(f"file_{index}", (BytesIO(content), name))
    return client.post(CREATE_URL, data=data, headers={"Accept": "application/json"})


def _image(format_name):
    output = BytesIO()
    with Image.new("RGB", (8, 6), color="white") as image:
        image.save(output, format=format_name)
    return output.getvalue()


def _saved(engine):
    with engine.connect() as conn:
        pending = conn.execute(select(pending_users_table)).one()
        job = conn.execute(select(outbound_mail.mail_deliveries_table)).one()
        files = conn.execute(select(user_pdfs_table).order_by(user_pdfs_table.c.id)).all()
    assert pending.email == EMAIL
    assert pending.personnummer == hash_value("9001011239")
    assert job.kind == "private_activation"
    assert job.account_id == job.object_id == pending.id
    assert all(row.personnummer == pending.personnummer for row in files)
    return job, files


def _first_login(html):
    links = FormInputs(Response(html)).links
    (link,) = {link for link in links if "activation_token=" in link}
    client = app.test_client()
    assert client.get(link).status_code == 200
    password = "Endast för test 123"
    activated = client.post(link, data={"password": password, "confirm": password})
    assert activated.location == "/login"
    login = client.get(activated.location)
    result = client.post(
        "/login",
        data={
            "csrf_token": FormInputs(login).values["csrf_token"],
            "personnummer": PERSONNUMMER,
            "password": password,
        },
    )
    assert result.location == "/dashboard"
    dashboard = client.get(result.location)
    assert dashboard.status_code == 200
    return client, dashboard.get_data(as_text=True)


@pytest.mark.parametrize("count", [0, 1, 3])
def test_activation_opens_all_preloaded_certificates(
    empty_db, admin_client, outbox, monkeypatch, count,
):
    monkeypatch.setattr(admin_certificate_writes, "stockholm_today", lambda: date(2031, 1, 31))
    files = [PDF] if count else []
    fields = {}
    if count:
        fields.update(
            common_note="Gemensam anteckning",
            common_expiry_mode="date",
            common_expires_on="2031-12-01",
        )
    if count == 3:
        files.extend([(_image("PNG"), "bild.png"), (_image("JPEG"), "foto.jpg")])
        fields.update(
            category_1=OTHER_CATEGORY,
            note_override_1="1",
            note_1="Egen anteckning",
            expiry_override_1="1",
            expiry_mode_1="duration",
            expiry_years_1="1",
            expiry_months_1="1",
            note_override_2="1",
            note_2="",
            expiry_override_2="1",
            expiry_mode_2="none",
        )

    # En annan anslutning ska se hela registreringen redan när mejlet skickas.
    observed = []

    def inspect_commit(*_args):
        job, saved = _saved(empty_db)
        with empty_db.connect() as conn:
            log = admin_audit_log_table.c
            actor = conn.scalar(select(log.admin_id).where(log.object_type == "person"))
        observed.append((job.state, len(saved), actor))
        return True

    outbox.side_effect = inspect_commit
    result = _create(admin_client, files, **fields)
    assert result.status_code == 200
    with admin_client.session_transaction() as session:
        assert observed == [("running", count, session["admin_id"])]
    assert f"{count} intyg" in result.json["success"]
    assert "E-posttjänsten accepterade meddelandet" in result.json["success"]
    job, saved = _saved(empty_db)
    assert (job.state, job.attempts) == ("accepted", 1)
    expected = [
        ("kurs.pdf", COMMON_CATEGORY, "Gemensam anteckning", date(2031, 12, 1)),
        ("bild.pdf", OTHER_CATEGORY, "Egen anteckning", date(2032, 2, 29)),
        ("foto.pdf", COMMON_CATEGORY, "", None),
    ]
    assert [
        (row.filename, row.categories, row.note, row.expires_on) for row in saved
    ] == expected[:count]
    outbox.assert_called_once()
    recipient, subject, html = outbox.call_args.args
    assert (recipient, subject) == (EMAIL, "Skapa ditt konto")
    client, dashboard = _first_login(html)
    assert dashboard.count("data-pdf-item") == count
    for row in saved:
        assert f'data-pdf-filename="{row.filename}"' in dashboard
        download = client.get(f"/my_pdfs/{row.id}")
        assert download.status_code == 200
        assert download.data == row.content
        assert download.data.startswith(b"%PDF-")
    outbox.assert_called_once()


def test_image_conversion_keeps_both_certificates_with_same_name(empty_db, admin_client, outbox):
    result = _create(
        admin_client,
        [PDF, (_image("PNG"), "kurs.png")],
        note_override_1="1",
        note_1="Fotograferat intyg",
    )
    assert result.status_code == 200
    _, (original, converted) = _saved(empty_db)
    assert (original.filename, original.content) == ("kurs.pdf", PDF_CONTENT)
    assert converted.filename != original.filename
    assert converted.filename.endswith(".pdf")
    assert converted.content.startswith(b"%PDF-") and converted.content != PDF_CONTENT
    assert converted.note == "Fotograferat intyg"
    outbox.assert_called_once()


@pytest.mark.parametrize("state", ["failed", "disabled"])
def test_mail_problem_can_be_retried_without_recreating_account(
    empty_db, admin_client, outbox, monkeypatch, state,
):
    if state == "disabled":
        monkeypatch.setenv("DISABLE_EMAILS", "true")
    else:
        outbox.side_effect = email_service.EmailDeliveryError("smtp_anslutningsfel", "Testfel")
    result = _create(admin_client, [PDF])
    assert result.status_code == 200
    assert "1 intyg" in result.json["success"]
    expected = "misslyckades" if state == "failed" else "avstängda"
    assert expected in result.json["success"]
    job, saved = _saved(empty_db)
    assert job.state == state
    assert len(saved) == 1
    assert urlsplit(result.json["mail_url"]).path == "/admin/utskick"
    history = admin_client.get(result.json["mail_url"])
    assert outbound_mail.STATUS_LABELS[state] in history.get_data(as_text=True)
    selection = FormInputs(history).values
    assert selection["selected"] == str(job.id)

    monkeypatch.setenv("DISABLE_EMAILS", "false")
    outbox.side_effect = None
    preview = admin_client.post("/admin/utskick/forhandsgranska", data=selection)
    assert preview.status_code == 200
    retry = admin_client.post("/admin/utskick/aterforsok", data=FormInputs(preview).values)
    assert retry.status_code == 200
    retried, after = _saved(empty_db)
    assert (retried.id, retried.state, retried.attempts) == (job.id, "accepted", 2)
    assert after == saved
    assert outbox.call_count == (2 if state == "failed" else 1)


@pytest.mark.parametrize("table", [users_table, pending_users_table], ids=["active", "pending"])
@pytest.mark.parametrize("duplicate", ["personnummer", "email", "legacy_email"])
def test_existing_identity_or_email_blocks_creation(
    empty_db, admin_client, outbox, table, duplicate,
):
    email = {
        "email": EMAIL.title(),
        "legacy_email": hash_value(EMAIL),
    }.get(duplicate, "annan@example.com")
    identity = "9001011239" if duplicate == "personnummer" else "9202029876"
    values = {"username": "Befintligt konto", "email": email, "personnummer": hash_value(identity)}
    if table is users_table:
        values["password"] = "testhash"
    with empty_db.begin() as conn:
        conn.execute(table.insert().values(**values))

    result = _create(admin_client, [PDF])
    assert result.status_code == 409
    assert result.json["errors"]["personnummer" if duplicate == "personnummer" else "email"]
    outbox.assert_not_called()
    with empty_db.connect() as conn:
        assert conn.scalars(select(pending_users_table.c.email)).all() == (
            [email] if table is pending_users_table else []
        )
        assert conn.scalar(select(user_pdfs_table.c.id)) is None
        assert conn.scalar(select(outbound_mail.mail_deliveries_table.c.id)) is None


@pytest.mark.parametrize("database", ["empty_db", "admin_postgres"])
def test_concurrent_double_click_saves_and_sends_only_once(database, request, outbox, monkeypatch):
    engine = request.getfixturevalue(database)
    admin_client = app.test_client()
    sign_in_admin(admin_client)
    second_client = app.test_client()
    sign_in_admin(second_client)
    barrier = Barrier(2, timeout=10)

    def scan(_content, _logger=None):
        barrier.wait()
        return ScanVerdict("ALLOW", [])

    monkeypatch.setattr("functions.pdf.service.scan_pdf_bytes", scan)
    with ThreadPoolExecutor(max_workers=2) as workers:
        clients = (admin_client, second_client)
        requests = [workers.submit(_create, client, [PDF]) for client in clients]
        statuses = sorted(request.result(timeout=20).status_code for request in requests)
    assert statuses == [200, 409]
    job, saved = _saved(engine)
    assert (job.state, job.attempts) == ("accepted", 1)
    assert len(saved) == 1
    outbox.assert_called_once()


def _assert_nothing_saved(engine, outbox):
    with engine.connect() as conn:
        for table in (
            pending_users_table, user_pdfs_table, admin_audit_log_table,
            outbound_mail.mail_deliveries_table,
        ):
            assert conn.scalar(select(table.c.id)) is None
    outbox.assert_not_called()


@pytest.mark.parametrize(
    "module, method, error, field, message",
    [
        (
            certificates, "upload_rows", certificates.InvalidUploadForm("Intern testdetalj"),
            "__all__", "Kontrollera filraderna och försök igen.",
        ),
        (
            people, "validate_standard_account", people.PeopleError("Intern testdetalj", field="email"),
            "email", "Ange en giltig e-postadress.",
        ),
        (
            people, "validate_standard_account", people.PeopleError("Fel", field="Intern testdetalj"),
            "__all__", "Kontrollera kontouppgifterna och försök igen.",
        ),
        (
            pdf, "prepare_pdf_blob",
            admin_certificate_writes.CertificateFieldError("expires_on", "Intern testdetalj"),
            "0", "Filen kunde inte laddas upp.",
        ),
    ],
)
def test_creation_returns_only_public_errors(
    empty_db, admin_client, outbox, monkeypatch, module, method, error, field, message,
):
    monkeypatch.setattr(module, method, Mock(side_effect=error))
    result = _create(admin_client, [PDF])
    assert result.status_code == 400
    assert "Intern testdetalj" not in result.get_data(as_text=True)
    assert result.json["row_errors" if field == "0" else "errors"] == {field: message}
    _assert_nothing_saved(empty_db, outbox)


def test_invalid_files_and_scanner_errors_are_reported_per_row(
    empty_db, admin_client, outbox, monkeypatch,
):
    blocked = b"%PDF-1.4 avvisad"

    def scan(content, _logger=None):
        if content == blocked:
            return ScanVerdict("REJECT", ["internt fynd"])
        return ScanVerdict("ALLOW", [])

    monkeypatch.setattr("functions.pdf.service.scan_pdf_bytes", scan)
    response = _create(admin_client, [
        PDF, (b"fel", "fel.pdf"), (blocked, "stopp.pdf"),
        (b"fel", "bild.png"), (b"text", "fil.txt"),
    ])
    assert response.status_code == 400
    errors = response.json["row_errors"]
    assert set(errors) == {"1", "2", "3", "4"}
    assert "giltig PDF" in errors["1"]
    assert "säkerhetsskannern" in errors["2"]
    assert "konverteras" in errors["3"]
    assert "PDF, PNG eller JPG" in errors["4"]
    assert "internt fynd" not in response.text
    _assert_nothing_saved(empty_db, outbox)


@pytest.mark.parametrize("fields", [
    {"category_1": "okänd"},
    {"note_1": "a" * 301, "note_override_1": "1"},
    {"expiry_mode_1": "date"},
    {"expiry_mode_1": "date", "expires_on_1": "2000-01-01"},
    {"expiry_mode_1": "duration", "expiry_months_1": "-1"},
    {"expiry_mode_1": "duration", "expiry_years_1": "101"},
    {"expiry_mode_1": "duration", "expiry_years_1": "0", "expiry_months_1": "0"},
    {"expiry_mode_1": "okänd"},
])
def test_invalid_row_settings_prevent_creation(empty_db, admin_client, outbox, fields):
    response = _create(admin_client, [PDF, PDF], **fields)
    assert response.status_code == 400
    assert set(response.json["row_errors"]) == {"1"}
    _assert_nothing_saved(empty_db, outbox)


@pytest.mark.parametrize("field,invalid", [
    ("name", " "), ("email", "fel@"), ("personnummer", "1234"),
])
def test_invalid_account_field(empty_db, admin_client, outbox, field, invalid):
    response = _create(admin_client, [PDF], **{field: invalid})
    assert response.status_code == 400
    assert field in response.json["errors"]
    _assert_nothing_saved(empty_db, outbox)


def test_requires_admin_and_form_token(empty_db, admin_client, outbox):
    assert app.test_client().get(CREATE_URL).location == "/login_admin"
    assert _create(admin_client, csrf_token="fel").status_code == 400
    _assert_nothing_saved(empty_db, outbox)


def test_account_rejects_excess_and_unmatched_files(empty_db, admin_client, outbox):
    assert _create(admin_client, [PDF] * 21).status_code == 400
    extra = {"file_7": (BytesIO(PDF_CONTENT), "utan-rad.pdf")}
    assert _create(admin_client, **extra).status_code == 400
    duplicate = (BytesIO(PDF_CONTENT), "extra.pdf")
    assert _create(admin_client, [PDF], file_0=duplicate).status_code == 400
    _assert_nothing_saved(empty_db, outbox)
    files = [(PDF_CONTENT, f"kurs-{index}.pdf") for index in range(20)]
    response = _create(admin_client, files, common_note="a" * 300)
    assert response.status_code == 200
    assert len(_saved(empty_db)[1]) == 20
    outbox.assert_called_once()


def test_combined_request_limit(empty_db, admin_client, outbox, monkeypatch):
    assert app.config["MAX_CONTENT_LENGTH"] == 50 * 1024 * 1024
    monkeypatch.setitem(app.config, "MAX_CONTENT_LENGTH", 16 * 1024)
    file = (PDF_CONTENT + b"a" * 9000, "del.pdf")
    assert _create(admin_client, [file, file]).status_code == 413
    _assert_nothing_saved(empty_db, outbox)


def test_audit_failure_rolls_back_account_files_and_mail(
    empty_db, admin_client, outbox, monkeypatch,
):
    inserted = []

    def fail_audit(*args, conn, **kwargs):
        for table in (pending_users_table, user_pdfs_table, outbound_mail.mail_deliveries_table):
            inserted.append(conn.scalar(select(table.c.id)))
        raise RuntimeError("internt databasfel")

    monkeypatch.setattr("services.admin_work_people.log_admin_action", fail_audit)
    response = _create(admin_client, [PDF])
    assert response.status_code == 500
    assert len(inserted) == 3 and all(inserted)
    assert "internt databasfel" not in response.text
    _assert_nothing_saved(empty_db, outbox)


def test_unexpected_error_during_dispatch_preserves_queued_mail(
    empty_db, admin_client, outbox, monkeypatch,
):
    monkeypatch.setattr(outbound_mail, "dispatch_mail", Mock(side_effect=RuntimeError))
    response = _create(admin_client, [PDF])
    assert response.status_code == 200
    assert "Utskick" in response.json["success"]
    job, saved = _saved(empty_db)
    assert job.state == "queued" and len(saved) == 1
    outbox.assert_not_called()


# Copyright (c) Liam Suorsa and Mika Suorsa
