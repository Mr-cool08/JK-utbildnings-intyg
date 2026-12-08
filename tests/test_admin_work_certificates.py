from __future__ import annotations

import csv
import io
import os
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime, timedelta, timezone
from html.parser import HTMLParser
from itertools import count
from threading import Barrier
from urllib.parse import parse_qs, urlsplit

import pytest
from PIL import Image
from sqlalchemy import insert, select
from sqlalchemy.exc import SQLAlchemyError
from werkzeug.datastructures import FileStorage, MultiDict

import app
import functions
import test_internal_api as internal_api_test
from course_categories import COURSE_CATEGORIES
from functions import admin_certificate_writes as certificate_writes
from functions import outbound_mail
from functions.admin_workspace import certificates as certificate_routes
from functions.database import (
    admin_audit_log_table,
    admin_upload_receipts_table,
    run_migrations,
    schema_migrations_table,
)
from functions.emails import service as email_service
from scripts import send_expiry_reminders
from services.admin_work_people import person_detail
from services.pdf_scanner import ScanVerdict


DEFAULT_CATEGORY, ALTERNATIVE_CATEGORY = (
    COURSE_CATEGORIES[0][0],
    COURSE_CATEGORIES[1][0],
)
PERSONNUMMER = "9001011234"
OWNER_EMAIL = "admin-intyg-test@example.com"
PDF_CONTENT = b"%PDF-1.4 testintyg"
CERTIFICATES_URL = "/admin/intyg"
UPLOAD_URL = f"{CERTIFICATES_URL}/ladda-upp"
BATCH_URL = f"{CERTIFICATES_URL}/batch"
MAIL_HISTORY_URL = "/admin/utskick"
LOGIN_CLIENT_NUMBERS = count(1)


class _FormInputs(HTMLParser):
    def __init__(self, response):
        super().__init__()
        self.values = {}
        self.links = []
        self.feed(response.get_data(as_text=True))

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "input" and "name" in attrs and "value" in attrs:
            self.values.setdefault(attrs["name"], attrs["value"])
        if tag == "a" and "href" in attrs:
            self.links.append(attrs["href"])


class _UploadRetryInputs(HTMLParser):
    def __init__(self, response):
        super().__init__()
        self.data = MultiDict()
        self._active = False
        self._select = None
        self._textarea = None
        self._text = []
        self.feed(response.get_data(as_text=True))

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        name = attrs.get("name")
        if tag == "form":
            self._active = "data-cert-upload" in attrs
        if not self._active:
            return
        if tag == "input" and name and "value" in attrs:
            if attrs.get("type") != "checkbox" or "checked" in attrs:
                self.data.add(name, attrs["value"])
        elif tag == "select":
            self._select = name
        elif tag == "option" and self._select and "selected" in attrs:
            self.data.add(self._select, attrs["value"])
        elif tag == "textarea" and name:
            self._textarea = name
            self._text = []

    def handle_data(self, data):
        if self._textarea:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "form":
            self._active = False
        elif tag == "select":
            self._select = None
        elif tag == "textarea" and self._textarea:
            self.data.add(self._textarea, "".join(self._text))
            self._textarea = None


@pytest.fixture
def admin_client(empty_db):
    return _logged_in_admin()


def _logged_in_admin():
    client = app.app.test_client()
    # Varje testklient har en egen adress så att svitens inloggningar hålls isär.
    client.environ_base["REMOTE_ADDR"] = f"198.51.100.{next(LOGIN_CLIENT_NUMBERS)}"
    login_page = client.get("/login_admin")
    response = client.post(
        "/login_admin",
        data={
            "username": os.environ["admin_username"],
            "password": os.environ["admin_password"],
            "csrf_token": _FormInputs(login_page).values.get("csrf_token", ""),
        },
    )
    assert 300 <= response.status_code < 400
    return client


def _insert_owner(engine, *, personnummer=PERSONNUMMER, email=OWNER_EMAIL):
    owner_hash = functions.hash_value(personnummer)
    with engine.begin() as conn:
        owner_id = conn.execute(
            functions.users_table.insert().values(
                username="Testperson",
                email=email,
                password=functions.hash_password("Testkonto123"),
                personnummer=owner_hash,
            )
        ).inserted_primary_key[0]
    return owner_id, owner_hash


def _pdf_rows(engine):
    with engine.connect() as conn:
        return (
            conn.execute(select(functions.user_pdfs_table).order_by(functions.user_pdfs_table.c.id))
            .mappings()
            .all()
        )


def _png_content():
    with Image.new("RGB", (6, 6), color="white") as image:
        output = io.BytesIO()
        image.save(output, format="PNG")
    return output.getvalue()


def _seed_pdf(engine, *, filename="testintyg.pdf", expires_on: date | None = None):
    owner_id, owner_hash = _insert_owner(engine)
    pdf_id = functions.store_pdf_blob(
        owner_hash,
        filename,
        PDF_CONTENT,
        [DEFAULT_CATEGORY],
        expires_on=expires_on,
    )
    return owner_id, owner_hash, pdf_id


def _upload_form(client, *, owner_id=None):
    selection = (
        {"owner_kind": "active", "owner_id": owner_id}
        if owner_id is not None
        else {"owner_kind": "new"}
    )
    response = client.get(UPLOAD_URL, query_string=selection)
    assert response.status_code == 200
    assert b"data-cert-add-row" in response.data
    assert b"data-cert-upload-template" in response.data
    values = _FormInputs(response).values
    return {
        **selection,
        "csrf_token": values["csrf_token"],
        "upload_token": values["upload_token"],
        "common_category": DEFAULT_CATEGORY,
    }


def _post_upload(client, fields, uploads, *, first_row=0):
    data = MultiDict(fields)
    for row, (content, filename) in enumerate(uploads, start=first_row):
        data.add("row", str(row))
        data.add(f"file_{row}", (io.BytesIO(content), filename))
    return client.post(UPLOAD_URL, data=data)


def _submit_retry(client, response, uploads):
    data = _UploadRetryInputs(response).data
    for row, (content, filename) in uploads.items():
        assert str(row) in data.getlist("row")
        data.add(f"file_{row}", (io.BytesIO(content), filename))
    return client.post(UPLOAD_URL, data=data)


def test_upload_partial_retry_preserves_good_files_and_converts_images(
    empty_db, admin_client, monkeypatch
):
    owner_id, owner_hash = _insert_owner(empty_db)
    blocked_content = b"%PDF-1.4 test avvisad av skannern"
    other_blocked_content = b"%PDF-1.4 annat intyg avvisat av skannern"
    scanned = []

    def scan(content, _logger=None):
        scanned.append(content)
        if content in (blocked_content, other_blocked_content):
            return ScanVerdict("REJECT", ["testfynd"])
        return ScanVerdict("ALLOW", [])

    monkeypatch.setattr("functions.pdf.service.scan_pdf_bytes", scan)
    expires_on = date.today() + timedelta(days=85)
    data = {
        **_upload_form(admin_client, owner_id=owner_id),
        "common_note": "Gemensam anteckning",
        "common_expires_on": expires_on.isoformat(),
        "category_1": ALTERNATIVE_CATEGORY,
        "note_override_1": "1",
        "note_1": "Anteckning för bilden",
        "expiry_override_1": "1",
        "expires_on_1": "",
    }
    valid_pdf = (PDF_CONTENT, "forsta.pdf")
    png = _png_content()
    first_uploads = [
        valid_pdf,
        (png, "bild.png"),
        (blocked_content, "tredje.pdf"),
        (other_blocked_content, "sista.pdf"),
    ]

    response = _post_upload(admin_client, data, first_uploads)

    assert response.status_code == 200
    body = response.get_data(as_text=True)
    assert "forsta.pdf" in body
    assert "bild." in body
    assert "tredje.pdf" in body and "sista.pdf" in body
    assert "blockerades" in body
    assert "2 av 4 intyg har sparats" in body
    assert _UploadRetryInputs(response).data.getlist("row") == ["2", "3"]
    before_retry = _pdf_rows(empty_db)
    by_name = {row.filename: row for row in before_retry}
    assert set(by_name) == {"forsta.pdf", "bild.pdf"}
    assert len(before_retry) == 2
    assert by_name["forsta.pdf"].categories == DEFAULT_CATEGORY
    assert by_name["forsta.pdf"].note == "Gemensam anteckning"
    assert by_name["forsta.pdf"].expires_on == expires_on
    assert by_name["bild.pdf"].categories == ALTERNATIVE_CATEGORY
    assert by_name["bild.pdf"].note == "Anteckning för bilden"
    assert by_name["bild.pdf"].expires_on is None
    assert all(row.personnummer == owner_hash for row in before_retry)
    assert scanned[0] == PDF_CONTENT
    assert scanned[1].startswith(b"%PDF-")
    assert scanned[2] == blocked_content
    assert scanned[3] == other_blocked_content

    replacement = b"%PDF-1.4 ersatt intyg"
    last_replacement = b"%PDF-1.4 sista ersatta intyg"
    retry_uploads = {2: (replacement, "tredje.pdf")}
    retry = _submit_retry(admin_client, response, retry_uploads)
    assert retry.status_code == 200
    retry_body = retry.get_data(as_text=True)
    assert "3 av 4 intyg har sparats" in retry_body
    assert all(
        filename in retry_body for filename in ("forsta.pdf", "bild.pdf", "tredje.pdf", "sista.pdf")
    )
    assert _UploadRetryInputs(retry).data.getlist("row") == ["3"]
    assert "3 av 4 intyg har sparats" in _submit_retry(
        admin_client, response, retry_uploads
    ).get_data(as_text=True)
    assert len(_pdf_rows(empty_db)) == 3

    complete = _submit_retry(admin_client, retry, {3: (last_replacement, "sista.pdf")})
    assert complete.status_code == 200
    complete_body = complete.get_data(as_text=True)
    assert all(
        filename in complete_body
        for filename in ("forsta.pdf", "bild.pdf", "tredje.pdf", "sista.pdf")
    )
    assert not _UploadRetryInputs(complete).data.getlist("row")
    assert scanned[4:] == [replacement, last_replacement]

    after_retry = _pdf_rows(empty_db)
    assert [(row.id, row.filename) for row in after_retry[:2]] == [
        (row.id, row.filename) for row in before_retry
    ]
    assert [row.filename for row in after_retry] == [
        "forsta.pdf",
        "bild.pdf",
        "tredje.pdf",
        "sista.pdf",
    ]
    assert functions.get_pdf_content(owner_hash, after_retry[2].id) == ("tredje.pdf", replacement)
    assert functions.get_pdf_content(owner_hash, after_retry[3].id) == (
        "sista.pdf",
        last_replacement,
    )
    assert all(row.expires_on == expires_on for row in after_retry[2:])
    assert all(row.note == "Gemensam anteckning" for row in after_retry[2:])
    duplicate = _post_upload(
        admin_client, _upload_form(admin_client, owner_id=owner_id), [valid_pdf]
    )
    assert duplicate.status_code == 200
    assert "redan ett intyg" in duplicate.get_data(as_text=True)
    assert len(_pdf_rows(empty_db)) == 4


def test_upload_warns_of_byte_identical_existing_certificate_for_only_its_owner(
    empty_db, admin_client
):
    owner_id, owner_hash = _insert_owner(empty_db)
    other_id, other_hash = _insert_owner(
        empty_db, personnummer="9001021234", email="annan-test@example.com"
    )
    content = PDF_CONTENT + b"A"
    other_content = PDF_CONTENT + b"B"
    warning = "Mottagaren har redan ett intyg med identiskt innehåll."
    for target, filename, data, expected_warning in (
        (owner_id, "intyg.pdf", content, False),
        (owner_id, "identiskt.pdf", content, True),
        (owner_id, "likalangt.pdf", other_content, False),
        (other_id, "annan-agare.pdf", content, False),
    ):
        response = _post_upload(
            admin_client, _upload_form(admin_client, owner_id=target), [(data, filename)]
        )
        assert response.status_code == 200
        body = response.get_data(as_text=True)
        assert "Filen sparades." in body
        assert (warning in body) is expected_warning

    rows = _pdf_rows(empty_db)
    assert [(row.personnummer, row.filename, row.content) for row in rows] == [
        (owner_hash, "intyg.pdf", content),
        (owner_hash, "identiskt.pdf", content),
        (owner_hash, "likalangt.pdf", other_content),
        (other_hash, "annan-agare.pdf", content),
    ]
    detail = admin_client.get(f"{CERTIFICATES_URL}/{rows[0].id}")
    assert detail.status_code == 200
    assert "Sparat filnamn" in detail.get_data(as_text=True)
    assert ">intyg.pdf</dd>" in detail.get_data(as_text=True)


@pytest.mark.parametrize("delete_account", [False, True], ids=["certificate", "account"])
def test_upload_receipt_never_points_to_private_upload_reusing_deleted_id(
    empty_db, admin_client, delete_account
):
    owner_id, _ = _insert_owner(empty_db)
    original_upload = (PDF_CONTENT, "forsta-intyget.pdf")
    form = _upload_form(admin_client, owner_id=owner_id)
    partial = _post_upload(
        admin_client, form, [original_upload, (b"inte en pdf", "misslyckat-intyg.pdf")]
    )
    assert partial.status_code == 200
    (original,) = _pdf_rows(empty_db)
    assert _UploadRetryInputs(partial).data.getlist("row") == ["1"]

    if delete_account:
        account = person_detail("active", owner_id)
        assert account is not None
        account_deleted = admin_client.post(
            f"/admin/konton/active/{owner_id}",
            data={
                "action": "delete",
                "confirm": "yes",
                "version": account["deletion_version"],
                "csrf_token": form["csrf_token"],
            },
        )
        assert account_deleted.status_code == 303
        assert urlsplit(account_deleted.location).path == "/admin/konton"
        assert _pdf_rows(empty_db) == []
        new_owner_id, _ = _insert_owner(empty_db)
        assert new_owner_id == owner_id

    customer = app.app.test_client()
    customer.environ_base["REMOTE_ADDR"] = "203.0.113.42"
    login_form = _FormInputs(customer.get("/login")).values
    login = customer.post(
        "/login",
        data={
            "personnummer": PERSONNUMMER,
            "password": "Testkonto123",
            "csrf_token": login_form["csrf_token"],
        },
    )
    assert login.status_code == 302 and login.location == "/dashboard"
    with customer.session_transaction() as state:
        csrf = state["csrf_token"]
    if not delete_account:
        deleted = customer.post(
            f"/dashboard/intyg/{original.id}/ta-bort", data={"csrf_token": csrf}
        )
        assert deleted.status_code == 302 and deleted.location == "/dashboard"
        assert _pdf_rows(empty_db) == []

    replacement_filename = "nytt-fristaende-intyg.pdf"
    replacement_content = b"%PDF-1.4 ett nytt privat intyg"
    uploaded = customer.post(
        "/dashboard/ladda-upp",
        data={
            "certificate": (io.BytesIO(replacement_content), replacement_filename),
            "category": DEFAULT_CATEGORY,
            "csrf_token": csrf,
        },
    )
    assert uploaded.status_code == 302 and uploaded.location == "/dashboard"
    (replacement,) = _pdf_rows(empty_db)
    assert replacement.id == original.id
    replacement_url = f"{CERTIFICATES_URL}/{replacement.id}"

    replay = _post_upload(admin_client, form, [original_upload])
    assert replay.status_code == 200
    assert "Filen sparades tidigare och har därefter raderats." in replay.get_data(as_text=True)
    assert all(urlsplit(link).path != replacement_url for link in _FormInputs(replay).links)
    assert not _UploadRetryInputs(replay).data
    assert len(_pdf_rows(empty_db)) == 1

    retry = _submit_retry(admin_client, partial, {1: (PDF_CONTENT, "korrigerat-intyg.pdf")})
    assert retry.status_code == 200
    retry_body = retry.get_data(as_text=True)
    assert "1 av 2 intyg är bekräftat sparade." in retry_body
    assert "Filen sparades tidigare och har därefter raderats." in retry_body
    assert replacement_filename not in retry_body
    assert all(urlsplit(link).path != replacement_url for link in _FormInputs(retry).links)
    assert not _UploadRetryInputs(retry).data
    assert [(row.filename, row.content) for row in _pdf_rows(empty_db)] == [
        (replacement_filename, replacement_content),
        ("korrigerat-intyg.pdf", PDF_CONTENT),
    ]


def test_sqlite_receipt_unlink_migration_corrects_only_provably_stale_links(empty_db, admin_client):
    owner_id, owner_hash, valid_pdf_id = _seed_pdf(empty_db)
    ambiguous_pdf_id = functions.store_pdf_blob(
        owner_hash, "tvetydigt.pdf", PDF_CONTENT, [DEFAULT_CATEGORY]
    )
    old_pdf_id = functions.store_pdf_blob(
        owner_hash, "tidigare.pdf", PDF_CONTENT, [DEFAULT_CATEGORY]
    )
    pdfs = functions.user_pdfs_table
    receipts = admin_upload_receipts_table
    migrations = schema_migrations_table
    receipt_migration = "0028_admin_upload_receipts"
    migration = "0032_admin_upload_receipt_sqlite_unlink"
    form = _upload_form(admin_client, owner_id=owner_id)
    saved_at = datetime.now(timezone.utc).replace(microsecond=0)
    with app.app.app_context():
        batch = certificate_routes._signer("uppladdning").loads(form["upload_token"])["batch"]
        owner_key = certificate_writes.upload_owner_key(owner_hash)
        old_upload = FileStorage(
            io.BytesIO(PDF_CONTENT), "tidigare.pdf", content_type="application/pdf"
        )
        stale_digest = certificate_writes._upload_fingerprint(
            old_upload, DEFAULT_CATEGORY, "", None
        )
    valid_key, ambiguous_key, stale_key = (f"i:{batch}{row:02d}" for row in range(3))
    with empty_db.begin() as conn:
        original_migration = select(migrations.c.version).where(
            migrations.c.version == receipt_migration
        )
        assert conn.scalar(original_migration) == receipt_migration
        conn.exec_driver_sql("DROP TRIGGER trg_admin_upload_receipts_unlink_pdf")
        conn.execute(migrations.delete().where(migrations.c.version == migration))
        # Äldre SQLite-datum kan lagras med annan separator och tidszonsmarkering.
        for pdf_id, seconds in [(valid_pdf_id, -1), (ambiguous_pdf_id, 0), (old_pdf_id, -1)]:
            stamp = (saved_at + timedelta(seconds=seconds)).isoformat()
            conn.exec_driver_sql(
                "UPDATE user_pdfs SET uploaded_at = ? WHERE id = ?", (stamp, pdf_id)
            )
        conn.execute(
            insert(receipts),
            [
                {"upload_id": key, "pdf_id": pdf_id, "saved_at": saved_at, "digest": digest}
                for key, pdf_id, digest in [
                    (f"i:{batch}ag", None, owner_key),
                    (valid_key, valid_pdf_id, "a" * 64),
                    (ambiguous_key, ambiguous_pdf_id, "b" * 64),
                    (stale_key, old_pdf_id, stale_digest),
                ]
            ],
        )
    assert functions.delete_user_pdf(PERSONNUMMER, old_pdf_id)
    newer_id = functions.store_pdf_blob(
        owner_hash, "nytt-intyg.pdf", b"%PDF-1.4 nyare fil", [DEFAULT_CATEGORY]
    )
    assert newer_id == old_pdf_id
    with empty_db.begin() as conn:
        conn.execute(
            pdfs.update()
            .where(pdfs.c.id == newer_id)
            .values(uploaded_at=saved_at + timedelta(seconds=1))
        )
        before = {row.upload_id: dict(row) for row in conn.execute(select(receipts)).mappings()}
        assert before[stale_key]["pdf_id"] == newer_id

    run_migrations(empty_db)
    with empty_db.begin() as conn:
        # Kör själva migrationssteget igen medan triggern redan finns.
        conn.execute(migrations.delete().where(migrations.c.version == migration))
    run_migrations(empty_db)

    with empty_db.connect() as conn:
        applied = select(migrations.c.version).where(migrations.c.version == migration)
        assert conn.scalar(applied) == migration
        migrated = {row.upload_id: dict(row) for row in conn.execute(select(receipts)).mappings()}
    assert migrated == {**before, stale_key: {**before[stale_key], "pdf_id": None}}

    with app.app.app_context():
        settled = certificate_writes.saved_upload_rows(batch, owner_hash)
    by_index = {row.index: (row.pdf_id, row.filename) for row in settled}
    assert by_index == {0: (valid_pdf_id, "testintyg.pdf"), 1: (None, None), 2: (None, None)}

    replay = _post_upload(admin_client, form, [(PDF_CONTENT, "tidigare.pdf")], first_row=2)
    assert replay.status_code == 200
    replay_html = replay.get_data(as_text=True)
    assert "1 av 3 intyg är bekräftat sparade." in replay_html
    assert "Filen sparades tidigare. Länken kan inte verifieras." in replay_html
    assert not _UploadRetryInputs(replay).data
    assert "tvetydigt.pdf" not in replay_html
    assert "nytt-intyg.pdf" not in replay_html
    links = {urlsplit(link).path for link in _FormInputs(replay).links}
    assert f"{CERTIFICATES_URL}/{valid_pdf_id}" in links
    assert f"{CERTIFICATES_URL}/{ambiguous_pdf_id}" not in links
    assert f"{CERTIFICATES_URL}/{newer_id}" not in links
    assert [row.id for row in _pdf_rows(empty_db)] == [valid_pdf_id, ambiguous_pdf_id, newer_id]

    assert functions.delete_user_pdf(PERSONNUMMER, valid_pdf_id)
    with empty_db.connect() as conn:
        after = {row.upload_id: dict(row) for row in conn.execute(select(receipts)).mappings()}
    assert after == {**migrated, valid_key: {**migrated[valid_key], "pdf_id": None}}


def test_concurrent_replays_of_same_row_commit_once(empty_db, admin_client, monkeypatch):
    owner_id, owner_hash = _insert_owner(empty_db)
    other_admin_client = _logged_in_admin()
    form = _upload_form(admin_client, owner_id=owner_id)
    second_form = {
        **form,
        "csrf_token": _upload_form(other_admin_client, owner_id=owner_id)["csrf_token"],
    }
    during_scan = Barrier(2, timeout=5)

    def scan(_content, _logger=None):
        during_scan.wait()
        return ScanVerdict("ALLOW", [])

    monkeypatch.setattr("functions.pdf.service.scan_pdf_bytes", scan)
    uploads = [(PDF_CONTENT, "samtidigt.pdf")]
    with ThreadPoolExecutor(max_workers=2) as workers:
        first = workers.submit(_post_upload, admin_client, form, uploads)
        second = workers.submit(_post_upload, other_admin_client, second_form, uploads)
        responses = [first.result(timeout=15), second.result(timeout=15)]

    assert [response.status_code for response in responses] == [200, 200]
    bodies = [response.get_data(as_text=True) for response in responses]
    assert sum("Filen sparades." in body for body in bodies) == 1
    assert sum("Filen är redan sparad." in body for body in bodies) == 1
    (row,) = _pdf_rows(empty_db)
    assert functions.get_pdf_content(owner_hash, row.id) == ("samtidigt.pdf", PDF_CONTENT)


def test_upload_invalid_file_does_not_create_pending_account(empty_db, admin_client, monkeypatch):
    sent = []

    def send(to_email, link, **_kwargs):
        sent.append((to_email, link))
        return True

    monkeypatch.setenv("DISABLE_EMAILS", "false")
    monkeypatch.setattr(email_service, "send_creation_email", send)
    pnr = "19900101-1239"
    data = {
        **_upload_form(admin_client),
        "username": "Väntande testkonto",
        "email": "vantande-intyg@example.com",
        "personnummer": pnr,
    }
    accounts = functions.pending_users_table
    invalid = _post_upload(admin_client, data, [(b"Inte en PDF", "intyg.pdf")])

    assert invalid.status_code == 200
    assert "giltig PDF" in invalid.get_data(as_text=True)
    with empty_db.connect() as conn:
        assert conn.execute(select(accounts)).all() == []
    assert _pdf_rows(empty_db) == []
    assert sent == []
    assert outbound_mail.list_mail_history(kind="private_activation") == ([], 0)

    valid = _post_upload(admin_client, data, [(PDF_CONTENT, "intyg.pdf")])

    assert valid.status_code == 200
    assert "Accepterat av e-postservern." in valid.get_data(as_text=True)
    replay = _post_upload(admin_client, data, [(PDF_CONTENT, "intyg.pdf")])
    assert replay.status_code == 200
    owner_hash = functions.hash_value(functions.normalize_personnummer(pnr))
    with empty_db.connect() as conn:
        pending = conn.execute(select(accounts)).one()
    assert pending.personnummer == owner_hash
    rows = _pdf_rows(empty_db)
    assert len(rows) == 1
    assert rows[0].personnummer == owner_hash
    assert len(sent) == 1
    assert sent[0][0] == data["email"]
    history, total = outbound_mail.list_mail_history(
        kind="private_activation", account_id=pending.id
    )
    assert total == 1
    (delivery,) = history
    assert delivery["status"] == "accepted"
    assert delivery["attempts"] == 1


@pytest.mark.parametrize(
    ("smtp_refused", "initial_status", "history_label", "feedback"),
    [
        (False, "disabled", "Utskick avstängt", "Utskick avstängt"),
        (True, "failed", "Misslyckat", "E-postservern avvisade mottagaren."),
    ],
)
def test_upload_activation_can_retry_after_address_correction(
    empty_db, admin_client, monkeypatch, smtp_refused, initial_status, history_label, feedback
):
    sent = []
    original_email = "ursprunglig@example.com"
    corrected_email = "korrigerad@example.com"

    def send(to_email, link, **_kwargs):
        sent.append((to_email, link))
        if len(sent) > 1:
            return True
        if smtp_refused:
            raise email_service.EmailDeliveryError("smtp_mottagare_avvisad", "transportdetaljer")
        return False

    monkeypatch.setenv("DISABLE_EMAILS", "false")
    monkeypatch.setattr(email_service, "send_creation_email", send)
    fields = {
        **_upload_form(admin_client),
        "username": "Väntande testkonto",
        "email": original_email,
        "personnummer": "19900101-1239",
    }
    uploads = [(PDF_CONTENT, "intyg.pdf")]

    uploaded = _post_upload(admin_client, fields, uploads)

    assert uploaded.status_code == 200
    body = uploaded.get_data(as_text=True)
    assert "Filen sparades." in body
    assert feedback in body
    assert "Aktiveringsmejlet har skickats" not in body
    assert "Accepterat av e-postservern" not in body
    assert [email for email, _link in sent] == [original_email]
    original_pdfs = _pdf_rows(empty_db)
    assert len(original_pdfs) == 1
    accounts = functions.pending_users_table
    with empty_db.connect() as conn:
        pending = conn.execute(select(accounts)).one()
    assert any(
        urlsplit(link).path == MAIL_HISTORY_URL
        and parse_qs(urlsplit(link).query)
        == {"kind": ["private_activation"], "object_id": [str(pending.id)]}
        for link in _FormInputs(uploaded).links
    )
    history, total = outbound_mail.list_mail_history(
        kind="private_activation", account_id=pending.id
    )
    assert total == 1
    (delivery,) = history
    assert delivery["status"] == initial_status
    assert delivery["attempts"] == 1
    assert delivery["retryable"]

    history_page = admin_client.get(
        MAIL_HISTORY_URL, query_string={"kind": "private_activation", "object_id": pending.id}
    )
    assert history_page.status_code == 200
    history_html = history_page.get_data(as_text=True)
    assert history_label in history_html
    assert original_email not in history_html
    assert "transportdetaljer" not in history_html

    replay = _post_upload(admin_client, fields, uploads)
    assert replay.status_code == 200
    assert "Filen är redan sparad." in replay.get_data(as_text=True)
    assert len(sent) == 1
    assert outbound_mail.list_mail_history(kind="private_activation") == (history, total)

    def preview_retry():
        preview = admin_client.post(
            f"{MAIL_HISTORY_URL}/forhandsgranska",
            data={"csrf_token": fields["csrf_token"], "selected": str(delivery["id"])},
        )
        assert preview.status_code == 200
        return _FormInputs(preview).values

    old_confirmation = preview_retry()
    contact_url = f"/admin/konton/pending/{pending.id}"
    contact = admin_client.get(contact_url)
    assert contact.status_code == 200
    contact_fields = _FormInputs(contact).values
    corrected = admin_client.post(
        contact_url,
        data={
            "action": "contact",
            "csrf_token": contact_fields["csrf_token"],
            "version": contact_fields["version"],
            "name": fields["username"],
            "email": corrected_email,
        },
    )
    assert corrected.status_code == 303

    retry_url = f"{MAIL_HISTORY_URL}/aterforsok"
    stale_retry = admin_client.post(retry_url, data=old_confirmation)
    assert stale_retry.status_code == 200
    assert "Status eller mottagare har ändrats" in stale_retry.get_data(as_text=True)
    assert len(sent) == 1

    current_confirmation = preview_retry()
    retried = admin_client.post(retry_url, data=current_confirmation)
    assert retried.status_code == 200
    assert "Accepterat av e-postservern" in retried.get_data(as_text=True)
    assert admin_client.post(retry_url, data=current_confirmation).status_code == 200
    assert [email for email, _link in sent] == [original_email, corrected_email]

    updated_history, total = outbound_mail.list_mail_history(kind="private_activation")
    assert total == 1
    (accepted,) = updated_history
    assert accepted["id"] == delivery["id"]
    assert accepted["status"] == "accepted"
    assert accepted["attempts"] == 2
    assert not accepted["retryable"]
    assert _pdf_rows(empty_db) == original_pdfs
    with empty_db.connect() as conn:
        account = conn.execute(select(accounts)).one()
        assert (account.id, account.email, account.personnummer) == (
            pending.id,
            corrected_email,
            pending.personnummer,
        )
        assert conn.scalars(select(functions.users_table.c.id)).all() == []


def test_upload_rolls_back_new_account_and_pdf_if_mail_cannot_be_queued(
    empty_db, admin_client, monkeypatch
):
    queue_account_mail = outbound_mail.queue_account_mail
    sent = []

    def queue_unavailable(*_args, **_kwargs):
        raise SQLAlchemyError("Test av avbruten registrering")

    def send(to_email, _link, **_kwargs):
        sent.append(to_email)
        return True

    monkeypatch.setenv("DISABLE_EMAILS", "false")
    monkeypatch.setattr(outbound_mail, "queue_account_mail", queue_unavailable)
    monkeypatch.setattr(email_service, "send_creation_email", send)
    fields = {
        **_upload_form(admin_client),
        "username": "Väntande testkonto",
        "email": "vantande-intyg@example.com",
        "personnummer": "19900101-1239",
    }
    uploads = [(PDF_CONTENT, "intyg.pdf")]

    failed = _post_upload(admin_client, fields, uploads)

    assert failed.status_code == 200
    assert "Filen kunde inte sparas" in failed.get_data(as_text=True)
    with empty_db.connect() as conn:
        assert conn.scalars(select(functions.pending_users_table.c.id)).all() == []
    assert _pdf_rows(empty_db) == []
    assert outbound_mail.list_mail_history(kind="private_activation") == ([], 0)
    assert sent == []

    monkeypatch.setattr(outbound_mail, "queue_account_mail", queue_account_mail)
    retried = _post_upload(admin_client, fields, uploads)

    assert retried.status_code == 200
    assert "Filen sparades." in retried.get_data(as_text=True)
    with empty_db.connect() as conn:
        assert conn.scalars(select(functions.pending_users_table.c.id)).one()
    assert len(_pdf_rows(empty_db)) == 1
    assert outbound_mail.list_mail_history(kind="private_activation")[1] == 1
    assert sent == [fields["email"]]


def test_upload_rejects_token_for_different_recipient(empty_db, admin_client):
    owner_id, _owner_hash = _insert_owner(empty_db)
    other_owner_id, _other_hash = _insert_owner(
        empty_db, personnummer="9001021234", email="annan-intyg@example.com"
    )
    form = _upload_form(admin_client, owner_id=owner_id)
    response = _post_upload(
        admin_client,
        {**form, "owner_id": other_owner_id},
        [(PDF_CONTENT, "fel-mottagare.pdf")],
    )

    assert 400 <= response.status_code < 500
    assert _pdf_rows(empty_db) == []


def test_upload_obeys_request_size_limit(empty_db, admin_client, monkeypatch):
    owner_id, _owner_hash = _insert_owner(empty_db)
    form = _upload_form(admin_client, owner_id=owner_id)
    monkeypatch.setitem(app.app.config, "MAX_CONTENT_LENGTH", 1)

    response = _post_upload(admin_client, form, [(PDF_CONTENT, "for-stor.pdf")])

    assert response.status_code == 413
    assert _pdf_rows(empty_db) == []


def test_pdf_preview_and_download_require_admin(empty_db, admin_client):
    _owner_id, _owner_hash, pdf_id = _seed_pdf(empty_db)
    details_url = f"{CERTIFICATES_URL}/{pdf_id}"
    file_url = f"{details_url}/fil"
    ordinary_client = app.app.test_client()
    with ordinary_client.session_transaction() as state:
        state["user_logged_in"] = True
        state["personnummer_raw"] = PERSONNUMMER

    for url in (CERTIFICATES_URL, details_url, file_url, f"{file_url}?download=1"):
        response = ordinary_client.get(url)
        assert response.status_code in {302, 303, 401, 403}
        assert PDF_CONTENT not in response.data

    assert admin_client.get(details_url).status_code == 200
    preview = admin_client.get(file_url)
    assert preview.status_code == 200
    assert preview.mimetype == "application/pdf"
    assert preview.data == PDF_CONTENT
    assert preview.headers["Content-Disposition"].startswith("inline;")
    assert "no-store" in preview.headers["Cache-Control"]
    download = admin_client.get(file_url, query_string={"download": 1})
    assert download.data == PDF_CONTENT
    assert download.headers["Content-Disposition"].startswith("attachment;")
    assert admin_client.get(f"{CERTIFICATES_URL}/9999999/fil").status_code == 404


def test_metadata_edit_rejects_stale_revision_and_updates_reminder_window(
    empty_db, admin_client, monkeypatch
):
    today = date.today()
    old_expiry = today + timedelta(days=370)
    new_expiry = today + timedelta(days=35)
    _owner_id, owner_hash, pdf_id = _seed_pdf(empty_db, expires_on=old_expiry)
    url = f"{CERTIFICATES_URL}/{pdf_id}"
    form = _FormInputs(admin_client.get(url)).values
    update = {
        "csrf_token": form["csrf_token"],
        "revision": form["revision"],
        "filename": "Rättat intyg",
        "note": "Kundens anteckning",
        "category": ALTERNATIVE_CATEGORY,
        "expires_on": new_expiry.isoformat(),
    }
    monkeypatch.setenv("CERTIFICATE_EXPIRY_REMINDERS_ENABLED", "true")
    sent = []

    def send(to_email, _name, certificates, *, months):
        sent.append((to_email, certificates, months))

    monkeypatch.setattr(
        send_expiry_reminders.email_service, "send_certificate_expiry_summary_email", send
    )
    assert (
        send_expiry_reminders.run_expiry_reminder_job(
            today=today, reminder_months=6
        ).candidate_certificates
        == 0
    )

    assert functions.update_user_pdf_metadata(
        PERSONNUMMER, pdf_id, "testintyg.pdf", "Ändrat av kunden", old_expiry
    )
    assert admin_client.post(url, data=update).status_code == 409
    assert _pdf_rows(empty_db)[0].note == "Ändrat av kunden"
    update["revision"] = _FormInputs(admin_client.get(url)).values["revision"]
    assert admin_client.post(url, data=update).status_code < 400

    saved = _pdf_rows(empty_db)[0]
    assert saved.filename == "Rattat_intyg.pdf"
    assert saved.note == "Kundens anteckning"
    assert saved.categories == ALTERNATIVE_CATEGORY
    assert saved.expires_on == new_expiry
    assert functions.get_pdf_content(owner_hash, pdf_id)[1] == PDF_CONTENT
    with admin_client.session_transaction() as state:
        actor_id = state["admin_id"]
    audit = admin_audit_log_table.c
    with empty_db.connect() as conn:
        event = conn.execute(
            select(audit.admin_id, audit.details, audit.result).where(
                audit.object_type == "intyg",
                audit.object_id == pdf_id,
                audit.action == "Intyg redigerat",
            )
        ).one()
    assert event.admin_id == actor_id
    assert "utgångsdatum" in event.details
    assert event.result == "sparad"
    result = send_expiry_reminders.run_expiry_reminder_job(today=today, reminder_months=6)
    assert result.candidate_certificates == 1
    assert sent == [
        (
            OWNER_EMAIL,
            [
                {
                    "display_name": COURSE_CATEGORIES[1][1],
                    "expires_on": new_expiry.isoformat(),
                }
            ],
            6,
        )
    ]


@pytest.mark.parametrize(
    "categories",
    [(), (DEFAULT_CATEGORY, ALTERNATIVE_CATEGORY), ("gammal-kurskategori",)],
)
def test_date_edit_retains_categories_without_an_explicit_category_change(
    empty_db, admin_client, categories
):
    _owner_id, owner_hash = _insert_owner(empty_db)
    old_date = date.today() + timedelta(days=20)
    new_date = old_date + timedelta(days=30)
    pdf_id = functions.store_pdf_blob(
        owner_hash, "aldre.pdf", PDF_CONTENT, categories, expires_on=old_date
    )
    details_url = f"{CERTIFICATES_URL}/{pdf_id}"
    page = admin_client.get(details_url)
    assert page.status_code == 200
    assert 'value="" selected>Behåll befintliga kategorier' in page.get_data(as_text=True)
    form = _FormInputs(page).values

    updated = admin_client.post(
        details_url,
        data={
            "csrf_token": form["csrf_token"],
            "revision": form["revision"],
            "filename": form["filename"],
            "category": "",
            "expires_on": new_date.isoformat(),
        },
    )

    assert updated.status_code == 303
    (row,) = _pdf_rows(empty_db)
    assert row.expires_on == new_date
    assert row.categories == ",".join(categories)


def test_delete_requires_confirmation_csrf_and_matching_certificate(empty_db, admin_client):
    _owner_id, owner_hash, first_id = _seed_pdf(empty_db)
    second_id = functions.store_pdf_blob(owner_hash, "annat.pdf", PDF_CONTENT, [DEFAULT_CATEGORY])
    first_url = f"{CERTIFICATES_URL}/{first_id}/ta-bort"
    second_url = f"{CERTIFICATES_URL}/{second_id}/ta-bort"
    form = _FormInputs(admin_client.get(first_url)).values
    data = {"csrf_token": form["csrf_token"], "revision": form["revision"]}

    assert admin_client.post(first_url, data=data).status_code >= 400
    assert (
        admin_client.post(
            first_url,
            data={"revision": form["revision"], "confirm": "1"},
        ).status_code
        >= 400
    )
    assert admin_client.post(second_url, data={**data, "confirm": "1"}).status_code in {400, 409}
    assert [row.id for row in _pdf_rows(empty_db)] == [first_id, second_id]

    assert admin_client.post(first_url, data={**data, "confirm": "1"}).status_code < 400
    assert [row.id for row in _pdf_rows(empty_db)] == [second_id]


def test_stale_delete_confirmation_cannot_remove_replaced_internal_certificate(admin_client):
    internal_client = internal_api_test.create_app(api_key=internal_api_test.API_KEY).test_client()
    imported = internal_api_test._post(internal_client)
    assert imported.status_code == 201
    certificate = imported.get_json()
    pdf_id = certificate["intyg_id"]
    delete_url = f"{CERTIFICATES_URL}/{pdf_id}/ta-bort"
    confirmation = _FormInputs(admin_client.get(delete_url)).values
    stale_form = {
        "csrf_token": confirmation["csrf_token"],
        "revision": confirmation["revision"],
        "confirm": "1",
    }

    replaced = internal_api_test._correct(internal_client, certificate["import_id"])
    assert replaced.status_code == 200
    assert replaced.get_json()["version"] == 2
    assert admin_client.post(delete_url, data=stale_form).status_code == 409
    assert functions.get_pdf_content(internal_api_test._person_hash(), pdf_id)[1] == (
        internal_api_test.CORRECTED
    )
    fresh_confirmation = _FormInputs(admin_client.get(delete_url)).values
    assert fresh_confirmation["revision"] != stale_form["revision"]


def test_stale_delete_confirmation_cannot_remove_separate_import_with_recycled_id(
    empty_db, admin_client
):
    internal_client = internal_api_test.create_app(api_key=internal_api_test.API_KEY).test_client()
    imported = internal_api_test._post(internal_client)
    assert imported.status_code == 201
    first_import = imported.get_json()
    (first_pdf,) = _pdf_rows(empty_db)
    delete_url = f"{CERTIFICATES_URL}/{first_pdf.id}/ta-bort"
    confirmation = _FormInputs(admin_client.get(delete_url)).values
    old_form = {
        "csrf_token": confirmation["csrf_token"],
        "revision": confirmation["revision"],
        "confirm": "1",
    }

    assert functions.delete_user_pdf(internal_api_test.PERSONNUMMER, first_pdf.id)
    imported_again = internal_api_test._post(
        internal_client, intyg=internal_api_test._pdf(internal_api_test.CORRECTED)
    )
    assert imported_again.status_code == 201
    second_import = imported_again.get_json()
    assert first_import["version"] == second_import["version"] == 1
    assert first_import["import_id"] != second_import["import_id"]
    assert first_import["intyg_id"] == second_import["intyg_id"] == first_pdf.id
    pdfs = functions.user_pdfs_table
    with empty_db.begin() as conn:
        # Isolera importidentiteten från skillnader i SQLite-tid och övriga revisionsfält.
        conn.execute(
            pdfs.update().where(pdfs.c.id == first_pdf.id).values(uploaded_at=first_pdf.uploaded_at)
        )
    (second_pdf,) = _pdf_rows(empty_db)
    fields = ("filename", "personnummer", "original_filename", "categories", "note", "expires_on")
    assert [first_pdf[name] for name in fields] == [second_pdf[name] for name in fields]
    assert first_pdf.uploaded_at == second_pdf.uploaded_at

    response = admin_client.post(delete_url, data=old_form)
    assert response.status_code == 409
    assert functions.get_pdf_content(internal_api_test._person_hash(), first_pdf.id) == (
        first_pdf.filename,
        internal_api_test.CORRECTED,
    )


@pytest.mark.parametrize("operation", ["edit", "delete"])
def test_invalid_certificate_submission_keeps_reviewed_revision(admin_client, operation):
    internal_client = internal_api_test.create_app(api_key=internal_api_test.API_KEY).test_client()
    imported = internal_api_test._post(internal_client)
    assert imported.status_code == 201
    certificate = imported.get_json()
    pdf_id = certificate["intyg_id"]
    url = f"{CERTIFICATES_URL}/{pdf_id}"
    if operation == "delete":
        url += "/ta-bort"
    initial = _FormInputs(admin_client.get(url)).values
    submitted = {
        "csrf_token": initial["csrf_token"],
        "revision": initial["revision"],
    }

    replaced = internal_api_test._correct(internal_client, certificate["import_id"])
    assert replaced.status_code == 200
    assert replaced.get_json()["version"] == 2
    if operation == "edit":
        invalid = {**submitted, "filename": "Rättat intyg", "category": "finns-inte"}
        valid = {"filename": "Rättat intyg", "category": ALTERNATIVE_CATEGORY}
    else:
        invalid = submitted
        valid = {"confirm": "1"}
    rejected = admin_client.post(url, data=invalid)
    assert rejected.status_code == 400
    retry = _FormInputs(rejected).values
    assert retry["revision"] == initial["revision"]

    response = admin_client.post(
        url, data={**valid, "csrf_token": retry["csrf_token"], "revision": retry["revision"]}
    )
    assert response.status_code == 409
    assert _FormInputs(response).values["revision"] == initial["revision"]
    assert functions.get_pdf_content(internal_api_test._person_hash(), pdf_id) == (
        "Utbildningsintyg.pdf",
        internal_api_test.CORRECTED,
    )


def test_batch_confirmation_rejects_replaced_internal_certificate(empty_db, admin_client):
    internal_client = internal_api_test.create_app(api_key=internal_api_test.API_KEY).test_client()
    imported = internal_api_test._post(internal_client)
    assert imported.status_code == 201
    certificate = imported.get_json()
    fields = _FormInputs(admin_client.get(CERTIFICATES_URL)).values
    preview = admin_client.post(
        BATCH_URL,
        data={
            "csrf_token": fields["csrf_token"],
            "selection_token": fields["selection_token"],
            "ids": [str(certificate["intyg_id"])],
            "operation": "category",
            "category": ALTERNATIVE_CATEGORY,
        },
    )
    assert preview.status_code == 200
    confirmation = _FormInputs(preview).values

    replaced = internal_api_test._correct(internal_client, certificate["import_id"])
    assert replaced.status_code == 200
    response = admin_client.post(
        BATCH_URL,
        data={"csrf_token": confirmation["csrf_token"], "batch_token": confirmation["batch_token"]},
    )
    assert response.status_code == 200
    assert "Intyget har ändrats." in response.get_data(as_text=True)
    assert "batch_token" not in _FormInputs(response).values
    (row,) = _pdf_rows(empty_db)
    assert row.categories == internal_api_test.CATEGORY
    assert row.content == internal_api_test.CORRECTED


def test_server_pagination_search_and_date_filters(empty_db, admin_client):
    owner_id, owner_hash = _insert_owner(empty_db)
    active_expiry = date.today() + timedelta(days=12)
    rows = [
        {
            "filename": f"Ovning-Intyg-{index:02}.pdf",
            "personnummer": owner_hash,
            "content": PDF_CONTENT,
            "categories": DEFAULT_CATEGORY,
            "expires_on": active_expiry,
        }
        for index in range(26)
    ]
    rows.append({**rows[0], "filename": "Annat-intyg.pdf", "expires_on": None})
    with empty_db.begin() as conn:
        conn.execute(insert(functions.user_pdfs_table), rows)

    filters = {
        "q": "Ovning-Intyg",
        "person_id": owner_id,
        "person_kind": "active",
        "category": DEFAULT_CATEGORY,
        "expiry": "upcoming",
        "expires_from": active_expiry.isoformat(),
        "expires_to": active_expiry.isoformat(),
        "sort": "name",
    }
    page_one = admin_client.get(CERTIFICATES_URL, query_string=filters)
    page_two = admin_client.get(CERTIFICATES_URL, query_string={**filters, "page": 2})
    assert page_one.status_code == page_two.status_code == 200
    first_html = page_one.get_data(as_text=True)
    second_html = page_two.get_data(as_text=True)
    assert "Ovning-Intyg-00" in first_html
    assert "Ovning-Intyg-25" not in first_html
    assert "Ovning-Intyg-00" not in second_html
    assert "Ovning-Intyg-25" in second_html
    assert "Kommande datum" in second_html
    assert "Annat-intyg" not in first_html + second_html
    last_pdf_id = next(
        row.id for row in _pdf_rows(empty_db) if row.filename == "Ovning-Intyg-25.pdf"
    )
    details_link = next(
        link
        for link in _FormInputs(page_two).links
        if urlsplit(link).path == f"{CERTIFICATES_URL}/{last_pdf_id}"
    )
    details = admin_client.get(details_link)
    assert details.status_code == 200
    back_queries = [
        parse_qs(urlsplit(link).query)
        for link in _FormInputs(details).links
        if urlsplit(link).path == CERTIFICATES_URL
    ]
    assert any(
        query.get("page") == ["2"]
        and query.get("person_id") == [str(owner_id)]
        and query.get("sort") == ["name"]
        for query in back_queries
    )


def test_company_filter_uses_active_links_and_stockholm_upload_date(empty_db, admin_client):
    _owner_id, owner_hash = _insert_owner(empty_db)
    _other_id, other_hash = _insert_owner(
        empty_db, personnummer="9001021234", email="annan-test@example.com"
    )
    company_email = "testbolaget@example.com"
    # 22:30 UTC är 00:30 nästa dag i Stockholm under sommartid.
    uploaded_at = datetime(2026, 8, 1, 22, 30, tzinfo=timezone.utc)
    with empty_db.begin() as conn:
        company_id = conn.execute(
            insert(functions.companies_table).values(name="Testbolaget", orgnr="5569668337")
        ).inserted_primary_key[0]
        conn.execute(
            insert(functions.company_users_table).values(
                company_id=company_id,
                role="foretagskonto",
                name="Testbolaget",
                email=company_email,
            )
        )
        conn.execute(
            insert(functions.supervisors_table).values(
                name="Testbolaget",
                email=functions.hash_value(company_email),
                password=functions.hash_password("Foretagskonto123"),
            )
        )
        conn.execute(
            insert(functions.supervisor_connections_table).values(
                supervisor_email=functions.hash_value(company_email),
                user_personnummer=owner_hash,
            )
        )
        conn.execute(
            insert(functions.supervisor_link_requests_table).values(
                supervisor_email=company_email, user_personnummer=other_hash
            )
        )
        conn.execute(
            insert(functions.user_pdfs_table),
            [
                {
                    "filename": filename,
                    "personnummer": personnummer,
                    "content": PDF_CONTENT,
                    "categories": DEFAULT_CATEGORY,
                    "uploaded_at": uploaded_at,
                }
                for filename, personnummer in (
                    ("aktivt-kopplat-intyg.pdf", owner_hash),
                    ("vantande-koppling-intyg.pdf", other_hash),
                )
            ],
        )
    filters = {
        "company_id": company_id,
        "uploaded_from": "2026-08-02",
        "uploaded_to": "2026-08-02",
    }

    response = admin_client.get(CERTIFICATES_URL, query_string=filters)

    assert response.status_code == 200
    html = response.get_data(as_text=True)
    assert "aktivt-kopplat-intyg" in html
    assert "vantande-koppling-intyg" not in html
    assert "Inget registrerat utgångsdatum" in html
    by_owner = {row.personnummer: row.id for row in _pdf_rows(empty_db)}
    for identity, expected in ((owner_hash, True), (other_hash, False)):
        details = admin_client.get(f"{CERTIFICATES_URL}/{by_owner[identity]}")
        assert details.status_code == 200
        company_url = f"/admin/foretag/{company_id}"
        assert (company_url in _FormInputs(details).links) is expected


def test_certificate_reports_incomplete_legacy_company_lookup(empty_db, admin_client):
    owner_id, owner_hash, pdf_id = _seed_pdf(empty_db)
    company_count = 17
    legacy_reference = functions.hash_value(f"kontakt-{company_count}@example.test")
    with empty_db.begin() as conn:
        conn.execute(
            insert(functions.companies_table),
            [
                {"id": index, "name": f"Företag {index}", "orgnr": f"556900{index:04d}"}
                for index in range(1, company_count + 1)
            ],
        )
        conn.execute(
            insert(functions.company_users_table),
            [
                {
                    "company_id": index,
                    "role": "foretagskonto",
                    "name": f"Kontakt {index}",
                    "email": f"kontakt-{index}@example.test",
                }
                for index in range(1, company_count + 1)
            ],
        )
        conn.execute(
            insert(functions.supervisors_table).values(
                name="Äldre inloggning",
                email=legacy_reference,
                password=functions.hash_password("Foretagskonto123"),
            )
        )
        conn.execute(
            insert(functions.supervisor_connections_table).values(
                supervisor_email=legacy_reference,
                user_personnummer=owner_hash,
            )
        )

    details = admin_client.get(f"{CERTIFICATES_URL}/{pdf_id}")

    assert details.status_code == 200
    assert "Fler kopplingar kan finnas." in details.get_data(as_text=True)
    person_url = f"/admin/konton/active/{owner_id}"
    assert f"{person_url}#kopplingar" in _FormInputs(details).links
    person = admin_client.get(person_url)
    assert person.status_code == 200
    assert 'id="kopplingar"' in person.get_data(as_text=True)


def test_batch_requires_signed_preview_and_exports_selected_safe_values(empty_db, admin_client):
    _owner_id, owner_hash, first_id = _seed_pdf(empty_db, filename="=3+5.pdf")
    second_id = functions.store_pdf_blob(
        owner_hash, "andratest.pdf", PDF_CONTENT, [DEFAULT_CATEGORY]
    )
    form = _FormInputs(admin_client.get(CERTIFICATES_URL)).values
    data = {
        "csrf_token": form["csrf_token"],
        "selection_token": form["selection_token"],
        "operation": "category",
        "ids": [str(first_id)],
        "category": ALTERNATIVE_CATEGORY,
    }
    forged = admin_client.post(BATCH_URL, data={**data, "ids": ["9999999"]})
    assert 400 <= forged.status_code < 500
    preview = admin_client.post(BATCH_URL, data=data)
    assert preview.status_code == 200
    assert _pdf_rows(empty_db)[0].categories == DEFAULT_CATEGORY
    preview_form = _FormInputs(preview).values
    confirm = {
        "csrf_token": preview_form["csrf_token"],
        "batch_token": preview_form["batch_token"],
        "ids": [str(second_id)],
        "category": DEFAULT_CATEGORY,
    }
    assert admin_client.post(BATCH_URL, data=confirm).status_code == 200
    first, second = _pdf_rows(empty_db)
    assert first.categories == ALTERNATIVE_CATEGORY
    assert second.categories == DEFAULT_CATEGORY

    preview = admin_client.post(BATCH_URL, data={**data, "operation": "export"})
    assert preview.status_code == 200
    fields = _FormInputs(preview).values
    export = admin_client.post(
        BATCH_URL,
        data={"csrf_token": fields["csrf_token"], "batch_token": fields["batch_token"]},
    )
    assert export.status_code == 200
    assert export.mimetype == "text/csv"
    csv_text = export.data.decode("utf-8-sig")
    rows = list(csv.reader(io.StringIO(csv_text), delimiter=";"))
    assert len(rows) == 2
    assert any(value.startswith("'=3+5") for value in rows[1])
    assert "andratest" not in csv_text
    assert OWNER_EMAIL not in csv_text
    assert owner_hash not in csv_text


# Copyright (c) Liam Suorsa and Mika Suorsa
