from __future__ import annotations

import io
import os
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime, timedelta, timezone
from html.parser import HTMLParser
from itertools import count
from threading import Barrier
from urllib.parse import urlsplit

import pytest
from PIL import Image
from sqlalchemy import insert, select
from werkzeug.datastructures import FileStorage, MultiDict

import app
import functions
from course_categories import COURSE_CATEGORIES
from functions import admin_certificate_writes as certificate_writes
from functions.admin_workspace import certificates as certificate_routes
from functions.database import (
    admin_upload_receipts_table,
    run_migrations,
    schema_migrations_table,
)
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


def _upload_form(client, *, owner_id, kind="active"):
    selection = {"owner_kind": kind, "owner_id": owner_id}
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
    assert all(filename not in body for _, filename in first_uploads)
    assert "blockerades" in body
    assert "2 av 4 filer sparades" in body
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
    assert "3 av 4 filer sparades" in retry_body
    assert all(
        filename not in retry_body for filename in ("forsta.pdf", "bild.pdf", "tredje.pdf", "sista.pdf")
    )
    assert _UploadRetryInputs(retry).data.getlist("row") == ["3"]
    assert "3 av 4 filer sparades" in _submit_retry(
        admin_client, response, retry_uploads
    ).get_data(as_text=True)
    assert len(_pdf_rows(empty_db)) == 3

    complete = _submit_retry(admin_client, retry, {3: (last_replacement, "sista.pdf")})
    assert complete.status_code == 200
    complete_body = complete.get_data(as_text=True)
    assert all(
        filename not in complete_body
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
    assert "1 av 1 filer sparades." in duplicate.text
    assert "redan" not in duplicate.text
    assert "forsta.pdf" not in duplicate.text
    rows = _pdf_rows(empty_db)
    assert len(rows) == 5
    assert rows[-1].filename != rows[0].filename
    assert rows[-1].content == rows[0].content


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
    assert replay.status_code == (409 if delete_account else 200)
    assert "Filen sparades tidigare" not in replay.text
    assert all(urlsplit(link).path != replacement_url for link in _FormInputs(replay).links)
    assert not _UploadRetryInputs(replay).data
    assert len(_pdf_rows(empty_db)) == 1

    retry = _submit_retry(admin_client, partial, {1: (PDF_CONTENT, "korrigerat-intyg.pdf")})
    assert retry.status_code == (409 if delete_account else 200)
    retry_body = retry.get_data(as_text=True)
    if not delete_account:
        assert "2 av 2 filer sparades." in retry_body
    assert "Filen sparades tidigare" not in retry_body
    assert replacement_filename not in retry_body
    assert all(urlsplit(link).path != replacement_url for link in _FormInputs(retry).links)
    assert not _UploadRetryInputs(retry).data
    expected = [(replacement_filename, replacement_content)]
    if not delete_account:
        expected.append(("korrigerat-intyg.pdf", PDF_CONTENT))
    assert [(row.filename, row.content) for row in _pdf_rows(empty_db)] == expected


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
        batch = certificate_routes._upload_signer().loads(form["upload_token"])["batch"]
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
    assert "3 av 3 filer sparades." in replay_html
    assert not _UploadRetryInputs(replay).data
    assert "tvetydigt.pdf" not in replay_html
    assert "nytt-intyg.pdf" not in replay_html
    links = {urlsplit(link).path for link in _FormInputs(replay).links}
    assert f"{CERTIFICATES_URL}/{valid_pdf_id}" not in links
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
    assert all("Filen sparades." in body for body in bodies)
    (row,) = _pdf_rows(empty_db)
    assert functions.get_pdf_content(owner_hash, row.id) == ("samtidigt.pdf", PDF_CONTENT)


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


def test_admin_certificate_reads_and_writes_are_retired(empty_db, admin_client):
    owner_id, owner_hash, pdf_id = _seed_pdf(empty_db, filename="gammalt-privat-intyg.pdf")
    listing = admin_client.get(CERTIFICATES_URL)
    assert listing.status_code == 302 and listing.location == UPLOAD_URL
    csrf = _upload_form(admin_client, owner_id=owner_id)["csrf_token"]
    detail = f"{CERTIFICATES_URL}/{pdf_id}"
    for path in (detail, f"{detail}/fil", f"{detail}/fil?download=1", f"{detail}/ta-bort"):
        response = admin_client.get(path)
        assert response.status_code == 410
        assert "no-store" in response.headers["Cache-Control"]
        assert b"gammalt-privat-intyg.pdf" not in response.data
        assert PDF_CONTENT not in response.data
    for path in (detail, f"{detail}/ta-bort", BATCH_URL):
        response = admin_client.post(path, data={"csrf_token": csrf, "action": "export"})
        assert response.status_code == 410
        assert PDF_CONTENT not in response.data
    assert functions.get_pdf_content(owner_hash, pdf_id) == ("gammalt-privat-intyg.pdf", PDF_CONTENT)
    assert admin_client.get(f"/my_pdfs/{pdf_id}").status_code == 302

    owner = app.app.test_client()
    owner.environ_base["REMOTE_ADDR"] = "203.0.113.43"
    form = _FormInputs(owner.get("/login")).values
    result = owner.post("/login", data={
        "personnummer": PERSONNUMMER, "password": "Testkonto123", "csrf_token": form["csrf_token"],
    })
    assert result.status_code == 302 and result.location == "/dashboard"
    assert owner.get(f"/my_pdfs/{pdf_id}").data == PDF_CONTENT


def test_upload_only_selects_existing_accounts_and_hides_identity(empty_db, admin_client):
    owner_id, owner_hash = _insert_owner(empty_db)
    form = _upload_form(admin_client, owner_id=owner_id)
    for query in ("Testperson", OWNER_EMAIL, str(owner_id)):
        response = admin_client.post(UPLOAD_URL, data={
            "action": "search", "recipient_q": query, "csrf_token": form["csrf_token"],
        })
        assert response.status_code == 200
        assert f"owner_id={owner_id}" in response.text
        assert "Testperson" in response.text
        assert owner_hash not in response.text
    for query in (PERSONNUMMER, owner_hash):
        response = admin_client.post(UPLOAD_URL, data={
            "action": "search", "recipient_q": query, "csrf_token": form["csrf_token"],
        })
        assert response.status_code == 400
        assert query not in response.text
    assert admin_client.get(f"{UPLOAD_URL}?owner_kind=new").status_code == 400
    response = _post_upload(
        admin_client, {**form, "owner_kind": "new", "personnummer": PERSONNUMMER},
        [(PDF_CONTENT, "intyg.pdf")],
    )
    assert response.status_code == 400
    assert response.text.find(PERSONNUMMER) == -1
    assert _pdf_rows(empty_db) == []
    with empty_db.connect() as conn:
        assert conn.scalar(select(functions.pending_users_table.c.id)) is None


def test_upload_rechecks_account_after_scanning(empty_db, admin_client, monkeypatch):
    owner_id, owner_hash = _insert_owner(empty_db)
    form = _upload_form(admin_client, owner_id=owner_id)

    def delete_account_during_scan(_content, _logger=None):
        assert functions.admin_delete_user_account_by_hash(owner_hash)[0]
        new_id, _ = _insert_owner(empty_db)
        assert new_id == owner_id
        return ScanVerdict("ALLOW", [])

    monkeypatch.setattr("functions.pdf.service.scan_pdf_bytes", delete_account_during_scan)
    response = _post_upload(admin_client, form, [(PDF_CONTENT, "byter-agare.pdf")])
    assert response.status_code == 200
    assert "konto har \u00e4ndrats" in response.text
    assert _pdf_rows(empty_db) == []


def test_upload_requires_csrf_and_rejects_malformed_or_changed_retry(
    empty_db, admin_client,
):
    owner_id, _ = _insert_owner(empty_db)
    form = _upload_form(admin_client, owner_id=owner_id)
    file = (PDF_CONTENT, "nytt-intyg.pdf")
    assert _post_upload(admin_client, {**form, "csrf_token": "fel"}, [file]).status_code == 400
    broken = MultiDict(form)
    broken.add("row", "0")
    broken.add("row", "0")
    assert admin_client.post(UPLOAD_URL, data=broken).status_code == 400
    assert _pdf_rows(empty_db) == []

    success = _post_upload(admin_client, form, [file])
    assert "Filen sparades." in success.text
    changed = _post_upload(admin_client, form, [(PDF_CONTENT + b"andring", "annan.pdf")])
    assert "raden har redan sparats med andra uppgifter" in changed.text
    assert "nytt-intyg.pdf" not in changed.text
    assert len(_pdf_rows(empty_db)) == 1


def test_pending_upload_validates_expiry_and_prunes_old_receipts(empty_db, admin_client):
    owner_hash = functions.hash_value(PERSONNUMMER)
    old_receipt = "p:" + "a" * 32 + "00"
    receipts = admin_upload_receipts_table
    with empty_db.begin() as conn:
        owner_id = conn.execute(functions.pending_users_table.insert().values(
            username="Väntande testkonto", email=OWNER_EMAIL, personnummer=owner_hash,
        )).inserted_primary_key[0]
        conn.execute(receipts.insert().values(
            upload_id=old_receipt, digest="b" * 64, saved_at=datetime.now(timezone.utc) - timedelta(days=3),
        ))
    form = _upload_form(admin_client, owner_id=owner_id, kind="pending")
    invalid = _post_upload(
        admin_client, {**form, "common_expires_on": "2000-01-01"},
        [(PDF_CONTENT, "intyg.pdf")],
    )
    assert "tidigare än idag" in invalid.text
    assert _pdf_rows(empty_db) == []
    saved = _submit_retry(admin_client, invalid, {0: (PDF_CONTENT, "intyg.pdf")})
    assert "tidigare än idag" in saved.text

    success = _post_upload(admin_client, form, [(PDF_CONTENT, "intyg.pdf")])
    assert "1 av 1 filer sparades." in success.text
    (row,) = _pdf_rows(empty_db)
    assert row.personnummer == owner_hash
    with empty_db.connect() as conn:
        assert conn.scalar(select(receipts.c.upload_id).where(receipts.c.upload_id == old_receipt)) is None


# Copyright (c) Liam Suorsa and Mika Suorsa
