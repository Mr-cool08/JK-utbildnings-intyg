from concurrent.futures import ThreadPoolExecutor
from datetime import date
from io import BytesIO
from threading import Barrier, Event
from urllib.parse import urlsplit
from uuid import UUID, uuid4

import pytest
from flask import request
from sqlalchemy import event, select
from sqlalchemy.exc import OperationalError
from sqlalchemy.pool import StaticPool
from werkzeug.datastructures import MultiDict

import app as public_app
import functions
import internal_api
from functions import internal_activation, pdf_storage
from functions.emails import service as email_service
from internal_api import create_app
from services import pdf_scanner
from services.pdf_scanner import ScanVerdict


API_KEY = uuid4().hex
PATH = "/internt/v1/intyg"
PERSONNUMMER = "19900101-1239"
OTHER_PERSONNUMMER = "19850606-4321"
EMAIL = "mottagare@example.test"
CATEGORY = "arbetsmiljo-sakerhet"
ORIGINAL = b"%PDF-1.4\nUrsprungligt intyg"
CORRECTED = b"%PDF-1.4\nRattat intyg"


@pytest.fixture
def api(empty_db):
    return create_app(api_key=API_KEY)


def _headers(key=None):
    headers = {"Authorization": f"Bearer {API_KEY}"}
    if key is not None:
        headers["Idempotency-Key"] = str(key)
    return headers


def _pdf(content=ORIGINAL, filename="Utbildningsintyg.pdf", mimetype="application/pdf"):
    return BytesIO(content), filename, mimetype


def _import_data(**overrides):
    return {
        "namn": "Test Mottagare",
        "epost": EMAIL,
        "personnummer": PERSONNUMMER,
        "intyg": _pdf(),
        "kategori": CATEGORY,
    } | overrides


def _post(client, key=None, **fields):
    return client.post(PATH, data=_import_data(**fields), headers=_headers(key or uuid4()))


def _correct(client, import_id, key=None, version=1, pdf=CORRECTED):
    return client.put(
        f"{PATH}/{import_id}/pdf",
        data={"intyg": _pdf(pdf, "Rättad.pdf"), "forvantad_version": str(version)},
        headers=_headers(key or uuid4()),
    )


def _assert_error(response, status, code, *, field=None, retry=False):
    assert response.status_code == status, response.get_data(as_text=True)
    assert response.is_json
    body = response.get_json()
    assert str(UUID(body["forfragan_id"])) == response.headers["X-Request-ID"]
    assert body["fel"]["kod"] == code
    assert body["fel"]["meddelande"]
    assert body["fel"]["aterforsok"] is retry
    if field is not None:
        assert body["fel"]["falt"] == field
    return body


def _person_hash(personnummer=PERSONNUMMER):
    return functions.hash_value(functions.normalize_personnummer(personnummer))


def test_import_creates_pending_account_pdf_and_mail_job(api, empty_db):
    client = api.test_client()
    response = _post(client, giltigt_till="2029-01-31", anteckning="Genomförd kurs")

    assert response.status_code == 201
    result = response.get_json()
    assert UUID(result["import_id"])
    assert result["version"] == 1
    assert result["konto_skapat"] is True
    assert result["epoststatus"] == "koat"
    assert client.get(f"{PATH}/{result['import_id']}", headers=_headers()).get_json() == result

    with empty_db.connect() as conn:
        pending = conn.execute(select(functions.pending_users_table)).one()
        pdf = conn.execute(select(functions.user_pdfs_table)).one()
        assert conn.execute(select(functions.users_table)).first() is None
    assert (pending.email, pending.username, pending.personnummer) == (
        EMAIL,
        "Test Mottagare",
        _person_hash(),
    )
    assert pending.activation_generation is not None
    assert (pdf.id, pdf.personnummer, pdf.categories) == (
        result["intyg_id"],
        _person_hash(),
        CATEGORY,
    )
    assert pdf.expires_on == date(2029, 1, 31)
    assert pdf.note == "Genomförd kurs"
    assert functions.get_pdf_content(_person_hash(), pdf.id) == ("Utbildningsintyg.pdf", ORIGINAL)
    assert EMAIL not in response.get_data(as_text=True)
    assert PERSONNUMMER not in response.get_data(as_text=True)


def test_import_email_activates_account_with_access_to_saved_pdf(api, tmp_path, monkeypatch):
    key_path = tmp_path / "aktiveringsnyckel"
    key_path.write_bytes(b"testnyckel-for-signerade-aktiveringslankar")
    monkeypatch.setenv("INTERNAL_ACTIVATION_KEY_FILE", str(key_path))
    monkeypatch.setenv("BASE_URL", "https://utbildningsintyg.example")
    monkeypatch.setenv("DISABLE_EMAILS", "false")
    messages = []
    monkeypatch.setattr(
        email_service,
        "send_creation_email",
        lambda recipient, link, **_: messages.append((recipient, link)),
    )
    integrator = api.test_client()
    result = _post(integrator).json
    status_path = f"{PATH}/{result['import_id']}"
    assert integrator.get(status_path, headers=_headers()).json["epoststatus"] == "koat"
    assert internal_activation.dispatch_next_activation(key_path.read_bytes())
    recipient, link = messages[0]
    assert recipient == EMAIL
    url = urlsplit(link)
    assert url.netloc == "utbildningsintyg.example"
    browser = public_app.app.test_client()
    web_path = f"{url.path}?{url.query}"
    assert browser.get(web_path).status_code == 200
    with browser.session_transaction() as browser_session:
        csrf = browser_session["csrf_token"]
    password = uuid4().hex
    response = browser.post(
        web_path, data={"password": password, "confirm": password, "csrf_token": csrf}
    )
    assert response.location == "/login"
    assert browser.post(
        "/login", data={"personnummer": PERSONNUMMER, "password": password, "csrf_token": csrf}
    ).location == "/dashboard"
    assert "Utbildningsintyg" in browser.get("/dashboard").get_data(as_text=True)
    content = functions.get_pdf_content(_person_hash(), result["intyg_id"])
    assert content == ("Utbildningsintyg.pdf", ORIGINAL)
    assert integrator.get(
        status_path, headers=_headers()
    ).json["epoststatus"] == "accepterat_av_smtp"


@pytest.mark.parametrize("account_type", ["active", "pending"])
def test_import_matches_existing_account_using_legacy_email(api, empty_db, account_type):
    table = functions.users_table if account_type == "active" else functions.pending_users_table
    values = {
        "username": "Befintligt namn",
        "email": functions.hash_value(EMAIL),
        "personnummer": _person_hash(),
    }
    if account_type == "active":
        values["password"] = functions.hash_password(uuid4().hex)
    with empty_db.begin() as conn:
        conn.execute(table.insert().values(**values))

    response = _post(api.test_client(), epost=EMAIL.upper())

    assert response.status_code == 201
    assert response.get_json()["konto_skapat"] is False
    assert response.get_json()["epoststatus"] == "ej_aktuellt"
    with empty_db.connect() as conn:
        account = conn.execute(select(table)).one()
        assert account.username == values["username"]
        assert account.email == values["email"]
    assert functions.count_user_pdfs(_person_hash()) == 1


def test_existing_identity_and_filename_conflicts_are_distinct(api):
    client = api.test_client()
    assert _post(client).status_code == 201

    _assert_error(_post(client), 409, "filnamn_finns")
    _assert_error(_post(client, epost="annan@example.test"), 409, "kontokonflikt")
    conflict = _post(client, personnummer=OTHER_PERSONNUMMER)
    _assert_error(conflict, 409, "kontokonflikt")
    assert EMAIL not in conflict.get_data(as_text=True)
    assert PERSONNUMMER not in conflict.get_data(as_text=True)
    assert functions.count_user_pdfs(_person_hash()) == 1
    assert functions.count_user_pdfs(_person_hash(OTHER_PERSONNUMMER)) == 0


def test_import_rejects_duplicate_matches_across_active_and_pending_accounts(api, empty_db):
    account = {"username": "Test Mottagare", "email": EMAIL, "personnummer": _person_hash()}
    with empty_db.begin() as conn:
        conn.execute(functions.pending_users_table.insert().values(**account))
        conn.execute(functions.users_table.insert().values(password=uuid4().hex, **account))

    _assert_error(_post(api.test_client()), 409, "kontokonflikt")
    assert functions.count_user_pdfs(_person_hash()) == 0


def test_import_replay_returns_original_ids_and_rejects_changed_payload(api):
    key = uuid4()
    client = api.test_client()
    first = _post(client, key)
    repeated = _post(client, key)

    assert first.status_code == 201
    assert repeated.status_code == 200
    assert repeated.get_json() == first.get_json()
    assert first.headers["X-Request-ID"] != repeated.headers["X-Request-ID"]
    _assert_error(_post(client, key, intyg=_pdf(CORRECTED)), 409, "ateranvand_nyckel")
    assert functions.count_user_pdfs(_person_hash()) == 1


def test_invalid_or_missing_bearer_is_rejected_before_body_validation(api):
    client = api.test_client()
    for headers in ({}, {"Authorization": "Bearer fel-nyckel"}):
        _assert_error(client.post(PATH, json={}, headers=headers), 401, "obehorig")
        _assert_error(client.get(f"{PATH}/{uuid4()}", headers=headers), 401, "obehorig")
        _assert_error(client.put(f"{PATH}/{uuid4()}/pdf", headers=headers), 401, "obehorig")


def test_internal_routing_errors_use_same_json_envelope(api):
    client = api.test_client()
    wrong_method = client.delete(PATH, headers=_headers())
    _assert_error(wrong_method, 405, "fel_metod")
    unknown_path = client.get("/internt/v1/okand", headers=_headers())
    _assert_error(unknown_path, 404, "sokvag_hittades_inte")


@pytest.mark.parametrize(
    ("field", "invalid_value"),
    [
        ("epost", "epost-saknar-domän"),
        ("personnummer", "123"),
        ("kategori", "finns-inte"),
        ("giltigt_till", "2029-02-31"),
        ("anteckning", "a" * 301),
    ],
)
def test_invalid_field_identifies_which_value_to_correct(api, field, invalid_value):
    response = _post(api.test_client(), **{field: invalid_value})
    _assert_error(response, 400, "ogiltigt_falt", field=field)


def test_missing_field_identifies_which_value_to_add(api):
    data = _import_data()
    del data["namn"]
    response = api.test_client().post(PATH, data=data, headers=_headers(uuid4()))
    _assert_error(response, 400, "saknat_falt", field="namn")


def test_missing_and_invalid_idempotency_keys_have_field_errors(api):
    client = api.test_client()
    missing_key = client.post(PATH, data=_import_data(), headers=_headers())
    _assert_error(missing_key, 400, "saknat_falt", field="Idempotency-Key")
    invalid_key = _post(client, "inget-uuid")
    _assert_error(invalid_key, 400, "ogiltigt_falt", field="Idempotency-Key")


def test_multiple_pdf_uploads_are_rejected(api):
    data = MultiDict(_import_data())
    data.add("intyg", _pdf(filename="Andra.pdf"))
    response = api.test_client().post(PATH, data=data, headers=_headers(uuid4()))
    _assert_error(response, 400, "ogiltigt_anrop")


def test_repeated_form_fields_are_rejected(api):
    data = MultiDict(_import_data())
    data.add("namn", "Annat namn")
    response = api.test_client().post(PATH, data=data, headers=_headers(uuid4()))
    _assert_error(response, 400, "ogiltigt_anrop")


def test_invalid_multipart_body_reports_a_parse_error(api):
    response = api.test_client().post(
        PATH,
        headers=_headers(uuid4()),
        content_type="multipart/form-data; boundary=example",
        data=b"not a multipart body",
    )
    _assert_error(response, 400, "ogiltigt_anrop")


def test_invalid_pdf_returns_validation_error(api):
    response = _post(api.test_client(), intyg=_pdf(b"Text i stallet for PDF"))
    _assert_error(response, 400, "ogiltig_pdf", field="intyg")


def test_invalid_content_type_returns_error(api):
    response = api.test_client().post(PATH, json={}, headers=_headers(uuid4()))
    _assert_error(response, 415, "fel_innehallstyp")


def test_upload_limit_is_applied_to_entire_multipart_request(api):
    assert api.config["MAX_CONTENT_LENGTH"] == 50 * 1024 * 1024
    api.config["MAX_CONTENT_LENGTH"] = 128
    _assert_error(_post(api.test_client()), 413, "for_stor_uppladdning")


def test_blocked_original_and_correction_leave_data_unchanged(api, monkeypatch):
    client = api.test_client()
    imported = _post(client).get_json()

    def reject_scan(*_args, **_kwargs):
        return ScanVerdict("REJECT", ["JavaScript"])

    monkeypatch.setattr("functions.pdf.service.scan_pdf_bytes", reject_scan)
    response = _post(client, intyg=_pdf(filename="Blockerad.pdf"))
    _assert_error(response, 422, "pdf_blockerad")
    _assert_error(_correct(client, imported["import_id"]), 422, "pdf_blockerad")

    assert functions.get_pdf_content(_person_hash(), imported["intyg_id"])[1] == ORIGINAL
    assert functions.count_user_pdfs(_person_hash()) == 1
    assert client.get(f"{PATH}/{imported['import_id']}", headers=_headers()).json["version"] == 1


def test_unavailable_scanner_is_retryable(api, monkeypatch):
    def missing_scanner(*_args, **_kwargs):
        raise FileNotFoundError

    monkeypatch.setattr("functions.pdf.service.scan_pdf_bytes", pdf_scanner.scan_pdf_bytes)
    monkeypatch.setattr(pdf_scanner.subprocess, "run", missing_scanner)
    response = _post(api.test_client())
    _assert_error(response, 503, "skanning_otillganglig", retry=True)
    assert response.headers["Retry-After"] == "30"
    assert not functions.check_pending_user(PERSONNUMMER)


def test_unavailable_database_is_retryable(api, monkeypatch):
    def missing_database():
        raise OperationalError("SELECT", {}, RuntimeError("Anslutningen bröts"))

    monkeypatch.setattr(pdf_storage, "get_engine", missing_database)
    response = _post(api.test_client())
    _assert_error(response, 503, "databas_otillganglig", retry=True)
    assert response.headers["Retry-After"] == "30"
    assert "Anslutningen bröts" not in response.get_data(as_text=True)


def test_failed_pdf_insert_rolls_back_pending_account_and_allows_retry(api, empty_db):
    def fail_insert(_conn, _cursor, statement, _parameters, _context, _executemany):
        if statement.lower().startswith("insert into user_pdfs"):
            raise RuntimeError("Intern testdetalj som ska stanna i backend")

    key = uuid4()
    client = api.test_client()
    event.listen(empty_db, "before_cursor_execute", fail_insert)
    try:
        response = _post(client, key)
    finally:
        event.remove(empty_db, "before_cursor_execute", fail_insert)

    _assert_error(response, 500, "internt_fel")
    assert "Intern testdetalj" not in response.get_data(as_text=True)
    assert not functions.check_pending_user(PERSONNUMMER)
    assert functions.count_user_pdfs(_person_hash()) == 0
    assert _post(client, key).status_code == 201


def test_replacement_updates_only_pdf_and_is_idempotent(api, empty_db):
    client = api.test_client()
    imported = _post(client, anteckning="Utbildningen klar").get_json()
    import_id, pdf_id = imported["import_id"], imported["intyg_id"]
    key = uuid4()

    corrected = _correct(client, import_id, key)
    replayed = _correct(client, import_id, key)

    assert corrected.status_code == replayed.status_code == 200
    assert corrected.get_json() == replayed.get_json()
    assert corrected.get_json()["intyg_id"] == pdf_id
    assert corrected.get_json()["version"] == 2
    assert client.get(f"{PATH}/{import_id}", headers=_headers()).json["version"] == 2
    assert functions.get_pdf_content(_person_hash(), pdf_id) == ("Utbildningsintyg.pdf", CORRECTED)
    with empty_db.connect() as conn:
        pdf = conn.execute(select(functions.user_pdfs_table)).one()
    assert (pdf.note, pdf.categories, pdf.personnummer) == (
        "Utbildningen klar",
        CATEGORY,
        _person_hash(),
    )

    _assert_error(_correct(client, import_id), 409, "versionskonflikt")
    _assert_error(_correct(client, import_id, key, pdf=ORIGINAL), 409, "ateranvand_nyckel")
    assert functions.get_pdf_content(_person_hash(), pdf_id)[1] == CORRECTED


def test_unknown_import_and_deleted_certificate(api):
    client = api.test_client()
    unknown = _correct(client, uuid4())
    _assert_error(unknown, 404, "import_hittades_inte")

    imported = _post(client).get_json()
    assert functions.delete_user_pdf(PERSONNUMMER, imported["intyg_id"])
    deleted = _correct(client, imported["import_id"])
    _assert_error(deleted, 404, "intyg_hittades_inte")


def test_replays_after_account_deletion_return_not_found_without_recreating_data(api):
    client = api.test_client()
    import_key, correction_key = uuid4(), uuid4()
    original = _post(client, import_key)
    assert original.status_code == 201
    import_id = original.get_json()["import_id"]
    assert _correct(client, import_id, correction_key).status_code == 200
    removed, _ = functions.admin_delete_user_account(PERSONNUMMER)
    assert removed

    current = client.get(f"{PATH}/{import_id}", headers=_headers())
    _assert_error(current, 404, "intyg_hittades_inte")
    _assert_error(_post(client, import_key), 404, "intyg_hittades_inte")
    _assert_error(_correct(client, import_id, correction_key), 404, "intyg_hittades_inte")
    _assert_error(_post(client, import_key, intyg=_pdf(CORRECTED)), 409, "ateranvand_nyckel")
    _assert_error(
        _correct(client, import_id, correction_key, pdf=ORIGINAL), 409, "ateranvand_nyckel"
    )
    assert not functions.check_pending_user(PERSONNUMMER)
    assert functions.count_user_pdfs(_person_hash()) == 0


def test_deleted_import_cannot_replace_a_new_pdf_with_recycled_id(api, empty_db):
    client = api.test_client()
    imported = _post(client).get_json()
    pdf_id = imported["intyg_id"]
    assert functions.delete_user_pdf(PERSONNUMMER, pdf_id)
    with empty_db.begin() as conn:
        conn.execute(
            functions.user_pdfs_table.insert().values(
                id=pdf_id,
                personnummer=_person_hash(),
                filename="Annat intyg.pdf",
                content=ORIGINAL,
            )
        )

    _assert_error(_correct(client, imported["import_id"]), 404, "intyg_hittades_inte")
    assert functions.get_pdf_content(_person_hash(), pdf_id) == ("Annat intyg.pdf", ORIGINAL)


def test_simultaneous_imports_with_same_key_create_one_pdf(api):
    key = uuid4()
    barrier = Barrier(2, timeout=10)

    def send(_index):
        with api.test_client() as client:
            barrier.wait()
            return _post(client, key)

    with ThreadPoolExecutor(max_workers=2) as executor:
        responses = list(executor.map(send, range(2)))

    assert sorted(response.status_code for response in responses) == [200, 201]
    assert responses[0].get_json() == responses[1].get_json()
    assert functions.count_user_pdfs(_person_hash()) == 1


def test_staticpool_health_read_waits_until_import_commits(monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "sqlite:///:memory:")
    functions.reset_engine()
    try:
        functions.create_database()
        assert isinstance(functions.get_engine().pool, StaticPool)
        api = create_app(api_key=API_KEY)
        writer_ready = Event()
        release_writer = Event()
        reader_waiting = Event()
        shared_lock = pdf_storage._shared_sqlite_pdf_lock
        original_result = internal_api._result

        class HealthReadLock:
            def __enter__(self):
                if request.path == "/health":
                    reader_waiting.set()
                return shared_lock.__enter__()

            def __exit__(self, *exc):
                return shared_lock.__exit__(*exc)

        def pause_before_commit(*args, **kwargs):
            result = original_result(*args, **kwargs)
            if request.method == "POST":
                writer_ready.set()
                assert release_writer.wait(timeout=10)
            return result

        monkeypatch.setattr(pdf_storage, "_shared_sqlite_pdf_lock", HealthReadLock())
        monkeypatch.setattr(internal_api, "_result", pause_before_commit)

        with ThreadPoolExecutor(max_workers=2) as executor:
            import_future = executor.submit(lambda: _post(api.test_client()))
            try:
                assert writer_ready.wait(timeout=5)
                health_future = executor.submit(lambda: api.test_client().get("/health"))
                assert reader_waiting.wait(timeout=5)
                assert not health_future.done()
            finally:
                release_writer.set()
            imported = import_future.result(timeout=5)
            assert health_future.result(timeout=5).status_code == 200

        assert imported.status_code == 201
        result = imported.get_json()
        current = api.test_client().get(f"{PATH}/{result['import_id']}", headers=_headers())
        assert current.status_code == 200
        assert current.get_json() == result
        assert functions.check_pending_user(PERSONNUMMER)
        assert functions.count_user_pdfs(_person_hash()) == 1
    finally:
        functions.reset_engine()


def test_simultaneous_imports_with_conflicting_identities_create_one_account(api, empty_db):
    barrier = Barrier(2, timeout=10)

    def send(personnummer):
        with api.test_client() as client:
            barrier.wait()
            return _post(client, personnummer=personnummer)

    with ThreadPoolExecutor(max_workers=2) as executor:
        responses = list(executor.map(send, [PERSONNUMMER, OTHER_PERSONNUMMER]))

    assert sorted(response.status_code for response in responses) == [201, 409]
    conflict = next(response for response in responses if response.status_code == 409)
    _assert_error(conflict, 409, "kontokonflikt")
    with empty_db.connect() as conn:
        assert conn.execute(select(functions.pending_users_table)).one().email == EMAIL
        assert conn.execute(select(functions.user_pdfs_table)).one().id > 0


def test_simultaneous_corrections_with_same_version_apply_once(api):
    imported = _post(api.test_client()).get_json()
    barrier = Barrier(2, timeout=10)

    def correct(index):
        with api.test_client() as client:
            barrier.wait()
            return _correct(client, imported["import_id"], pdf=(CORRECTED, ORIGINAL)[index])

    with ThreadPoolExecutor(max_workers=2) as executor:
        responses = list(executor.map(correct, range(2)))

    assert sorted(response.status_code for response in responses) == [200, 409]
    conflict = next(response for response in responses if response.status_code == 409)
    _assert_error(conflict, 409, "versionskonflikt")
    latest = api.test_client().get(f"{PATH}/{imported['import_id']}", headers=_headers())
    assert latest.get_json()["version"] == 2


def test_private_routes_are_absent_from_public_app():
    client = public_app.app.test_client()
    assert client.post(PATH, headers=_headers(uuid4())).status_code == 404
    assert client.get(f"{PATH}/{uuid4()}", headers=_headers()).status_code == 404
    assert client.put(f"{PATH}/{uuid4()}/pdf", headers=_headers(uuid4())).status_code == 404


# Copyright (c) Liam Suorsa and Mika Suorsa
