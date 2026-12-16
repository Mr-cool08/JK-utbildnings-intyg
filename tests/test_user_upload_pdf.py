# Copyright (c) Liam Suorsa and Mika Suorsa
from datetime import date, timedelta
import io

import app
import functions
import pytest
from course_categories import COURSE_CATEGORIES
from werkzeug.http import parse_options_header


def _login_user_and_get_csrf(client):
    with client.session_transaction() as session_data:
        session_data["csrf_token"] = "test-token"
    client.post(
        "/login",
        data={
            "personnummer": "9001011234",
            "password": "secret",
            "csrf_token": "test-token",
        },
    )

    client.get("/dashboard")

    with client.session_transaction() as session_data:
        return session_data.get("csrf_token")


def _future_expiry_date() -> date:
    return date.today() + timedelta(days=365 * 3)


def test_user_can_upload_pdf_from_dashboard(user_db):
    pdf_bytes = b"%PDF-1.4 via upload"
    filename = "Säkerhet på väg %22.pdf"

    with app.app.test_client() as client:
        with client.session_transaction() as session_data:
            session_data["csrf_token"] = "test-token"
        client.post(
            "/login",
            data={
                "personnummer": "9001011234",
                "password": "secret",
                "csrf_token": "test-token",
            },
        )

        client.get("/dashboard")

        with client.session_transaction() as session_data:
            csrf_token = session_data.get("csrf_token")

        response = client.post(
            "/dashboard/ladda-upp",
            data={
                "category": COURSE_CATEGORIES[1][0],
                "certificate": (io.BytesIO(pdf_bytes), filename),
                "certificate_filename": filename,
                "csrf_token": csrf_token,
                "note": "Min anteckning",
            },
            content_type="multipart/form-data",
            follow_redirects=True,
        )

    assert response.status_code == 200

    personnummer_hash = functions.hash_value("9001011234")
    with functions.get_engine().connect() as conn:
        row = conn.execute(
            functions.user_pdfs_table.select().where(
                functions.user_pdfs_table.c.personnummer == personnummer_hash
            )
        ).first()

    assert row is not None
    assert row.filename == filename
    assert row.note == "Min anteckning"
    assert row.expires_on is None

    filename, stored_content = functions.get_pdf_content(personnummer_hash, row.id)
    assert filename == row.filename
    assert stored_content == pdf_bytes


def test_user_can_upload_pdf_with_exact_expiry_date(user_db):
    pdf_bytes = b"%PDF-1.4 via upload"
    future_expiry = _future_expiry_date()

    with app.app.test_client() as client:
        with client.session_transaction() as session_data:
            session_data["csrf_token"] = "test-token"
        client.post(
            "/login",
            data={
                "personnummer": "9001011234",
                "password": "secret",
                "csrf_token": "test-token",
            },
        )

        client.get("/dashboard")

        with client.session_transaction() as session_data:
            csrf_token = session_data.get("csrf_token")

        response = client.post(
            "/dashboard/ladda-upp",
            data={
                "category": COURSE_CATEGORIES[1][0],
                "certificate": (io.BytesIO(pdf_bytes), "intyg.pdf"),
                "csrf_token": csrf_token,
                "expiry_mode": "date",
                "expiry_date": future_expiry.isoformat(),
            },
            content_type="multipart/form-data",
            follow_redirects=True,
        )

    assert response.status_code == 200

    personnummer_hash = functions.hash_value("9001011234")
    with functions.get_engine().connect() as conn:
        row = conn.execute(
            functions.user_pdfs_table.select().where(
                functions.user_pdfs_table.c.personnummer == personnummer_hash
            )
        ).first()

    assert row is not None
    assert row.expires_on == future_expiry


def test_user_upload_stores_300_character_multiline_note(user_db):
    pdf_bytes = b"%PDF-1.4 via upload"
    note = "Gällande utbildning för arbete på väg.\n".ljust(299, "å") + "🚧"
    personnummer_hash = functions.hash_value("9001011234")

    with app.app.test_client() as client:
        csrf_token = _login_user_and_get_csrf(client)
        response = client.post(
            "/dashboard/ladda-upp",
            data={
                "category": COURSE_CATEGORIES[1][0],
                "certificate": (io.BytesIO(pdf_bytes), "intyg.pdf"),
                "note": note.replace("\n", "\r\n"),
                "csrf_token": csrf_token,
            },
            content_type="multipart/form-data",
            headers={"X-Requested-With": "XMLHttpRequest"},
        )

    assert response.status_code == 200
    assert response.get_json() == {"redirect_url": "/dashboard"}
    [certificate] = functions.get_user_pdfs(personnummer_hash)
    assert certificate["note"] == note
    assert functions.get_pdf_content(personnummer_hash, certificate["id"]) == (
        "intyg.pdf",
        pdf_bytes,
    )


@pytest.mark.parametrize("ajax", [True, False])
def test_user_upload_explains_note_length_limit(user_db, ajax):
    headers = {"X-Requested-With": "XMLHttpRequest"} if ajax else {}
    with app.app.test_client() as client:
        csrf_token = _login_user_and_get_csrf(client)
        response = client.post(
            "/dashboard/ladda-upp",
            data={
                "category": COURSE_CATEGORIES[0][0],
                "certificate": (io.BytesIO(b"%PDF-1.4 test"), "intyg.pdf"),
                "csrf_token": csrf_token,
                "note": "å" * 301,
            },
            headers=headers,
            follow_redirects=not ajax,
        )

    message = "Anteckningen får vara högst 300 tecken."
    if ajax:
        assert response.status_code == 400
        assert response.get_json() == {"fel": message}
    else:
        assert response.status_code == 200
        assert message.encode("utf-8") in response.data
    assert functions.count_user_pdfs(functions.hash_value("9001011234")) == 0


def test_user_checks_filename_before_upload_and_duplicate_cannot_overwrite(user_db):
    personnummer_hash = functions.hash_value("9001011234")
    other_personnummer_hash = functions.hash_value("0001011234")
    category = COURSE_CATEGORIES[0][0]
    filename = "1700000000_Säkerhet på väg.PDF"
    pdf_content = b"%PDF-1.4 original"
    functions.store_pdf_blob(other_personnummer_hash, filename, pdf_content, [category])
    check_url = "/dashboard/ladda-upp/kontrollera-filnamn"

    with app.app.test_client() as client:
        csrf_token = _login_user_and_get_csrf(client)
        check_data = {"filename": filename, "mimetype": "", "csrf_token": csrf_token}
        assert client.post(check_url, json=check_data).status_code == 204
        assert functions.get_user_pdfs(personnummer_hash) == []

        response = client.post(
            "/dashboard/ladda-upp",
            data={
                "category": category,
                "certificate": (io.BytesIO(pdf_content), filename),
                "csrf_token": csrf_token,
            },
        )
        assert response.status_code == 302

        duplicate = client.post(check_url, json=check_data)
        assert duplicate.status_code == 409
        assert duplicate.get_json() == {"fel": "Det finns redan ett intyg med det här filnamnet."}

        response = client.post(
            "/dashboard/ladda-upp",
            data={
                "category": category,
                "certificate": (io.BytesIO(b"%PDF-1.4 duplicate"), filename),
                "csrf_token": csrf_token,
            },
            headers={"X-Requested-With": "XMLHttpRequest"},
        )
        assert response.status_code == 409
        assert response.get_json() == duplicate.get_json()

        [certificate] = functions.get_user_pdfs(personnummer_hash)
        dashboard = client.get("/dashboard")
        assert b'data-editable-name="1700000000_' in dashboard.data
        download = client.get(f"/my_pdfs/{certificate['id']}")
        assert parse_options_header(download.headers["Content-Disposition"]) == (
            "attachment",
            {"filename": filename},
        )
        assert download.data == pdf_content


def test_user_filename_check_requires_login_and_csrf(user_db):
    check_url = "/dashboard/ladda-upp/kontrollera-filnamn"
    with app.app.test_client() as client:
        assert client.post(check_url, json={"filename": "intyg.pdf"}).status_code == 401
        _login_user_and_get_csrf(client)
        response = client.post(check_url, json={"filename": "intyg.pdf"})
        assert response.status_code == 400
        assert response.get_json() == {"fel": app.CSRF_EXPIRED_MESSAGE}
        assert client.post(check_url, json=["intyg.pdf"]).status_code == 400


@pytest.mark.parametrize(
    ("error_text", "expected_message"),
    [
        ("  Filnamnet innehåller ogiltiga tecken.  ", "Filnamnet innehåller ogiltiga tecken."),
        (
            "Syntetisk intern feldetalj",
            "Filen kunde inte laddas upp. Kontrollera filformatet och försök igen.",
        ),
    ],
)
def test_user_filename_check_returns_only_public_errors(
    user_db, monkeypatch, error_text, expected_message
):
    def reject_filename(*args):
        raise ValueError(error_text)

    monkeypatch.setattr(app.pdf, "ensure_pdf_upload_filenames_available", reject_filename)
    with app.app.test_client() as client:
        csrf_token = _login_user_and_get_csrf(client)
        response = client.post(
            "/dashboard/ladda-upp/kontrollera-filnamn",
            json={"csrf_token": csrf_token, "filename": "intyg.pdf"},
        )

    assert response.status_code == 400
    assert response.get_json() == {"fel": expected_message}


@pytest.mark.parametrize(
    "operation, error, status, message",
    [
        ("_resolve_certificate_expiry", ValueError, 400, "Ogiltigt utgångsdatum."),
        (
            "save_pdf_for_user", app.pdf.UploadAccountChanged, 409,
            "Kontot har ändrats. Logga in och försök igen.",
        ),
        (
            "save_pdf_for_user", ValueError, 400,
            "Filen kunde inte laddas upp. Kontrollera filformatet och försök igen.",
        ),
    ],
)
def test_user_upload_hides_internal_errors(user_db, monkeypatch, operation, error, status, message):
    def reject_upload(*args, **kwargs):
        raise error("Syntetisk intern feldetalj")

    monkeypatch.setattr(app, operation, reject_upload)
    with app.app.test_client() as client:
        csrf_token = _login_user_and_get_csrf(client)
        response = client.post(
            "/dashboard/ladda-upp",
            headers={"X-Requested-With": "XMLHttpRequest"},
            data={
                "csrf_token": csrf_token,
                "category": COURSE_CATEGORIES[0][0],
                "certificate": (io.BytesIO(b"%PDF-1.4"), "intyg.pdf"),
            },
        )

    assert response.status_code == status
    assert response.get_json() == {"fel": message}


def test_resolve_certificate_expiry_supports_combined_duration_inputs():
    today = date(2026, 1, 31)

    assert app._resolve_certificate_expiry("none", "", "", "", today=today) is None
    assert app._resolve_certificate_expiry("duration", "", "1", "0", today=today) == date(
        2026,
        2,
        28,
    )
    assert app._resolve_certificate_expiry("duration", "", "6", "2", today=today) == date(
        2028,
        7,
        31,
    )


def test_user_upload_rejects_past_expiry_date(user_db):
    pdf_bytes = b"%PDF-1.4 via upload"

    with app.app.test_client() as client:
        with client.session_transaction() as session_data:
            session_data["csrf_token"] = "test-token"
        client.post(
            "/login",
            data={
                "personnummer": "9001011234",
                "password": "secret",
                "csrf_token": "test-token",
            },
        )

        client.get("/dashboard")

        with client.session_transaction() as session_data:
            csrf_token = session_data.get("csrf_token")

        response = client.post(
            "/dashboard/ladda-upp",
            data={
                "category": COURSE_CATEGORIES[1][0],
                "certificate": (io.BytesIO(pdf_bytes), "intyg.pdf"),
                "csrf_token": csrf_token,
                "expiry_mode": "date",
                "expiry_date": "2020-01-01",
            },
            content_type="multipart/form-data",
            follow_redirects=True,
        )

    assert response.status_code == 200
    assert "Utgångsdatum kan inte vara tidigare än idag.".encode("utf-8") in response.data


def test_user_upload_rejects_request_over_global_limit(user_db, monkeypatch):
    pdf_bytes = b"%PDF-1.4 via upload"

    with app.app.test_client() as client:
        with client.session_transaction() as session_data:
            session_data["csrf_token"] = "test-token"
        client.post(
            "/login",
            data={
                "personnummer": "9001011234",
                "password": "secret",
                "csrf_token": "test-token",
            },
        )

        client.get("/dashboard")

        with client.session_transaction() as session_data:
            csrf_token = session_data.get("csrf_token")

        monkeypatch.setitem(app.app.config, "MAX_CONTENT_LENGTH", 1)
        response = client.post(
            "/dashboard/ladda-upp",
            data={
                "category": COURSE_CATEGORIES[1][0],
                "certificate": (io.BytesIO(pdf_bytes), "intyg.pdf"),
                "csrf_token": csrf_token,
            },
            content_type="multipart/form-data",
            follow_redirects=True,
        )

    assert response.status_code == 200
    assert "Uppladdningen är för stor. Max 50 MB tillåts.".encode("utf-8") in response.data


def test_user_can_update_pdf_metadata_from_dashboard(user_db):
    personnummer_hash = functions.hash_value("9001011234")
    pdf_content = b"%PDF-1.4 redigera"
    future_expiry = _future_expiry_date()
    pdf_id = functions.store_pdf_blob(
        personnummer_hash,
        "1717171717_gammalt_intyg.pdf",
        pdf_content,
        [COURSE_CATEGORIES[0][0]],
    )

    with app.app.test_client() as client:
        csrf_token = _login_user_and_get_csrf(client)

        response = client.post(
            f"/dashboard/intyg/{pdf_id}/uppdatera",
            json={
                "csrf_token": csrf_token,
                "filename": "Nytt intyg.pdf",
                "note": "Uppdaterad anteckning",
                "expiry_mode": "date",
                "expiry_date": future_expiry.isoformat(),
                "expiry_years": "",
                "expiry_months": "",
            },
        )

        download_response = client.get(f"/my_pdfs/{pdf_id}")

    assert response.status_code == 200
    data = response.get_json()
    assert data["meddelande"] == "Intyget har uppdaterats."
    assert data["data"]["filename"] == "Nytt_intyg.pdf"
    assert data["data"]["note"] == "Uppdaterad anteckning"
    assert data["data"]["expires_on"] == future_expiry.isoformat()

    with functions.get_engine().connect() as conn:
        row = conn.execute(
            functions.user_pdfs_table.select().where(functions.user_pdfs_table.c.id == pdf_id)
        ).first()

    assert row is not None
    assert row.filename == "Nytt_intyg.pdf"
    assert row.note == "Uppdaterad anteckning"
    assert row.expires_on == future_expiry

    filename, stored_content = functions.get_pdf_content(personnummer_hash, pdf_id)
    assert filename == "Nytt_intyg.pdf"
    assert stored_content == pdf_content
    assert parse_options_header(download_response.headers["Content-Disposition"]) == (
        "attachment",
        {"filename": "Nytt_intyg.pdf"},
    )


def test_user_can_clear_pdf_expiry_date_from_dashboard(user_db):
    personnummer_hash = functions.hash_value("9001011234")
    future_expiry = _future_expiry_date()
    pdf_id = functions.store_pdf_blob(
        personnummer_hash,
        "expires.pdf",
        b"%PDF-1.4 expires",
        [COURSE_CATEGORIES[0][0]],
        note="Behåll anteckning",
        expires_on=future_expiry,
    )

    with app.app.test_client() as client:
        csrf_token = _login_user_and_get_csrf(client)

        response = client.post(
            f"/dashboard/intyg/{pdf_id}/uppdatera",
            json={
                "csrf_token": csrf_token,
                "filename": "expires.pdf",
                "note": "Behåll anteckning",
                "expiry_mode": "none",
                "expiry_date": "",
                "expiry_years": "",
                "expiry_months": "",
            },
        )

    assert response.status_code == 200
    data = response.get_json()
    assert data["data"]["expires_on"] is None

    with functions.get_engine().connect() as conn:
        row = conn.execute(
            functions.user_pdfs_table.select().where(functions.user_pdfs_table.c.id == pdf_id)
        ).first()

    assert row is not None
    assert row.expires_on is None


def test_user_can_update_pdf_metadata_with_unchanged_expired_date(user_db):
    personnummer_hash = functions.hash_value("9001011234")
    expired_date = date.today() - timedelta(days=30)
    pdf_id = functions.store_pdf_blob(
        personnummer_hash,
        "utgatt.pdf",
        b"%PDF-1.4 expired",
        [COURSE_CATEGORIES[0][0]],
        note="Gammal anteckning",
        expires_on=expired_date,
    )

    with app.app.test_client() as client:
        csrf_token = _login_user_and_get_csrf(client)

        response = client.post(
            f"/dashboard/intyg/{pdf_id}/uppdatera",
            json={
                "csrf_token": csrf_token,
                "filename": "utgatt.pdf",
                "note": "Ny anteckning",
                "expiry_mode": "date",
                "expiry_date": expired_date.isoformat(),
                "expiry_years": "",
                "expiry_months": "",
            },
        )

    assert response.status_code == 200
    assert response.get_json()["data"]["expires_on"] == expired_date.isoformat()

    with functions.get_engine().connect() as conn:
        row = conn.execute(
            functions.user_pdfs_table.select().where(functions.user_pdfs_table.c.id == pdf_id)
        ).first()

    assert row is not None
    assert row.note == "Ny anteckning"
    assert row.expires_on == expired_date


def test_user_update_pdf_rejects_invalid_filename(user_db):
    personnummer_hash = functions.hash_value("9001011234")
    pdf_id = functions.store_pdf_blob(
        personnummer_hash,
        "gammalt.pdf",
        b"%PDF-1.4 invalid-name",
        [COURSE_CATEGORIES[0][0]],
    )

    with app.app.test_client() as client:
        csrf_token = _login_user_and_get_csrf(client)

        response = client.post(
            f"/dashboard/intyg/{pdf_id}/uppdatera",
            json={
                "csrf_token": csrf_token,
                "filename": "!!!",
                "note": "",
                "expiry_mode": "none",
                "expiry_date": "",
                "expiry_years": "",
                "expiry_months": "",
            },
        )

    assert response.status_code == 400
    assert response.get_json()["fel"] == "Intygsnamnet innehåller inga tillåtna tecken."


def test_user_can_update_note_without_renaming_pdf(user_db):
    personnummer_hash = functions.hash_value("9001011234")
    filename = "Säkerhet på väg.pdf"
    note = "Gällande utbildning för arbete på väg.\n".ljust(300, "å")
    pdf_id = functions.store_pdf_blob(
        personnummer_hash,
        filename,
        b"%PDF-1.4 long-note",
        [COURSE_CATEGORIES[0][0]],
    )

    with app.app.test_client() as client:
        csrf_token = _login_user_and_get_csrf(client)
        url = f"/dashboard/intyg/{pdf_id}/uppdatera"
        payload = {
            "csrf_token": csrf_token,
            "filename": "Säkerhet på väg",
            "expiry_mode": "none",
        }
        too_long = client.post(url, json={**payload, "note": note + "å"})
        response = client.post(url, json={**payload, "note": note})

    assert too_long.status_code == 400
    assert too_long.get_json()["fel"] == "Anteckningen får vara högst 300 tecken."
    assert response.status_code == 200
    assert response.get_json()["data"]["filename"] == filename
    stored = functions.get_pdf_metadata(personnummer_hash, pdf_id)
    assert stored["filename"] == filename
    assert stored["note"] == note


def test_user_update_pdf_rejects_non_string_metadata_fields(user_db):
    personnummer_hash = functions.hash_value("9001011234")
    pdf_id = functions.store_pdf_blob(
        personnummer_hash,
        "gammalt.pdf",
        b"%PDF-1.4 invalid-types",
        [COURSE_CATEGORIES[0][0]],
    )
    invalid_fields = (
        ("filename", ["gammalt.pdf"], "Intygsnamnet måste anges som text."),
        ("note", ["inte text"], "Anteckningen måste anges som text."),
        ("expiry_date", ["2029-06-17"], "Utgångsdatum måste anges som text."),
        ("expiry_months", ["3"], "Antal månader måste anges som text."),
        ("expiry_years", ["1"], "Antal år måste anges som text."),
    )

    with app.app.test_client() as client:
        csrf_token = _login_user_and_get_csrf(client)

        for field_name, field_value, expected_error in invalid_fields:
            response = client.post(
                f"/dashboard/intyg/{pdf_id}/uppdatera",
                json={
                    "csrf_token": csrf_token,
                    "filename": "gammalt.pdf",
                    "note": "",
                    "expiry_mode": "none",
                    "expiry_date": "",
                    "expiry_years": "",
                    "expiry_months": "",
                    field_name: field_value,
                },
            )

            assert response.status_code == 400
            assert response.get_json()["fel"] == expected_error


def test_user_update_pdf_rejects_past_expiry_date(user_db):
    personnummer_hash = functions.hash_value("9001011234")
    pdf_id = functions.store_pdf_blob(
        personnummer_hash,
        "gammalt.pdf",
        b"%PDF-1.4 past-expiry",
        [COURSE_CATEGORIES[0][0]],
    )

    with app.app.test_client() as client:
        csrf_token = _login_user_and_get_csrf(client)

        response = client.post(
            f"/dashboard/intyg/{pdf_id}/uppdatera",
            json={
                "csrf_token": csrf_token,
                "filename": "gammalt",
                "note": "",
                "expiry_mode": "date",
                "expiry_date": "2020-01-01",
                "expiry_years": "",
                "expiry_months": "",
            },
        )

    assert response.status_code == 400
    assert response.get_json()["fel"] == "Utgångsdatum kan inte vara tidigare än idag."


def test_user_update_pdf_hides_unrecognized_validation_errors(user_db, monkeypatch):
    personnummer_hash = functions.hash_value("9001011234")
    pdf_id = functions.store_pdf_blob(
        personnummer_hash, "intyg.pdf", b"%PDF-1.4", [COURSE_CATEGORIES[0][0]]
    )

    def reject_filename(*args):
        raise ValueError("Syntetisk intern feldetalj")

    monkeypatch.setattr(app.pdf, "build_editable_pdf_filename", reject_filename)
    with app.app.test_client() as client:
        csrf_token = _login_user_and_get_csrf(client)
        response = client.post(
            f"/dashboard/intyg/{pdf_id}/uppdatera",
            json={"csrf_token": csrf_token, "filename": "nytt-intyg.pdf"},
        )

    assert response.status_code == 400
    assert response.get_json() == {"fel": "Ogiltig begäran."}
    assert functions.get_pdf_content(personnummer_hash, pdf_id)[0] == "intyg.pdf"


def test_user_update_pdf_rejects_duplicate_filename(user_db):
    personnummer_hash = functions.hash_value("9001011234")
    categories = [COURSE_CATEGORIES[0][0]]
    pdf_id = functions.store_pdf_blob(personnummer_hash, "intyg.pdf", b"%PDF-1.4", categories)
    functions.store_pdf_blob(personnummer_hash, "annat.pdf", b"%PDF-1.4 annat", categories)

    with app.app.test_client() as client:
        csrf_token = _login_user_and_get_csrf(client)
        response = client.post(
            f"/dashboard/intyg/{pdf_id}/uppdatera",
            json={"csrf_token": csrf_token, "filename": "annat.pdf"},
        )

    assert response.status_code == 409
    assert response.get_json() == {"fel": "Det finns redan ett intyg med det här filnamnet."}
    assert functions.get_pdf_content(personnummer_hash, pdf_id)[0] == "intyg.pdf"


def test_user_update_pdf_requires_valid_csrf(user_db):
    personnummer_hash = functions.hash_value("9001011234")
    pdf_id = functions.store_pdf_blob(
        personnummer_hash,
        "gammalt.pdf",
        b"%PDF-1.4 csrf",
        [COURSE_CATEGORIES[0][0]],
    )

    with app.app.test_client() as client:
        _login_user_and_get_csrf(client)

        response = client.post(
            f"/dashboard/intyg/{pdf_id}/uppdatera",
            json={
                "csrf_token": "fel-token",
                "filename": "gammalt",
                "note": "",
                "expiry_mode": "none",
                "expiry_date": "",
                "expiry_years": "",
                "expiry_months": "",
            },
        )

    assert response.status_code == 400
    assert response.get_json()["fel"] == app.CSRF_EXPIRED_MESSAGE


def test_user_update_pdf_requires_login(user_db):
    personnummer_hash = functions.hash_value("9001011234")
    pdf_id = functions.store_pdf_blob(
        personnummer_hash,
        "gammalt.pdf",
        b"%PDF-1.4 auth",
        [COURSE_CATEGORIES[0][0]],
    )

    with app.app.test_client() as client:
        response = client.post(
            f"/dashboard/intyg/{pdf_id}/uppdatera",
            json={
                "csrf_token": "saknas",
                "filename": "gammalt",
                "note": "",
                "expiry_mode": "none",
                "expiry_date": "",
                "expiry_years": "",
                "expiry_months": "",
            },
        )

    assert response.status_code == 401
    assert response.get_json()["fel"] == "Du måste vara inloggad för att uppdatera intyg."


def test_user_cannot_update_another_users_pdf(user_db):
    other_hash = functions.hash_value("0001011234")
    pdf_id = functions.store_pdf_blob(
        other_hash,
        "annans-intyg.pdf",
        b"%PDF-1.4 foreign",
        [COURSE_CATEGORIES[0][0]],
    )

    with app.app.test_client() as client:
        csrf_token = _login_user_and_get_csrf(client)

        response = client.post(
            f"/dashboard/intyg/{pdf_id}/uppdatera",
            json={
                "csrf_token": csrf_token,
                "filename": "mitt-intyg",
                "note": "Test",
                "expiry_mode": "none",
                "expiry_date": "",
                "expiry_years": "",
                "expiry_months": "",
            },
        )

    assert response.status_code == 404
    assert response.get_json()["fel"] == "Intyget kunde inte hittas."
