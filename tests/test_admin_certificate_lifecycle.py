from conftest import bind_test_admin_session
from concurrent.futures import ThreadPoolExecutor
from datetime import date
from io import BytesIO
import re
from threading import Barrier
from uuid import uuid4

import pytest
from sqlalchemy import select

import app
import functions
import internal_api
from course_categories import COURSE_CATEGORIES
from functions.admin_panel import certificates as certificate_routes
from functions.database import (
    admin_audit_log_table,
    certificate_import_errors_table,
    certificate_imports_table,
    companies_table,
    company_users_table,
    supervisor_connections_table,
    user_pdfs_table,
)
from functions.pdf import service as pdf_service
from functions.security import CSRF_SESSION_KEY


PERSONNUMMER = "19900101-0001"
OTHER_PERSONNUMMER = "19900101-0002"
CATEGORY = COURSE_CATEGORIES[0][0]
OTHER_CATEGORY = COURSE_CATEGORIES[1][0]
CONTENT = b"%PDF-1.4 original"


def _client():
    client = app.app.test_client()
    client.environ_base["HTTP_X_CSRF_TOKEN"] = "test-certificate-workflow-token"
    with client.session_transaction() as session:
        bind_test_admin_session(session, "Intygstest")
        session[CSRF_SESSION_KEY] = "test-certificate-workflow-token"
    return client


def _owner(personnummer=PERSONNUMMER):
    return functions.hash_value(functions.normalize_personnummer(personnummer))


def _pdf_id(filename="Första intyg.pdf", personnummer=PERSONNUMMER):
    return functions.store_pdf_blob(_owner(personnummer), filename, CONTENT, [CATEGORY])


def _link(pdf_id):
    return f"/admin/intyg/{pdf_id}"


def test_certificate_upload_form_uses_list_route_under_application_prefix(empty_db):
    with _client() as client:
        response = client.get("/admin/intyg", environ_overrides={"SCRIPT_NAME": "/intern"})

    assert response.status_code == 200
    body = response.get_data(as_text=True)
    assert 'action="/intern/admin"' in body
    assert 'data-certificate-list-url="/intern/admin/intyg"' in body


@pytest.mark.parametrize(
    ("path", "operation", "request_body", "message"),
    [
        ("/admin", "upload_certificates", {"data": {}}, "Felaktiga användardata."),
        (
            "/admin/api/intyg/verifiera",
            "hash_value",
            {"json": {"personnummer": PERSONNUMMER}},
            "Ange ett svenskt personnummer.",
        ),
        (
            "/admin/api/radera-pdf",
            "delete_admin_certificate",
            {"json": {"personnummer": PERSONNUMMER, "pdf_id": 1, "bekrafta": True}},
            "Kontrollera uppgifterna och försök igen.",
        ),
        (
            "/admin/api/uppdatera-pdf",
            "update_admin_certificate",
            {"json": {"personnummer": PERSONNUMMER, "pdf_id": 1, "categories": [CATEGORY]}},
            "Kontrollera uppgifterna och försök igen.",
        ),
    ],
)
def test_certificate_api_uses_public_error_messages_for_unexpected_value_errors(
    empty_db, monkeypatch, caplog, path, operation, request_body, message
):
    internal_details = "Syntetisk intern feldetalj"

    def fail(*_args, **_kwargs):
        raise ValueError(internal_details)

    monkeypatch.setattr(certificate_routes, operation, fail)
    with _client() as client:
        response = client.post(path, **request_body)

    assert response.status_code == 400
    assert response.get_json() == {"status": "error", "message": message}
    assert "ValueError" in caplog.text
    assert internal_details not in caplog.text


def test_certificate_api_preserves_approved_validation_messages(empty_db):
    with _client() as client:
        upload = client.post("/admin", data={})
        delete = client.post(
            "/admin/api/radera-pdf",
            json={"personnummer": PERSONNUMMER, "pdf_id": 0, "bekrafta": True},
        )

    assert upload.status_code == delete.status_code == 400
    assert upload.get_json()["message"] == "Ange ett giltigt namn med högst 200 tecken."
    assert delete.get_json()["message"] == "Ogiltigt intygs- eller konto-ID."


@pytest.mark.parametrize(
    ("details", "message"),
    [
        (
            "Intygets mottagare har ändrats. Ladda om sidan.",
            "Intygets mottagare har ändrats. Ladda om sidan.",
        ),
        ("Syntetisk intern feldetalj", "Intyget har ändrats. Ladda om sidan."),
    ],
)
def test_certificate_api_only_shows_approved_conflict_messages(
    empty_db, monkeypatch, details, message
):
    def fail(*_args, **_kwargs):
        raise certificate_routes.PdfVersionConflict(details)

    monkeypatch.setattr(certificate_routes, "update_admin_certificate", fail)
    with _client() as client:
        response = client.post(
            "/admin/api/uppdatera-pdf",
            json={"personnummer": PERSONNUMMER, "pdf_id": 1, "categories": [CATEGORY]},
        )

    assert response.status_code == 409
    assert response.get_json() == {"status": "error", "message": message}


def test_certificate_list_filters_and_paginates_on_server(empty_db):
    certificate_ids = [_pdf_id(f"Gemensam kurs {i:02}.pdf") for i in range(27)]
    other = _pdf_id("Annan kurs.pdf")

    with _client() as client:
        first = client.post("/admin/intyg", data={"sok": "Gemensam kurs", "sortering": "namn"})
        second = client.post(
            "/admin/intyg", data={"sok": "Gemensam kurs", "sortering": "namn", "sida": "2"}
        )
        certificate_url = _link(certificate_ids[-1])
        target = re.search(
            rf'href="({certificate_url}\?lista=([^"]+))"', second.get_data(as_text=True)
        )
        assert target is not None
        detail = client.get(target[1])
        assert detail.status_code == 200
        assert f'href="/admin/intyg?lista={target[2]}"' in detail.get_data(as_text=True)
        returned = client.get(f"/admin/intyg?lista={target[2]}")
        invalid = client.post("/admin/intyg", data={"uppladdat_fran": "2025-02-31"})
        direct = client.get("/admin/intyg?status=utgangna")

    assert first.status_code == second.status_code == direct.status_code == 200
    assert invalid.status_code == 400
    assert first.data.count(b"Gemensam kurs") == 26  # Formulärvärde och 25 rader.
    assert _link(other).encode() not in first.data
    assert b"Gemensam kurs 25.pdf" in second.data
    assert b"Gemensam kurs 26.pdf" in second.data
    assert b"Gemensam kurs 00.pdf" not in second.data
    assert returned.status_code == 200
    assert b'value="Gemensam kurs"' in returned.data
    assert b"Gemensam kurs 26.pdf" in returned.data
    assert b"Gemensam kurs 00.pdf" not in returned.data
    assert b'selected>Filnamn' in returned.data
    assert b"Gemensam kurs 00.pdf" not in direct.data


def test_certificate_list_filters_by_inclusive_expiry_and_restores_range(empty_db):
    certificate_ids = {}
    for day in (4, 5, 6, 7):
        certificate_ids[day] = functions.store_pdf_blob(
            _owner(), f"Syntetisk giltighet {day}.pdf", CONTENT, [CATEGORY],
            expires_on=date(2031, 12, day),
        )
    _pdf_id("Syntetisk giltighet utan slutdatum.pdf")
    filters = {
        "sok": "Syntetisk giltighet",
        "giltighet_fran": "2031-12-05",
        "giltighet_till": "2031-12-06",
    }

    with _client() as client:
        listing = client.post("/admin/intyg", data=filters)
        assert listing.status_code == 200
        certificate_url = _link(certificate_ids[5])
        target = re.search(
            rf'href="({certificate_url}\?lista=([^"]+))"', listing.get_data(as_text=True)
        )
        assert target is not None
        return_url = f"/admin/intyg?lista={target[2]}"
        assert f'href="{return_url}"' in client.get(target[1]).get_data(as_text=True)
        returned = client.get(return_url)
        inverted = client.post("/admin/intyg", data={**filters, "giltighet_fran": "2031-12-07"})

    assert returned.status_code == 200
    html = returned.get_data(as_text=True)
    assert 'name="giltighet_fran" value="2031-12-05"' in html
    assert 'name="giltighet_till" value="2031-12-06"' in html
    assert "Syntetisk giltighet 5.pdf" in html
    assert "Syntetisk giltighet 6.pdf" in html
    assert "Syntetisk giltighet 4.pdf" not in html
    assert "Syntetisk giltighet 7.pdf" not in html
    assert "Syntetisk giltighet utan slutdatum.pdf" not in html
    assert inverted.status_code == 400
    assert "Slutdatum från får inte vara senare än slutdatum till." in inverted.get_data(as_text=True)


def test_certificate_list_filters_by_links_with_legacy_hashed_email(empty_db):
    matching = _pdf_id("Företagets intyg.pdf")
    other = _pdf_id("Annan mottagare.pdf", OTHER_PERSONNUMMER)
    address = "foretagskonto@example.invalid"
    with empty_db.begin() as conn:
        company = conn.execute(
            companies_table.insert().values(name="Syntetisk verkstad", orgnr="5560000028")
        )
        conn.execute(
            company_users_table.insert().values(
                name="Kontakt för test",
                email=address,
                role="foretagskonto",
                company_id=company.inserted_primary_key[0],
            )
        )
        conn.execute(
            supervisor_connections_table.insert().values(
                supervisor_email=functions.hash_value(address), user_personnummer=_owner()
            )
        )

    with _client() as client:
        response = client.post("/admin/intyg", data={"foretag": "556000-0028"})
    assert response.status_code == 200
    assert f'href="{_link(matching)}?lista='.encode() in response.data
    assert _link(other).encode() not in response.data


def test_certificate_metadata_preview_download_and_confirmed_delete(empty_db):
    pdf_id = _pdf_id()
    link = _link(pdf_id)
    with _client() as client:
        assert client.head(f"{link}/pdf").status_code == 200
        before = client.get(f"{link}/pdf")
        assert before.mimetype == "application/pdf"
        assert before.data == CONTENT
        assert before.headers["Content-Disposition"].startswith("inline")
        assert "no-store" in before.headers["Cache-Control"]
        assert (
            client.get(f"{link}/pdf?ladda_ned=1")
            .headers["Content-Disposition"]
            .startswith("attachment")
        )

        response = client.post(
            link,
            data={
                "atgard": "metadata",
                "namn": "Nytt namn",
                "anteckning": "Testanteckning",
                "giltigt_till": "2031-12-01",
                "kategorier": OTHER_CATEGORY,
            },
        )
        assert response.status_code == 303
        assert response.headers["Location"] == link
        detail = client.get(link)
        assert detail.status_code == 200
        assert b"Nytt_namn.pdf" in detail.data

        rejected = client.post(link, data={
            "atgard": "metadata", "namn": "Utkast efter validering",
            "anteckning": "Utkastets anteckning", "giltigt_till": "2031-02-31",
            "kategorier": CATEGORY,
        })
        assert rejected.status_code == 400
        assert b'<details class="panel" open>' in rejected.data
        assert b'value="Utkast efter validering"' in rejected.data
        assert "Utkastets anteckning" in rejected.get_data(as_text=True)

        with empty_db.connect() as conn:
            stored = conn.execute(select(user_pdfs_table)).one()
            assert (
                stored.id,
                stored.categories,
                stored.expires_on,
                stored.note,
                stored.content,
            ) == (
                pdf_id,
                OTHER_CATEGORY,
                date(2031, 12, 1),
                "Testanteckning",
                CONTENT,
            )
        assert client.post(link, data={"atgard": "radera"}).status_code == 400
        assert client.get(link).status_code == 200
        assert client.post(link, data={"atgard": "radera", "bekrafta": "ja"}).status_code == 303
        assert client.get(link).status_code == 404

    with empty_db.connect() as conn:
        rows = conn.execute(
            select(admin_audit_log_table).order_by(admin_audit_log_table.c.id)
        ).all()
    assert [(row.admin, row.action) for row in rows] == [
        ("Intygstest", "förhandsgranskade intyg"),
        ("Intygstest", "laddade ner intyg"),
        ("Intygstest", "uppdaterade intyg"),
        ("Intygstest", "raderade intyg"),
    ]
    assert rows[0].admin_account_id is not None
    assert rows[0].admin_account_id == rows[1].admin_account_id
    assert rows[0].details == rows[1].details == f"intyg={pdf_id}"
    assert app.app.test_client().get(f"{link}/pdf").status_code == 302


def test_certificate_recipient_correction_requires_matching_account_and_reason(empty_db):
    pdf_id = _pdf_id()
    email = "ny-mottagare@example.invalid"
    assert functions.admin_create_user(email, "Ny testmottagare", OTHER_PERSONNUMMER)
    payload = {
        "atgard": "flytta",
        "personnummer": OTHER_PERSONNUMMER,
        "epost": email,
        "skal": "fel-mottagare",
        "bekrafta": "ja",
    }
    with _client() as client:
        assert client.post(_link(pdf_id), data=payload | {"skal": ""}).status_code == 400
        assert (
            client.post(_link(pdf_id), data=payload | {"epost": "fel@example.invalid"}).status_code
            == 409
        )
        assert client.post(_link(pdf_id), data=payload).status_code == 303

    assert functions.get_pdf_content(_owner(), pdf_id) is None
    assert functions.get_pdf_content(_owner(OTHER_PERSONNUMMER), pdf_id) is not None
    with empty_db.connect() as conn:
        audit = conn.execute(select(admin_audit_log_table)).one()
        assert audit.action == "rättade intygets mottagare"
        assert "Fel mottagare angavs" in audit.details
        assert OTHER_PERSONNUMMER not in audit.details
        assert email not in audit.details


@pytest.fixture
def imported_pdf():
    api_key = uuid4().hex
    api = internal_api.create_app(api_key=api_key)
    headers = {"Authorization": f"Bearer {api_key}", "Idempotency-Key": str(uuid4())}
    with api.test_client() as client:
        result = client.post(
            "/internt/v1/intyg",
            headers=headers,
            data={
                "namn": "Testimport",
                "epost": "import@example.invalid",
                "personnummer": PERSONNUMMER,
                "kategori": CATEGORY,
                "intyg": (BytesIO(CONTENT), "Importerat intyg.pdf"),
            },
        )
    assert result.status_code == 201
    return api, headers, result.get_json()


def _replacement(content, version):
    return {"atgard": "ersatt", "version": str(version), "pdf": (BytesIO(content), "Ny.pdf")}


def test_imported_certificate_replacement_preserves_pdf_id_and_api_contract(empty_db, request):
    api, headers, imported = request.getfixturevalue("imported_pdf")
    pdf_id = imported["intyg_id"]
    import_path = f"/internt/v1/intyg/{imported['import_id']}"
    updated = b"%PDF-1.4 Updated"
    with _client() as client:
        assert client.post(_link(pdf_id), data=_replacement(updated, 1)).status_code == 303
        assert client.post(_link(pdf_id), data=_replacement(CONTENT, 1)).status_code == 409
        assert client.get(f"{_link(pdf_id)}/pdf").data == updated
    with api.test_client() as client:
        result = client.get(import_path, headers=headers).get_json()
    assert result["intyg_id"] == pdf_id
    assert result["version"] == 2
    assert result["import_id"] == imported["import_id"]

    with _client() as client:
        assert (
            client.post(_link(pdf_id), data={"atgard": "radera", "bekrafta": "ja"}).status_code
            == 303
        )
    with api.test_client() as client:
        deleted = client.get(import_path, headers=headers)
    assert deleted.status_code == 404
    assert deleted.get_json()["fel"]["kod"] == "intyg_hittades_inte"
    with empty_db.connect() as conn:
        assert conn.scalar(select(certificate_imports_table.c.pdf_id)) == pdf_id


def test_internal_and_admin_replacement_serialize_on_postgres(
    postgres_admin_db, monkeypatch, request
):
    api, headers, imported = request.getfixturevalue("imported_pdf")
    pdf_id = imported["intyg_id"]
    import_path = f"/internt/v1/intyg/{imported['import_id']}"
    barrier = Barrier(2, timeout=10)
    original_scan = pdf_service._read_upload_pdf

    def scan_then_race(*args):
        content = original_scan(*args)
        barrier.wait()
        return content

    monkeypatch.setattr(pdf_service, "_read_upload_pdf", scan_then_race)
    admin_content, internal_content = b"%PDF-1.4 Admin", b"%PDF-1.4 Internal"

    def admin_replace():
        with _client() as client:
            return client.post(_link(pdf_id), data=_replacement(admin_content, 1))

    def internal_replace():
        with api.test_client() as client:
            return client.put(
                f"{import_path}/pdf",
                headers=headers | {"Idempotency-Key": str(uuid4())},
                data={
                    "forvantad_version": "1",
                    "intyg": (BytesIO(internal_content), "Ny PDF.pdf"),
                },
            )

    with ThreadPoolExecutor(max_workers=2) as workers:
        admin_request = workers.submit(admin_replace)
        internal_request = workers.submit(internal_replace)
        statuses = (
            admin_request.result(timeout=20).status_code,
            internal_request.result(timeout=20).status_code,
        )

    assert statuses in {(303, 409), (409, 200)}
    with postgres_admin_db.connect() as conn:
        result = conn.execute(select(certificate_imports_table)).one()
        pdf = conn.execute(select(user_pdfs_table)).one()
    assert (result.version, result.pdf_id, pdf.id) == (2, pdf_id, pdf_id)
    assert pdf.content == (admin_content if statuses[0] == 303 else internal_content)


def test_integration_worklist_shows_import_status_and_sanitized_errors(empty_db, request):
    api, headers, imported = request.getfixturevalue("imported_pdf")
    with api.test_client() as client:
        assert client.post("/internt/v1/intyg").status_code == 401
        bad = client.post(
            "/internt/v1/intyg",
            headers=headers,
            data={
                "namn": "Enskild person",
                "epost": "person@example.invalid",
                "personnummer": PERSONNUMMER,
                "intyg": (BytesIO(CONTENT), "bad-category.pdf"),
                "kategori": "finns-inte",
            },
        )
        assert bad.status_code == 400
    with _client() as client:
        result = client.post("/admin/integrationer", data={"sok": imported["import_id"]})
    assert result.status_code == 200
    html = result.get_data(as_text=True)
    assert "Importerat intyg.pdf" in html
    assert "Version 1" in html and "Köad" in html
    assert "Ett importfält hade ogiltigt innehåll." in html
    assert "Enskild person" not in html and "person@example.invalid" not in html
    assert PERSONNUMMER not in html
    with empty_db.connect() as conn:
        reported = conn.execute(select(certificate_import_errors_table)).one()
    assert reported.code == "ogiltigt_falt" and reported.count == 1


# Copyright (c) Liam Suorsa and Mika Suorsa
