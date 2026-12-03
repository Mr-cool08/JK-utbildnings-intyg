from conftest import bind_test_admin_session
from concurrent.futures import ThreadPoolExecutor
from datetime import date
from threading import Barrier

import pytest
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError

import functions
from app import app
from course_categories import COURSE_CATEGORIES
from functions import table_admin
from functions.admin_panel import advanced
from functions.database import organization_link_requests_table


@pytest.fixture
def advanced_client(empty_db):
    with app.test_client() as client:
        with client.session_transaction() as session:
            bind_test_admin_session(session, "testadmin")
            session["csrf_token"] = "test-token"
        yield client


def _company(engine, name="Exempelbolaget", orgnr="5561234567"):
    with engine.begin() as conn:
        return conn.execute(
            functions.companies_table.insert().values(name=name, orgnr=orgnr)
        ).inserted_primary_key[0]


@pytest.mark.parametrize("operation, method, suffix, message", [
    ("fetch_table_rows", "GET", "", "Kunde inte läsa poster. Försök igen."),
    ("update_table_row", "PUT", "/1", "Det gick inte att spara posten. Försök igen."),
])
def test_advanced_hides_unexpected_internal_errors(
    advanced_client, monkeypatch, operation, method, suffix, message,
):
    def fail_service(*args, **kwargs):
        raise ValueError("Syntetisk intern feldetalj")

    monkeypatch.setattr(advanced, operation, fail_service)
    response = advanced_client.open(
        f"/admin/advanced/api/rows/companies{suffix}",
        method=method,
        json={"revision": "0" * 64, "values": {"name": "Testbolag"}},
        headers={"X-CSRF-Token": "test-token"},
    )
    assert response.status_code == 503
    assert response.get_json() == {"status": "error", "message": message}


@pytest.mark.parametrize(
    ("error_text", "expected"),
    [
        ("Syntetisk intern feldetalj", "Kontrollera uppgifterna och försök igen."),
        ("Ange text i fältet företagsnamn.", "Ange text i fältet företagsnamn."),
    ],
)
def test_advanced_update_returns_approved_input_errors(
    advanced_client, monkeypatch, error_text, expected,
):
    def reject_update(*args, **kwargs):
        raise table_admin.AdvancedInputError(error_text)

    monkeypatch.setattr(advanced, "update_table_row", reject_update)
    response = advanced_client.put(
        "/admin/advanced/api/rows/companies/1",
        json={"revision": "0" * 64, "values": {"name": "Testbolag"}},
        headers={"X-CSRF-Token": "test-token"},
    )

    assert response.status_code == 400
    assert response.get_json() == {"status": "error", "message": expected}


def test_advanced_search_and_writes_require_csrf_and_validate_filters(advanced_client, empty_db):
    first = _company(empty_db, "Testexempel A%_", "5561234567")
    second = _company(empty_db, "Testexempel B", "5561234568")
    endpoint = "/admin/advanced/api/rows/companies"
    token = {"X-CSRF-Token": "test-token"}
    first_page = advanced_client.get(f"{endpoint}?limit=1&sort=name&direction=desc")
    assert first_page.status_code == 200
    assert first_page.get_json()["has_next"] is True
    assert first_page.get_json()["rows"][0]["id"] == second
    second_page = advanced_client.get(f"{endpoint}?limit=1&page=2&sort=name&direction=desc")
    assert second_page.get_json()["has_next"] is False
    row, = second_page.get_json()["rows"]
    assert row["id"] == first
    assert advanced_client.get(f"{endpoint}?limit=101").status_code == 400
    assert advanced_client.get(f"{endpoint}?sort=updated_at").status_code == 400
    assert advanced_client.get(f"{endpoint}?sok=Testexempel").status_code == 400

    search_url = f"{endpoint}/sok"
    assert advanced_client.post(search_url, json={"search": "%_"}).status_code == 400
    match = advanced_client.post(search_url, json={"search": "%_"}, headers=token)
    assert match.status_code == 200
    assert [item["id"] for item in match.get_json()["rows"]] == [first]
    organization_match = advanced_client.post(search_url, json={"search": "5561234567"}, headers=token)
    assert [item["id"] for item in organization_match.get_json()["rows"]] == [first]

    payload = {"revision": row["revision"], "values": {"name": "Ändrad"}}
    assert advanced_client.put(f"{endpoint}/{first}", json=payload).status_code == 400
    unchanged, = advanced_client.get(f"{endpoint}?limit=1").get_json()["rows"]
    assert unchanged == row


def test_advanced_certificate_edit_validates_dates_and_categories(empty_db):
    with empty_db.begin() as conn:
        conn.execute(
            functions.user_pdfs_table.insert().values(
                personnummer=functions.hash_value("199001019999"),
                filename="Syntetiskt intyg.pdf",
                content=b"%PDF-1.4 test",
                categories="historisk-kategori",
                expires_on=date(2025, 5, 10),
            )
        )
    rows, _ = table_admin.fetch_table_rows("user_pdfs")
    row, = rows
    assert row["expires_on"] == "2025-05-10"
    opts = {"revision": row["revision"], "admin": "testadmin"}
    with pytest.raises(ValueError, match="giltighetsdatum"):
        table_admin.update_table_row("user_pdfs", row["id"], {"expires_on": "2026-02-31"}, **opts)
    with pytest.raises(ValueError, match="giltiga intygskategorier"):
        table_admin.update_table_row("user_pdfs", row["id"], {"categories": "okänd"}, **opts)
    new = table_admin.update_table_row(
        "user_pdfs", row["id"], {"expires_on": None, "note": "Anpassad anteckning"}, **opts
    )
    assert new["categories"] == "historisk-kategori"
    assert new["expires_on"] is None
    assert new["note"] == "Anpassad anteckning"
    slug = COURSE_CATEGORIES[0][0]
    moved = table_admin.update_table_row(
        "user_pdfs", row["id"], {"categories": slug}, revision=new["revision"], admin="testadmin"
    )
    assert moved["categories"] == slug


def test_advanced_name_correction_preserves_open_request_contact_email(empty_db):
    personnummer_hash = functions.hash_value("9001011234")
    with empty_db.begin() as conn:
        conn.execute(functions.pending_users_table.insert().values(
            username="Robin Tidigare", email="robin@example.invalid", personnummer=personnummer_hash,
        ))
        conn.execute(organization_link_requests_table.insert().values(
            orgnr_normalized="0000000018", user_personnummer=personnummer_hash,
            user_name="Robin Tidigare", user_email="kontakt@example.invalid", status="pending",
        ))
    rows, _ = table_admin.fetch_table_rows("pending_users")
    row, = rows
    result = table_admin.update_table_row(
        "pending_users", row["id"], {"username": "Robin Rättad"},
        revision=row["revision"], admin="testadmin",
    )
    assert set(result) == {"id", "username", "revision"}
    with empty_db.connect() as conn:
        entry = conn.execute(select(organization_link_requests_table)).mappings().one()
    assert entry["user_name"] == "Robin Rättad"
    assert entry["user_email"] == "kontakt@example.invalid"


def test_advanced_rollback_restores_row_and_audit_on_write_failure(empty_db, monkeypatch):
    company_id = _company(empty_db)
    rows, _ = table_admin.fetch_table_rows("companies")
    original, = rows
    audit = table_admin.log_admin_action

    def failing_audit(*args, **kwargs):
        audit(*args, **kwargs)
        raise SQLAlchemyError("Syntetiskt fel efter revisionsposten")

    monkeypatch.setattr(table_admin, "log_admin_action", failing_audit)
    with pytest.raises(SQLAlchemyError, match="Syntetiskt fel"):
        table_admin.update_table_row(
            "companies", company_id, {"name": "Ändring"},
            revision=original["revision"], admin="testadmin",
        )

    rows, _ = table_admin.fetch_table_rows("companies")
    assert rows == [original]
    with empty_db.connect() as conn:
        assert conn.execute(select(functions.admin_audit_log_table)).first() is None


@pytest.fixture(params=["empty_db", "postgres_admin_db"])
def concurrent_db(request):
    return request.getfixturevalue(request.param)


def test_advanced_rejects_lost_update_after_both_writers_read_row(concurrent_db, monkeypatch):
    company_id = _company(concurrent_db)
    rows, _ = table_admin.fetch_table_rows("companies")
    original, = rows
    ready = Barrier(2, timeout=10)
    wire = table_admin._wire_row

    def synchronized_snapshot(table_name, snapshot):
        if snapshot["name"] == original["name"] and snapshot["invoice_contact"] is None:
            ready.wait()
        return wire(table_name, snapshot)

    monkeypatch.setattr(table_admin, "_wire_row", synchronized_snapshot)

    def save(values):
        try:
            return table_admin.update_table_row(
                "companies", company_id, values, revision=original["revision"], admin="testadmin"
            )
        except table_admin.StaleTableRow:
            return None

    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(save, {"name": "Nytt namn"})
        second = pool.submit(save, {"invoice_contact": "Ny kontakt"})
        outcomes = [first.result(timeout=15), second.result(timeout=15)]

    winner, = [item for item in outcomes if item is not None]
    assert table_admin.fetch_table_rows("companies")[0] == [winner]
    with concurrent_db.connect() as conn:
        audit, = conn.execute(select(functions.admin_audit_log_table)).mappings().all()
    assert audit["details"].endswith("fält=name") or audit["details"].endswith("fält=invoice_contact")


# Copyright (c) Liam Suorsa and Mika Suorsa
