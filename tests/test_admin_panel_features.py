# Copyright (c) Liam Suorsa and Mika Suorsa
from conftest import bind_test_admin_session
import json
from datetime import datetime, timedelta, timezone

import app
import functions
import functions.users as users_module
import pytest
from course_categories import COURSE_CATEGORIES


def _admin_client():
    client = app.app.test_client()
    with client.session_transaction() as sess:
        bind_test_admin_session(sess, "testadmin")
        sess["csrf_token"] = "test-token"
    return client


def test_admin_delete_pdf_removes_record(empty_db):
    engine = empty_db
    personnummer = "19900101-1234"
    pnr_norm = functions.normalize_personnummer(personnummer)
    pnr_hash = functions.hash_value(pnr_norm)
    first_slug = COURSE_CATEGORIES[0][0]
    pdf_id = functions.store_pdf_blob(pnr_hash, "test.pdf", b"%PDF", [first_slug])
    with _admin_client() as client:
        response = client.post(
            "/admin/api/radera-pdf",
            json={
                "personnummer": personnummer, "pdf_id": pdf_id,
                "bekrafta": True, "csrf_token": "test-token",
            },
        )
    assert response.status_code == 200

    with engine.connect() as conn:
        result = conn.execute(
            functions.user_pdfs_table.select().where(
                functions.user_pdfs_table.c.id == pdf_id
            )
        ).first()
        assert result is None
        log_entry = conn.execute(
            functions.admin_audit_log_table.select()
        ).first()
        assert log_entry is not None
        assert log_entry.admin == "testadmin"


def test_admin_update_pdf_categories(empty_db):
    engine = empty_db
    personnummer = "19900101-1234"
    pnr_hash = functions.hash_value(functions.normalize_personnummer(personnummer))
    slugs = [slug for slug, _ in COURSE_CATEGORIES[:2]]
    pdf_id = functions.store_pdf_blob(pnr_hash, "test.pdf", b"%PDF", [slugs[0]])

    with _admin_client() as client:
        response = client.post(
            "/admin/api/uppdatera-pdf",
            json={
                "personnummer": personnummer,
                "pdf_id": pdf_id,
                "categories": slugs,
                "csrf_token": "test-token",
            },
        )
    assert response.status_code == 200

    with engine.connect() as conn:
        result = conn.execute(
            functions.user_pdfs_table.select().where(
                functions.user_pdfs_table.c.id == pdf_id
            )
        ).first()
        assert result is not None
        assert set(result.categories.split(",")) == set(slugs)


def test_admin_delete_account_removes_records(empty_db, monkeypatch):
    engine = empty_db
    personnummer = "19900101-1234"
    email = "radera@example.com"
    assert functions.admin_create_user(email, "Radera", personnummer)
    pnr_hash = functions.hash_value(functions.normalize_personnummer(personnummer))
    assert functions.user_create_user("StartLosen1!", pnr_hash)
    functions.store_pdf_blob(pnr_hash, "test.pdf", b"%PDF", [COURSE_CATEGORIES[0][0]])
    functions.create_password_reset_token(personnummer, email)

    with engine.connect() as conn:
        application_id = conn.execute(
            functions.application_requests_table.insert().values(
                account_type="standard",
                name="Radera Användare",
                email=email,
                orgnr_normalized="",
                company_name="Radera AB",
                personnummer_hash=pnr_hash,
                status="approved",
            )
        ).inserted_primary_key[0]
        conn.execute(
            functions.company_users_table.insert().values(
                company_id=None,
                role="standard",
                name="Radera Användare",
                email=functions.normalize_email(email),
                created_via_application_id=application_id,
            )
        )
        supervisor_hash = functions.hash_value("handledare@example.com")
        conn.execute(
            functions.supervisor_connections_table.insert().values(
                supervisor_email=supervisor_hash,
                user_personnummer=pnr_hash,
            )
        )
        conn.execute(
            functions.supervisor_link_requests_table.insert().values(
                supervisor_email=supervisor_hash,
                user_personnummer=pnr_hash,
            )
        )
        conn.commit()

    def _fake_send_account_deletion_email(to_email, _username=None):
        assert to_email == email

    monkeypatch.setattr(
        app.email_service,
        "send_account_deletion_email",
        _fake_send_account_deletion_email,
    )

    with _admin_client() as client:
        response = client.post(
            "/admin/api/radera-konto",
            json={
                "personnummer": personnummer,
                "email": email,
                "bekrafta": True,
                "csrf_token": "test-token",
            },
            headers={"X-CSRF-Token": "test-token"},
        )
    assert response.status_code == 200
    data = response.get_json()
    assert data["status"] == "success"

    with engine.connect() as conn:
        assert conn.execute(
            functions.users_table.select().where(
                functions.users_table.c.personnummer == pnr_hash
            )
        ).first() is None
        assert conn.execute(
            functions.user_pdfs_table.select().where(
                functions.user_pdfs_table.c.personnummer == pnr_hash
            )
        ).first() is None
        assert conn.execute(
            functions.password_resets_table.select().where(
                functions.password_resets_table.c.personnummer == pnr_hash
            )
        ).first() is None
        assert conn.execute(
            functions.supervisor_connections_table.select().where(
                functions.supervisor_connections_table.c.user_personnummer == pnr_hash
            )
        ).first() is None
        assert conn.execute(
            functions.supervisor_link_requests_table.select().where(
                functions.supervisor_link_requests_table.c.user_personnummer == pnr_hash
            )
        ).first() is None
        assert conn.execute(
            functions.company_users_table.select().where(
                functions.company_users_table.c.created_via_application_id
                == application_id
            )
        ).first() is None
        assert conn.execute(
            functions.application_requests_table.select().where(
                functions.application_requests_table.c.id == application_id
            )
        ).first() is None
        log_entry = conn.execute(
            functions.admin_audit_log_table.select()
        ).first()
    assert log_entry is not None


def test_admin_delete_account_without_email(empty_db, monkeypatch):
    personnummer = "19910101-1111"
    email = "utan-notis@example.com"
    assert functions.admin_create_user(email, "Utan Notis", personnummer)
    pnr_hash = functions.hash_value(functions.normalize_personnummer(personnummer))
    assert functions.user_create_user("StartLosen1!", pnr_hash)

    called = {"sent": False}

    def _fake_send_account_deletion_email(_to_email, _username=None):
        called["sent"] = True

    monkeypatch.setattr(
        app.email_service,
        "send_account_deletion_email",
        _fake_send_account_deletion_email,
    )

    with _admin_client() as client:
        response = client.post(
            "/admin/api/radera-konto",
            json={
                "personnummer": personnummer,
                "bekrafta": True,
                "csrf_token": "test-token",
            },
            headers={"X-CSRF-Token": "test-token"},
        )
    assert response.status_code == 200
    data = response.get_json()
    assert data["status"] == "success"
    assert called["sent"] is False

    with empty_db.connect() as conn:
        assert conn.execute(
            functions.users_table.select().where(
                functions.users_table.c.personnummer == pnr_hash
            )
        ).first() is None


def test_admin_guide_renders_markdown(empty_db):
    with _admin_client() as client:
        response = client.get("/admin/guide")
    assert response.status_code == 200
    body = response.get_data(as_text=True)
    assert "<h1>Hur man administrerar systemet</h1>" in body
    assert "<summary>Granska en ansökan</summary>" in body
    assert "<strong>Ansökningar</strong>" in body


def test_password_reset_flow(empty_db, monkeypatch):
    monkeypatch.setenv("DISABLE_EMAILS", "false")
    personnummer = "19900101-1234"
    email = "user@example.com"
    assert functions.admin_create_user(email, "Användare", personnummer)
    pnr_hash = functions.hash_value(functions.normalize_personnummer(personnummer))
    assert functions.user_create_user("GamlaLosen123", pnr_hash)

    captured = {}

    def _fake_send(to_email, link):
        captured["email"] = to_email
        captured["link"] = link

    monkeypatch.setattr(app.email_service, "send_password_reset_email", _fake_send)

    with _admin_client() as client:
        response = client.post(
            "/admin/api/skicka-aterstallning",
            json={"personnummer": personnummer, "email": email, "csrf_token": "test-token"},
        )
    assert response.status_code == 200
    data = response.get_json()
    assert "link" not in data
    assert data["delivery"] == "accepterat_av_smtp"

    token = captured["link"].rstrip("/").split("/")[-1]

    client = app.app.test_client()
    reset_response = client.post(
        f"/aterstall-losenord/{token}",
        data={"password": "NyLosenord123", "confirm": "NyLosenord123"},
        follow_redirects=False,
    )
    assert reset_response.status_code == 302
    assert functions.check_personnummer_password(personnummer, "NyLosenord123")


def test_password_reset_for_pending_user(_empty_db):
    personnummer = "19900101-4321"
    email = "pending@example.com"
    assert functions.admin_create_user(email, "Väntande", personnummer)

    with _admin_client() as client:
        response = client.post(
            "/admin/api/skicka-aterstallning",
            json={"personnummer": personnummer, "email": email, "csrf_token": "test-token"},
        )
    assert response.status_code == 409
    data = response.get_json()
    assert data["message"] == "Kontot är inte aktiverat ännu."


def test_supervisor_password_reset_flow(empty_db, monkeypatch):
    monkeypatch.setenv("DISABLE_EMAILS", "false")
    email = "foretagskonto@example.com"
    assert functions.admin_create_supervisor(email, "Företagskonto")
    email_hash = functions.get_supervisor_email_hash(email)
    assert functions.supervisor_activate_account(email_hash, "StartLosen1!")

    captured = {}

    def _fake_send(to_email, link):
        captured["email"] = to_email
        captured["link"] = link

    monkeypatch.setattr(app.email_service, "send_password_reset_email", _fake_send)

    with _admin_client() as client:
        response = client.post(
            "/admin/api/skicka-aterstallning",
            json={"email": email, "account_type": "foretagskonto", "csrf_token": "test-token"},
        )
    assert response.status_code == 200
    data = response.get_json()
    assert "link" not in data
    assert data["delivery"] == "accepterat_av_smtp"
    assert "/foretagskonto/aterstall-losenord/" in captured["link"]

    token = captured["link"].rstrip("/").split("/")[-1]
    client = app.app.test_client()
    reset_response = client.post(
        f"/foretagskonto/aterstall-losenord/{token}",
        data={"password": "NyttLosenord123", "confirm": "NyttLosenord123"},
        follow_redirects=False,
    )
    assert reset_response.status_code == 302
    assert functions.verify_supervisor_credentials(email, "NyttLosenord123")


def test_admin_list_accounts_returns_active_and_pending(empty_db):
    _ = empty_db
    personnummer_active = "19900101-1234"
    email_active = "aktiv@example.com"
    assert functions.admin_create_user(email_active, "Aktiv", personnummer_active)
    pnr_active_hash = functions.hash_value(
        functions.normalize_personnummer(personnummer_active)
    )
    assert functions.user_create_user("StartLosen1!", pnr_active_hash)

    personnummer_pending = "19900202-2345"
    email_pending = "vantande@example.com"
    assert functions.admin_create_user(email_pending, "Väntande", personnummer_pending)
    pnr_pending_hash = functions.hash_value(
        functions.normalize_personnummer(personnummer_pending)
    )

    with _admin_client() as client:
        response = client.get("/admin/api/konton/lista")
    assert response.status_code == 200
    data = response.get_json()
    hashes = {entry["personnummer_hash"]: entry["status"] for entry in data["data"]}
    assert hashes[pnr_active_hash] == "active"
    assert hashes[pnr_pending_hash] == "pending"


def test_admin_update_account_returns_error_when_summary_missing(empty_db, monkeypatch):
    def _fake_admin_update_user_account(_personnummer_hash, _email, _username, *, admin):
        assert admin == "testadmin"
        return True, None, None

    monkeypatch.setattr(
        "functions.admin_panel.accounts.update_private_account_by_hash", _fake_admin_update_user_account,
    )

    with _admin_client() as client:
        response = client.post(
            "/admin/api/konton/uppdatera",
            json={
                "personnummer": "19900303-3456",
                "email": "ny@example.com",
                "username": "Nytt Namn",
                "csrf_token": "test-token",
            },
            headers={"X-CSRF-Token": "test-token"},
        )

    assert response.status_code == 400
    assert response.get_json()["message"] == "Kunde inte uppdatera kontot."


def test_admin_update_account_updates_record(empty_db):
    personnummer = "19900303-3456"
    email = "uppdatera@example.com"
    assert functions.admin_create_user(email, "Uppdatera", personnummer)
    pnr_hash = functions.hash_value(functions.normalize_personnummer(personnummer))
    assert functions.user_create_user("StartLosen1!", pnr_hash)

    new_email = "ny@example.com"
    new_name = "Nytt Namn"
    with _admin_client() as client:
        response = client.post(
            "/admin/api/konton/uppdatera",
            json={
                "personnummer": personnummer,
                "email": new_email,
                "username": new_name,
                "csrf_token": "test-token",
            },
            headers={"X-CSRF-Token": "test-token"},
        )
    assert response.status_code == 200

    with empty_db.connect() as conn:
        row = conn.execute(
            functions.users_table.select().where(
                functions.users_table.c.personnummer == pnr_hash
            )
        ).first()
        assert row is not None
        assert row.username == new_name
        assert row.email == functions.normalize_email(new_email)


def test_admin_legacy_email_hash_list_and_complete_standard(empty_db):
    personnummer = "19900606-6789"
    normalized_personnummer = functions.normalize_personnummer(personnummer)
    personnummer_hash = functions.hash_value(normalized_personnummer)
    email = "legacy-standard@example.com"
    email_hash = functions.hash_value(functions.normalize_email(email))
    with empty_db.begin() as conn:
        conn.execute(
            functions.users_table.insert().values(
                username="Legacy Standard",
                email=email_hash,
                password=functions.hash_password("StartLosen1!"),
                personnummer=personnummer_hash,
            )
        )

    with _admin_client() as client:
        list_response = client.get("/admin/api/epost-hashar/lista")
        complete_response = client.post(
            "/admin/api/epost-hashar/komplettera",
            json={
                "reference_type": "standardkonto",
                "email_hash": email_hash,
                "personnummer_hash": personnummer_hash,
                "email": email,
                "csrf_token": "test-token",
            },
            headers={"X-CSRF-Token": "test-token"},
        )

    assert list_response.status_code == 200
    listed = list_response.get_json()["data"]["standard_accounts"]
    assert any(entry["email_hash"] == email_hash for entry in listed)
    assert complete_response.status_code == 200

    with empty_db.connect() as conn:
        row = conn.execute(
            functions.users_table.select().where(
                functions.users_table.c.personnummer == personnummer_hash
            )
        ).first()
    assert row.email == functions.normalize_email(email)


def test_normalize_email_reference_accepts_spaced_uppercase_hash():
    legacy_hash = "A" * 64

    assert (
        functions.normalize_email_reference(f" {legacy_hash}\n")
        == legacy_hash.lower()
    )


def test_update_organization_request_contact_details_only_updates_pending(empty_db):
    personnummer_hash = functions.hash_value(
        functions.normalize_personnummer("19900606-6789")
    )

    with empty_db.begin() as conn:
        conn.execute(
            functions.organization_link_requests_table.insert().values(
                orgnr_normalized="5569668337",
                user_personnummer=personnummer_hash,
                user_name="Väntande Namn",
                user_email="vantande@example.com",
                status="pending",
            )
        )
        conn.execute(
            functions.organization_link_requests_table.insert().values(
                orgnr_normalized="5569668345",
                user_personnummer=personnummer_hash,
                user_name="Hanterat Namn",
                user_email="hanterat@example.com",
                status="approved",
                handled_by_supervisor_email="chef@example.com",
            )
        )

    updated_rows = functions.update_organization_request_contact_details(
        personnummer_hash,
        "Nytt Namn",
        "ny@example.com",
    )

    assert updated_rows == 1

    with empty_db.connect() as conn:
        rows = conn.execute(
            functions.organization_link_requests_table.select()
            .where(
                functions.organization_link_requests_table.c.user_personnummer
                == personnummer_hash
            )
            .order_by(functions.organization_link_requests_table.c.id.asc())
        ).fetchall()

    assert rows[0].status == "pending"
    assert rows[0].user_name == "Nytt Namn"
    assert rows[0].user_email == "ny@example.com"
    assert rows[1].status == "approved"
    assert rows[1].user_name == "Hanterat Namn"
    assert rows[1].user_email == "hanterat@example.com"


@pytest.mark.parametrize("other_is_pending", [True, False])
def test_admin_update_user_account_rejects_email_used_by_another_account(
    empty_db, other_is_pending,
):
    personnummer = "19900606-6789"
    other_personnummer = "19900607-6789"
    old_email = "gammal@example.test"
    occupied_email = "upptagen@example.test"
    assert functions.admin_create_user(old_email, "Testperson", personnummer)
    assert functions.admin_create_user(occupied_email, "Annan testperson", other_personnummer)
    if not other_is_pending:
        other_hash = functions.hash_value(functions.normalize_personnummer(other_personnummer))
        assert functions.user_create_user("TillfalligtTestlosenord", other_hash)

    assert users_module.admin_update_user_account(personnummer, occupied_email, "Testperson") == (
        False, None, "email_in_use",
    )
    with empty_db.connect() as conn:
        personnummer_hash = functions.hash_value(functions.normalize_personnummer(personnummer))
        row = conn.execute(functions.pending_users_table.select().where(
            functions.pending_users_table.c.personnummer == personnummer_hash,
        )).one()
    assert row.email == old_email


def test_admin_update_user_account_rolls_back_when_org_request_update_fails(
    empty_db,
    monkeypatch,
):
    personnummer = "19900606-6789"
    personnummer_hash = functions.hash_value(
        functions.normalize_personnummer(personnummer)
    )
    with empty_db.begin() as conn:
        conn.execute(
            functions.users_table.insert().values(
                username="Gammalt Namn",
                email="gammal@example.com",
                password=functions.hash_password("StartLosen1!"),
                personnummer=personnummer_hash,
            )
        )
        conn.execute(
            functions.organization_link_requests_table.insert().values(
                orgnr_normalized="5569668337",
                user_personnummer=personnummer_hash,
                user_name="Gammalt Namn",
                user_email="gammal@example.com",
            )
        )

    def _fail_contact_update(*_args, **_kwargs):
        raise RuntimeError("kontaktuppdatering misslyckades")

    monkeypatch.setattr(
        users_module,
        "update_organization_request_contact_details",
        _fail_contact_update,
    )

    with pytest.raises(RuntimeError, match="kontaktuppdatering misslyckades"):
        users_module.admin_update_user_account(
            personnummer,
            "ny@example.com",
            "Nytt Namn",
        )

    with empty_db.connect() as conn:
        user = conn.execute(
            functions.users_table.select().where(
                functions.users_table.c.personnummer == personnummer_hash
            )
        ).first()
        organization_request = conn.execute(
            functions.organization_link_requests_table.select().where(
                functions.organization_link_requests_table.c.user_personnummer
                == personnummer_hash
            )
        ).first()

    assert user.username == "Gammalt Namn"
    assert user.email == "gammal@example.com"
    assert organization_request.user_name == "Gammalt Namn"
    assert organization_request.user_email == "gammal@example.com"


def test_admin_complete_legacy_supervisor_email_updates_references(empty_db):
    email = "legacy-chef@example.com"
    normalized_email = functions.normalize_email(email)
    email_hash = functions.hash_value(normalized_email)
    personnummer_hash = functions.hash_value("9001011234")
    with empty_db.begin() as conn:
        conn.execute(
            functions.supervisors_table.insert().values(
                name="Legacy Chef",
                email=email_hash,
                password=functions.hash_password("StartLosen1!"),
            )
        )
        conn.execute(
            functions.supervisor_connections_table.insert().values(
                supervisor_email=email_hash,
                user_personnummer=personnummer_hash,
            )
        )
        conn.execute(
            functions.supervisor_link_requests_table.insert().values(
                supervisor_email=email_hash,
                user_personnummer=personnummer_hash,
            )
        )
        conn.execute(
            functions.supervisor_password_resets_table.insert().values(
                email=email_hash,
                token_hash=functions.hash_value("token"),
            )
        )
        conn.execute(
            functions.application_requests_table.insert().values(
                account_type="foretagskonto",
                name="Legacy Chef",
                email=email_hash,
                orgnr_normalized="5569668337",
                company_name="Legacy AB",
            )
        )
        conn.execute(
            functions.company_users_table.insert().values(
                role="foretagskonto",
                name="Legacy Chef",
                email=email_hash,
            )
        )

    with _admin_client() as client:
        response = client.post(
            "/admin/api/epost-hashar/komplettera",
            json={
                "reference_type": "foretagskonto",
                "email_hash": email_hash,
                "email": email,
                "csrf_token": "test-token",
            },
            headers={"X-CSRF-Token": "test-token"},
        )

    assert response.status_code == 200
    with empty_db.connect() as conn:
        supervisor = conn.execute(functions.supervisors_table.select()).first()
        connection = conn.execute(functions.supervisor_connections_table.select()).first()
        link_request = conn.execute(functions.supervisor_link_requests_table.select()).first()
        reset = conn.execute(functions.supervisor_password_resets_table.select()).first()
        application = conn.execute(functions.application_requests_table.select()).first()
        company_user = conn.execute(functions.company_users_table.select()).first()

    assert supervisor.email == normalized_email
    assert connection.supervisor_email == normalized_email
    assert link_request.supervisor_email == normalized_email
    assert reset.email == normalized_email
    assert application.email == normalized_email
    assert company_user.email == normalized_email


def test_admin_complete_legacy_email_rejects_mismatch(empty_db):
    email_hash = functions.hash_value("original@example.com")
    with _admin_client() as client:
        response = client.post(
            "/admin/api/epost-hashar/komplettera",
            json={
                "reference_type": "standardkonto",
                "email_hash": email_hash,
                "email": "annan@example.com",
                "csrf_token": "test-token",
            },
            headers={"X-CSRF-Token": "test-token"},
        )

    assert response.status_code == 400
    assert response.get_json()["message"] == "E-postadressen matchar inte den valda hashen."


def test_admin_complete_legacy_email_rejects_non_object_payload(empty_db):
    with _admin_client() as client:
        response = client.post(
            "/admin/api/epost-hashar/komplettera",
            json=["fel", "format"],
            headers={"X-CSRF-Token": "test-token"},
        )

    assert response.status_code == 400
    assert response.get_json()["message"] == "Ogiltig begäran."


def test_admin_remove_supervisor_connection(empty_db):
    personnummer = "19900404-4567"
    email = "konto@example.com"
    assert functions.admin_create_user(email, "Konto", personnummer)
    pnr_hash = functions.hash_value(functions.normalize_personnummer(personnummer))
    assert functions.user_create_user("StartLosen1!", pnr_hash)

    supervisor_email = "foretag@example.com"
    supervisor_hash = functions.hash_value(functions.normalize_email(supervisor_email))
    orgnr = "556966-8337"
    with empty_db.begin() as conn:
        company_id = conn.execute(
            functions.companies_table.insert().values(
                name="Testbolag AB",
                orgnr=functions.validate_orgnr(orgnr),
            )
        ).inserted_primary_key[0]
        conn.execute(
            functions.company_users_table.insert().values(
                company_id=company_id,
                role="foretagskonto",
                name="Testbolag AB",
                email=functions.normalize_email(supervisor_email),
            )
        )
        conn.execute(
            functions.supervisors_table.insert().values(
                email=supervisor_hash,
                name="Testbolag AB",
                password=functions.hash_password("Losen123!"),
            )
        )
        conn.execute(
            functions.supervisor_connections_table.insert().values(
                supervisor_email=supervisor_hash,
                user_personnummer=pnr_hash,
            )
        )

    with _admin_client() as client:
        response = client.post(
            "/admin/api/foretagskonto/ta-bort",
            json={"orgnr": orgnr, "personnummer": personnummer},
        )
    assert response.status_code == 403

    with _admin_client() as client:
        response = client.post(
            "/admin/api/foretagskonto/ta-bort",
            json={
                "orgnr": orgnr,
                "personnummer": personnummer,
                "confirmed": True,
                "reason": "rattelse",
                "csrf_token": "test-token",
            },
            headers={"X-CSRF-Token": "test-token"},
        )
    assert response.status_code == 200

    with empty_db.connect() as conn:
        assert conn.execute(
            functions.supervisor_connections_table.select().where(
                functions.supervisor_connections_table.c.user_personnummer == pnr_hash
            )
        ).first() is None


def test_admin_change_supervisor_connection(empty_db):
    personnummer = "19900505-5678"
    email = "flytta@example.com"
    assert functions.admin_create_user(email, "Flytta", personnummer)
    pnr_hash = functions.hash_value(functions.normalize_personnummer(personnummer))
    assert functions.user_create_user("StartLosen1!", pnr_hash)

    orgnr_old = "556966-8337"
    orgnr_new = "556677-8899"
    supervisor_old_email = "old@example.com"
    supervisor_new_email = "new@example.com"
    supervisor_old_hash = functions.hash_value(
        functions.normalize_email(supervisor_old_email)
    )
    supervisor_new_hash = functions.hash_value(
        functions.normalize_email(supervisor_new_email)
    )

    with empty_db.begin() as conn:
        old_company_id = conn.execute(
            functions.companies_table.insert().values(
                name="Gammalt AB",
                orgnr=functions.validate_orgnr(orgnr_old),
            )
        ).inserted_primary_key[0]
        new_company_id = conn.execute(
            functions.companies_table.insert().values(
                name="Nytt AB",
                orgnr=functions.validate_orgnr(orgnr_new),
            )
        ).inserted_primary_key[0]
        conn.execute(
            functions.company_users_table.insert().values(
                company_id=old_company_id,
                role="foretagskonto",
                name="Gammalt AB",
                email=functions.normalize_email(supervisor_old_email),
            )
        )
        conn.execute(
            functions.company_users_table.insert().values(
                company_id=new_company_id,
                role="foretagskonto",
                name="Nytt AB",
                email=functions.normalize_email(supervisor_new_email),
            )
        )
        conn.execute(
            functions.supervisors_table.insert().values(
                email=supervisor_old_hash,
                name="Gammalt AB",
                password=functions.hash_password("Losen123!"),
            )
        )
        conn.execute(
            functions.supervisors_table.insert().values(
                email=supervisor_new_hash,
                name="Nytt AB",
                password=functions.hash_password("Losen123!"),
            )
        )
        conn.execute(
            functions.supervisor_connections_table.insert().values(
                supervisor_email=supervisor_old_hash,
                user_personnummer=pnr_hash,
            )
        )

    with _admin_client() as client:
        response = client.post(
            "/admin/api/foretagskonto/uppdatera-koppling",
            json={
                "from_orgnr": orgnr_old,
                "to_orgnr": orgnr_new,
                "personnummer": personnummer,
            },
        )
    assert response.status_code == 403

    with _admin_client() as client:
        response = client.post(
            "/admin/api/foretagskonto/uppdatera-koppling",
            json={
                "from_orgnr": orgnr_old,
                "to_orgnr": orgnr_new,
                "personnummer": personnummer,
                "confirmed": True,
                "reason": "bekraftad",
                "csrf_token": "test-token",
            },
            headers={"X-CSRF-Token": "test-token"},
        )
    assert response.status_code == 200

    with empty_db.connect() as conn:
        old_link = conn.execute(
            functions.supervisor_connections_table.select().where(
                functions.supervisor_connections_table.c.supervisor_email
                == supervisor_old_hash
            )
        ).first()
        new_link = conn.execute(
            functions.supervisor_connections_table.select().where(
                functions.supervisor_connections_table.c.supervisor_email
                == supervisor_new_hash
            )
        ).first()
        assert old_link is None
        assert new_link is not None


def test_admin_remove_supervisor_connection_by_hash(empty_db):
    personnummer = "19910606-6789"
    email = "hashkonto@example.com"
    assert functions.admin_create_user(email, "Hashkonto", personnummer)
    pnr_hash = functions.hash_value(functions.normalize_personnummer(personnummer))
    assert functions.user_create_user("StartLosen1!", pnr_hash)

    supervisor_email = "kopplad@example.com"
    supervisor_hash = functions.hash_value(functions.normalize_email(supervisor_email))
    orgnr = "556123-4567"
    with empty_db.begin() as conn:
        company_id = conn.execute(
            functions.companies_table.insert().values(
                name="Hashbolag AB",
                orgnr=functions.validate_orgnr(orgnr),
            )
        ).inserted_primary_key[0]
        conn.execute(
            functions.company_users_table.insert().values(
                company_id=company_id,
                role="foretagskonto",
                name="Hashbolag AB",
                email=functions.normalize_email(supervisor_email),
            )
        )
        conn.execute(
            functions.supervisors_table.insert().values(
                email=supervisor_hash,
                name="Hashbolag AB",
                password=functions.hash_password("Losen123!"),
            )
        )
        conn.execute(
            functions.supervisor_connections_table.insert().values(
                supervisor_email=supervisor_hash,
                user_personnummer=pnr_hash,
            )
        )

    with _admin_client() as client:
        response = client.post(
            "/admin/api/foretagskonto/ta-bort",
            json={
                "orgnr": orgnr,
                "personnummer_hash": pnr_hash,
                "confirmed": True,
                "reason": "rattelse",
                "csrf_token": "test-token",
            },
            headers={"X-CSRF-Token": "test-token"},
        )
    assert response.status_code == 200

    with empty_db.connect() as conn:
        assert conn.execute(
            functions.supervisor_connections_table.select().where(
                functions.supervisor_connections_table.c.user_personnummer == pnr_hash
            )
        ).first() is None


def test_admin_delete_supervisor_account(empty_db):
    orgnr = "556966-8337"
    supervisor_email = "radera-foretag@example.com"
    supervisor_hash = functions.hash_value(functions.normalize_email(supervisor_email))
    personnummer = "19920202-2222"
    pnr_hash = functions.hash_value(functions.normalize_personnummer(personnummer))

    with empty_db.begin() as conn:
        company_id = conn.execute(
            functions.companies_table.insert().values(
                name="Radera AB",
                orgnr=functions.validate_orgnr(orgnr),
            )
        ).inserted_primary_key[0]
        conn.execute(
            functions.company_users_table.insert().values(
                company_id=company_id,
                role="foretagskonto",
                name="Radera AB",
                email=functions.normalize_email(supervisor_email),
            )
        )
        conn.execute(
            functions.supervisors_table.insert().values(
                email=supervisor_hash,
                name="Radera AB",
                password=functions.hash_password("Losen123!"),
            )
        )
        conn.execute(
            functions.supervisor_connections_table.insert().values(
                supervisor_email=supervisor_hash,
                user_personnummer=pnr_hash,
            )
        )
        conn.execute(
            functions.supervisor_link_requests_table.insert().values(
                supervisor_email=supervisor_hash,
                user_personnummer=pnr_hash,
            )
        )
        conn.execute(
            functions.supervisor_password_resets_table.insert().values(
                email=supervisor_hash,
                token_hash=functions.hash_value("reset-token"),
            )
        )

    with _admin_client() as client:
        response = client.post(
            "/admin/api/foretagskonto/radera",
            json={"orgnr": orgnr, "confirmed": True, "csrf_token": "test-token"},
            headers={"X-CSRF-Token": "test-token"},
        )
    assert response.status_code == 200

    with empty_db.connect() as conn:
        assert conn.execute(
            functions.company_users_table.select().where(
                functions.company_users_table.c.company_id == company_id,
                functions.company_users_table.c.role == "foretagskonto",
            )
        ).first() is None
        assert conn.execute(
            functions.supervisors_table.select().where(
                functions.supervisors_table.c.email == supervisor_hash
            )
        ).first() is None
        assert conn.execute(
            functions.supervisor_connections_table.select().where(
                functions.supervisor_connections_table.c.supervisor_email
                == supervisor_hash
            )
        ).first() is None
        assert conn.execute(
            functions.supervisor_link_requests_table.select().where(
                functions.supervisor_link_requests_table.c.supervisor_email
                == supervisor_hash
            )
        ).first() is None
        assert conn.execute(
            functions.supervisor_password_resets_table.select().where(
                functions.supervisor_password_resets_table.c.email
                == supervisor_hash
            )
        ).first() is None
        assert conn.execute(
            functions.companies_table.select().where(
                functions.companies_table.c.id == company_id
            )
        ).first() is None


def test_admin_delete_supervisor_account_handles_legacy_company_user_email(empty_db):
    orgnr = "556966-8337"
    normalized_orgnr = functions.validate_orgnr(orgnr)
    supervisor_email = "legacy-radera@example.com"
    supervisor_hash = functions.hash_value(functions.normalize_email(supervisor_email))
    personnummer_hash = functions.hash_value(
        functions.normalize_personnummer("19920202-3333")
    )

    with empty_db.begin() as conn:
        company_id = conn.execute(
            functions.companies_table.insert().values(
                name="Legacy Radera AB",
                orgnr=normalized_orgnr,
            )
        ).inserted_primary_key[0]
        conn.execute(
            functions.company_users_table.insert().values(
                company_id=company_id,
                role="foretagskonto",
                name="Legacy Radera AB",
                email=supervisor_hash,
            )
        )
        conn.execute(
            functions.supervisors_table.insert().values(
                email=supervisor_hash,
                name="Legacy Radera AB",
                password=functions.hash_password("Losen123!"),
            )
        )
        conn.execute(
            functions.pending_supervisors_table.insert().values(
                email=supervisor_hash,
                name="Legacy Radera AB",
            )
        )
        conn.execute(
            functions.supervisor_connections_table.insert().values(
                supervisor_email=supervisor_hash,
                user_personnummer=personnummer_hash,
            )
        )
        conn.execute(
            functions.supervisor_link_requests_table.insert().values(
                supervisor_email=supervisor_hash,
                user_personnummer=personnummer_hash,
            )
        )
        conn.execute(
            functions.supervisor_password_resets_table.insert().values(
                email=supervisor_hash,
                token_hash=functions.hash_value("legacy-reset-token"),
            )
        )

    deleted, summary, returned_orgnr = functions.admin_delete_supervisor_account(orgnr)

    assert deleted is True
    assert returned_orgnr == normalized_orgnr
    assert summary["company_users"] == 1
    assert summary["supervisors"] == 1
    assert summary["pending_supervisors"] == 1
    assert summary["supervisor_connections"] == 1
    assert summary["supervisor_link_requests"] == 1
    assert summary["supervisor_password_resets"] == 1
    assert summary["companies"] == 1

    with empty_db.connect() as conn:
        assert conn.execute(
            functions.supervisors_table.select().where(
                functions.supervisors_table.c.email == supervisor_hash
            )
        ).first() is None
        assert conn.execute(
            functions.pending_supervisors_table.select().where(
                functions.pending_supervisors_table.c.email == supervisor_hash
            )
        ).first() is None
        assert conn.execute(
            functions.supervisor_connections_table.select().where(
                functions.supervisor_connections_table.c.supervisor_email
                == supervisor_hash
            )
        ).first() is None
        assert conn.execute(
            functions.supervisor_link_requests_table.select().where(
                functions.supervisor_link_requests_table.c.supervisor_email
                == supervisor_hash
            )
        ).first() is None
        assert conn.execute(
            functions.supervisor_password_resets_table.select().where(
                functions.supervisor_password_resets_table.c.email
                == supervisor_hash
            )
        ).first() is None


def test_password_reset_token_lifecycle(empty_db):
    personnummer = "19900101-1234"
    email = "token@example.com"
    assert functions.admin_create_user(email, "Token", personnummer)
    pnr_hash = functions.hash_value(functions.normalize_personnummer(personnummer))
    assert functions.user_create_user("StartLosen1!", pnr_hash)

    token = functions.create_password_reset_token(personnummer, email)
    info = functions.get_password_reset(token)
    assert info is not None
    assert info["personnummer"] == pnr_hash
    assert info["email"] == functions.normalize_email(email)
    assert info["used_at"] is None

    assert functions.reset_password_with_token(token, "NyttLosen1!") is True
    assert functions.check_personnummer_password(personnummer, "NyttLosen1!")
    assert functions.reset_password_with_token(token, "AndraLosen1!") is False


def test_password_reset_token_expires(empty_db, caplog):
    personnummer = "19850505-4321"
    email = "expired@example.com"
    assert functions.admin_create_user(email, "Utgången", personnummer)
    pnr_hash = functions.hash_value(functions.normalize_personnummer(personnummer))
    assert functions.user_create_user("StartLosen1!", pnr_hash)

    token = functions.create_password_reset_token(personnummer, email)
    token_hash = functions.hash_value(token)
    expired_time = datetime.now(timezone.utc) - timedelta(days=3)

    with functions.get_engine().begin() as conn:
        conn.execute(
            functions.password_resets_table.update()
            .where(functions.password_resets_table.c.token_hash == token_hash)
            .values(created_at=expired_time)
        )

    caplog.clear()
    assert functions.reset_password_with_token(token, "NyttLosen1!") is False
    assert "Återställningslänken för standardkonto har gått ut." in caplog.text
    assert all(value not in caplog.text for value in (token, pnr_hash[:10]))


def test_password_reset_token_requires_matching_user(empty_db):
    personnummer = "19700101-9999"
    email = "missing@example.com"

    assert functions.admin_create_user(email, "Missing", personnummer)
    pnr_hash = functions.hash_value(functions.normalize_personnummer(personnummer))
    assert functions.user_create_user("StartLosen1!", pnr_hash)

    with pytest.raises(ValueError):
        functions.create_password_reset_token(personnummer, "other@example.com")


def test_admin_advanced_edits_visible_fields_and_restricts_lifecycle_operations(empty_db):
    with empty_db.begin() as conn:
        new_id = conn.execute(
            functions.pending_users_table.insert().values(
                username="Avancerad",
                email="advanced@example.com",
                personnummer=functions.hash_value("199001019999"),
            )
        ).inserted_primary_key[0]
    endpoint = "/admin/advanced/api/rows/pending_users"
    headers = {"X-CSRF-Token": "test-token"}
    with _admin_client() as client:
        schema_resp = client.get("/admin/advanced/api/schema/pending_users")
        assert schema_resp.status_code == 200
        schema = schema_resp.get_json()["schema"]
        assert [(col["name"], col["editable"]) for col in schema] == [
            ("id", False), ("username", True)
        ]
        rows_resp = client.post(f"{endpoint}/sok", json={"search": str(new_id)}, headers=headers)
        assert rows_resp.status_code == 200
        row, = rows_resp.get_json()["rows"]
        assert set(row) == {"id", "username", "revision"}
        assert row["id"] == new_id
        assert row["username"] == "Avancerad"

        payload = {"revision": row["revision"], "values": {"username": "Uppdaterad"}}
        update_resp = client.put(f"{endpoint}/{new_id}", json=payload, headers=headers)
        assert update_resp.status_code == 200
        assert update_resp.get_json()["row"]["username"] == "Uppdaterad"
        assert update_resp.get_json()["row"]["revision"] != row["revision"]
        assert client.put(f"{endpoint}/{new_id}", json=payload, headers=headers).status_code == 409

        assert client.post(endpoint, json={}, headers=headers).status_code == 405
        assert client.delete(f"{endpoint}/{new_id}", headers=headers).status_code == 405
        assert client.get("/admin/advanced/api/rows/admin_audit_log").status_code == 404

    with empty_db.connect() as conn:
        log_row = conn.execute(functions.admin_audit_log_table.select()).mappings().one()
        assert log_row["details"] == f"tabell=pending_users, id={new_id}, fält=username"


_ADMIN_PROTECTED_ENDPOINTS = [
    ("get", "/admin/guide", 302),
    ("get", "/admin/konton", 302),
    ("get", "/admin/intyg", 302),
    ("get", "/admin/foretagskonto", 302),
    ("get", "/admin/ansokningar", 302),
    ("post", "/admin/ansokningar", 302),
    ("get", "/admin/fakturering", 302),
    ("get", "/admin/api/ansokningar", 403),
    ("get", "/admin/api/ansokningar/1", 403),
    ("get", "/admin/api/ansokningar/2", 403),
    ("post", "/admin/api/ansokningar/1/godkann", 403),
    ("post", "/admin/api/ansokningar/2/godkann", 403),
    ("post", "/admin/api/ansokningar/1/avslag", 403),
    ("post", "/admin/api/ansokningar/2/avslag", 403),
    ("post", "/admin/api/oversikt", 403),
    ("post", "/admin/api/klientlogg", 403),
    ("post", "/admin/api/radera-pdf", 403),
    ("post", "/admin/api/radera-konto", 403),
    ("get", "/admin/api/konton/lista", 403),
    ("get", "/admin/api/epost-hashar/lista", 403),
    ("post", "/admin/api/epost-hashar/komplettera", 403),
    ("post", "/admin/api/konton/uppdatera", 403),
    ("post", "/admin/api/konton/losenord-status", 403),
    ("post", "/admin/api/konton/skapa-losenordslank", 403),
    ("post", "/admin/api/uppdatera-pdf", 403),
    ("post", "/admin/api/skicka-aterstallning", 403),
    ("post", "/admin/api/foretagskonto/skapa", 403),
    ("post", "/admin/api/foretagskonto/koppla", 403),
    ("post", "/admin/api/foretagskonto/oversikt", 403),
    ("post", "/admin/api/foretagskonto/ta-bort", 403),
    ("post", "/admin/api/foretagskonto/uppdatera-koppling", 403),
    ("post", "/admin/api/foretagskonto/radera", 403),
    ("get", "/admin/avancerat", 302),
    ("get", "/admin/advanced/api/schema/pending_users", 403),
    ("get", "/admin/advanced/api/schema/users", 403),
    ("get", "/admin/advanced/api/rows/pending_users", 403),
    ("get", "/admin/advanced/api/rows/users", 403),
    ("post", "/admin/advanced/api/rows/pending_users", 403),
    ("post", "/admin/advanced/api/rows/users", 403),
    ("put", "/admin/advanced/api/rows/pending_users/1", 403),
    ("put", "/admin/advanced/api/rows/users/1", 403),
    ("delete", "/admin/advanced/api/rows/pending_users/1", 403),
    ("delete", "/admin/advanced/api/rows/users/1", 403),
    ("get", "/admin/api/ansokningar/99", 403),
    ("post", "/admin/api/ansokningar/99/godkann", 403),
    ("post", "/admin/api/ansokningar/99/avslag", 403),
    ("put", "/admin/advanced/api/rows/pending_users/99", 403),
    ("delete", "/admin/advanced/api/rows/pending_users/99", 403),
    ("put", "/admin/advanced/api/rows/users/99", 403),
    ("delete", "/admin/advanced/api/rows/users/99", 403),
    ("get", "/admin/api/ansokningar/12345", 403),
    ("post", "/admin/api/ansokningar/12345/godkann", 403),
    ("post", "/admin/api/ansokningar/12345/avslag", 403),
    ("get", "/admin/advanced/api/schema/company_users", 403),
]


def _call_with_method(client, method, path):
    request_method = getattr(client, method)
    return request_method(path)


def test_admin_protected_endpoints_count():
    assert len(_ADMIN_PROTECTED_ENDPOINTS) == 54


@pytest.mark.parametrize("method,path,expected_status", _ADMIN_PROTECTED_ENDPOINTS)
def test_admin_routes_require_login(method, path, expected_status):
    client = app.app.test_client()
    response = _call_with_method(client, method, path)
    assert response.status_code == expected_status


def test_admin_password_status_pending_account(empty_db):
    personnummer = "19900101-9999"
    email = "pending@example.com"
    assert functions.admin_create_user(email, "Väntande", personnummer)

    with _admin_client() as client:
        response = client.post(
            "/admin/api/konton/losenord-status",
            json={
                "personnummer": personnummer,
                "email": email,
                "csrf_token": "test-token",
            },
            headers={"X-CSRF-Token": "test-token"},
        )

    assert response.status_code == 200
    data = response.get_json()
    assert data["status"] == "success"
    assert data["data"]["password_created"] is False
    assert data["data"]["status"] == "pending"


def test_admin_send_create_password_link(empty_db, monkeypatch):
    monkeypatch.setenv("DISABLE_EMAILS", "false")
    personnummer = "19900202-2222"
    email = "NyttKonto@Example.COM"
    assert functions.admin_create_user(email, "Nytt Konto", personnummer)

    sent = {}

    def _fake_send_creation_email(to_email, link):
        sent["to_email"] = to_email
        sent["link"] = link

    monkeypatch.setattr(app.email_service, "send_creation_email", _fake_send_creation_email)

    with _admin_client() as client:
        response = client.post(
            "/admin/api/konton/skapa-losenordslank",
            json={
                "personnummer": personnummer,
                "email": email,
                "csrf_token": "test-token",
            },
            headers={"X-CSRF-Token": "test-token"},
        )

    assert response.status_code == 200
    data = response.get_json()
    assert data["status"] == "success"
    assert "link" not in data
    assert data["delivery"] == "accepterat_av_smtp"
    assert sent["to_email"] == functions.normalize_email(email)
    assert "create_user" in sent["link"]




def test_admin_password_status_without_email(empty_db):
    personnummer = "19900707-7777"
    email = "pending-no-email@example.com"
    assert functions.admin_create_user(email, "Väntande Utan Epost", personnummer)

    with _admin_client() as client:
        response = client.post(
            "/admin/api/konton/losenord-status",
            json={
                "personnummer": personnummer,
                "csrf_token": "test-token",
            },
            headers={"X-CSRF-Token": "test-token"},
        )

    assert response.status_code == 200
    data = response.get_json()
    assert data["status"] == "success"
    assert data["data"]["password_created"] is False
    assert data["data"]["status"] == "pending"


def test_admin_send_create_password_link_rejects_override_email(empty_db, monkeypatch):
    personnummer = "19900808-8888"
    account_email = "konto@example.com"
    override_email = "annan.mottagare@example.com"
    assert functions.admin_create_user(account_email, "Override Mottagare", personnummer)

    sent = {}

    def _fake_send_creation_email(to_email, link):
        sent["to_email"] = to_email
        sent["link"] = link

    monkeypatch.setattr(app.email_service, "send_creation_email", _fake_send_creation_email)

    with _admin_client() as client:
        response = client.post(
            "/admin/api/konton/skapa-losenordslank",
            json={
                "personnummer": personnummer,
                "email": override_email,
                "csrf_token": "test-token",
            },
            headers={"X-CSRF-Token": "test-token"},
        )

    assert response.status_code == 409
    data = response.get_json()
    assert data["status"] == "error"
    assert sent == {}


def test_admin_send_create_password_link_rejects_invalid_email(empty_db, monkeypatch):
    personnummer = "19901010-1010"
    email = "konto-for-ogiltig-epost@example.com"
    assert functions.admin_create_user(email, "Ogiltig Epost", personnummer)

    called = {"sent": False}

    def _fake_send_creation_email(_to_email, _link):
        called["sent"] = True

    monkeypatch.setattr(app.email_service, "send_creation_email", _fake_send_creation_email)

    with _admin_client() as client:
        response = client.post(
            "/admin/api/konton/skapa-losenordslank",
            json={
                "personnummer": personnummer,
                "email": "inte-en-epostadress",
                "csrf_token": "test-token",
            },
            headers={"X-CSRF-Token": "test-token"},
        )

    assert response.status_code == 400
    data = response.get_json()
    assert data["status"] == "error"
    assert data["message"] == "Ogiltig e-postadress."
    assert called["sent"] is False


def test_admin_send_create_password_link_without_email(empty_db, monkeypatch):
    personnummer = "19900909-9999"
    email = "utskickfritt@example.com"
    assert functions.admin_create_user(email, "Lank Endast", personnummer)

    called = {"sent": False}

    def _fake_send_creation_email(_to_email, _link):
        called["sent"] = True

    monkeypatch.setattr(app.email_service, "send_creation_email", _fake_send_creation_email)

    with _admin_client() as client:
        response = client.post(
            "/admin/api/konton/skapa-losenordslank",
            json={
                "personnummer": personnummer,
                "csrf_token": "test-token",
            },
            headers={"X-CSRF-Token": "test-token"},
        )

    assert response.status_code == 200
    data = response.get_json()
    assert data["status"] == "success"
    assert "link" not in data
    assert data["delivery"] == "avstangt"
    assert called["sent"] is False

def test_admin_password_status_active_account(empty_db):
    personnummer = "19900606-6666"
    email = "active@example.com"
    assert functions.admin_create_user(email, "Aktiv Användare", personnummer)
    pnr_hash = functions.hash_value(functions.normalize_personnummer(personnummer))
    assert functions.user_create_user("AktivtLosen1!", pnr_hash)

    with _admin_client() as client:
        response = client.post(
            "/admin/api/konton/losenord-status",
            json={
                "personnummer": personnummer,
                "email": email,
                "csrf_token": "test-token",
            },
            headers={"X-CSRF-Token": "test-token"},
        )

    assert response.status_code == 200
    data = response.get_json()
    assert data["status"] == "success"
    assert data["data"]["password_created"] is True
    assert data["data"]["status"] == "active"


def test_admin_send_create_password_link_rejects_active_account(empty_db, monkeypatch):
    personnummer = "19900303-3333"
    email = "redanaktiv@example.com"
    assert functions.admin_create_user(email, "Redan Aktiv", personnummer)
    pnr_hash = functions.hash_value(functions.normalize_personnummer(personnummer))
    assert functions.user_create_user("AktivtLosen1!", pnr_hash)

    called = {"sent": False}

    def _fake_send_creation_email(_to_email, _link):
        called["sent"] = True

    monkeypatch.setattr(app.email_service, "send_creation_email", _fake_send_creation_email)

    with _admin_client() as client:
        response = client.post(
            "/admin/api/konton/skapa-losenordslank",
            json={
                "personnummer": personnummer,
                "email": email,
                "csrf_token": "test-token",
            },
            headers={"X-CSRF-Token": "test-token"},
        )

    assert response.status_code == 404
    assert called["sent"] is False


def test_admin_password_status_requires_csrf(empty_db):
    personnummer = "19900404-4444"
    email = "csrf-status@example.com"
    assert functions.admin_create_user(email, "CSRF Status", personnummer)

    with _admin_client() as client:
        response = client.post(
            "/admin/api/konton/losenord-status",
            json={"personnummer": personnummer, "email": email},
        )

    assert response.status_code == 400
    data = response.get_json()
    assert data["status"] == "error"
    assert data["message"] == "Ogiltig CSRF-token."


def test_admin_send_create_password_link_requires_csrf(empty_db):
    personnummer = "19900505-5555"
    email = "csrf-link@example.com"
    assert functions.admin_create_user(email, "CSRF Länk", personnummer)

    with _admin_client() as client:
        response = client.post(
            "/admin/api/konton/skapa-losenordslank",
            json={"personnummer": personnummer, "email": email},
        )

    assert response.status_code == 400
    data = response.get_json()
    assert data["status"] == "error"
    assert data["message"] == "Ogiltig CSRF-token."
