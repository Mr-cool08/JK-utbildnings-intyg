from conftest import bind_test_admin_session
import re

import pytest
from flask import url_for

from app import app
from functions.admin_panel import authentication


def test_admin_login_renders_errors_and_rotates_csrf(empty_db, monkeypatch):
    monkeypatch.setattr(authentication, "register_public_submission", lambda _ip: True)
    with app.test_client() as client:
        page = client.get("/login_admin")
        token = re.search(rb'name="csrf-token" content="([^"]+)"', page.data)[1].decode()
        assert page.headers["Cache-Control"] == "no-store"

        wrong = client.post(
            "/login_admin",
            data={
                "username": "test_admin",
                "password": "Ogiltigt",
                "csrf_token": token,
            },
        )
        assert wrong.status_code == 401 and wrong.mimetype == "text/html"
        assert "Användarnamnet eller lösenordet är fel." in wrong.get_data(as_text=True)
        assert client.get("/admin").status_code == 302

        credentials = {"username": "test_admin", "password": "test_password_123"}
        assert client.post("/login_admin", data=credentials).status_code == 400
        success = client.post("/login_admin", data={**credentials, "csrf_token": token})
        assert success.status_code == 302 and success.location.endswith("/admin")
        with client.session_transaction() as browser_session:
            assert browser_session["csrf_token"] != token
        panel = client.get("/admin")
        assert panel.status_code == 200 and b'aria-current="page"' in panel.data
        assert panel.headers["Referrer-Policy"] == "no-referrer"


def test_all_admin_write_routes_require_csrf(empty_db):
    with app.test_client() as client:
        with client.session_transaction() as browser_session:
            bind_test_admin_session(browser_session)
            browser_session["csrf_token"] = "test-csrf"
        with app.test_request_context():
            operations = [
                (
                    method,
                    url_for(
                        rule.endpoint,
                        **{
                            key: 1 if "<int:" + key + ">" in rule.rule else "users"
                            for key in rule.arguments
                        },
                    ),
                )
                for rule in app.url_map.iter_rules()
                if rule.endpoint.startswith("admin.")
                for method in rule.methods & {"POST", "PUT", "PATCH", "DELETE"}
            ]
        assert operations
        for method, url in operations:
            response = client.open(url, method=method, query_string={"csrf_token": "test-csrf"})
            assert response.status_code in {400, 403}, (method, url, response.status_code)


@pytest.mark.parametrize("body", [["test-csrf"], 10, True])
def test_admin_rejects_non_object_json(empty_db, body):
    with app.test_client() as client:
        with client.session_transaction() as browser_session:
            bind_test_admin_session(browser_session)
            browser_session["csrf_token"] = "test-csrf"
        response = client.post(
            "/admin/api/oversikt",
            json=body,
            headers={
                "X-CSRF-Token": "test-csrf",
            },
        )
        assert response.status_code == 400
        assert response.get_json()["message"] == "Ogiltig begäran."


@pytest.mark.parametrize("path, payload, message", [
    ("/admin/api/oversikt", {"personnummer": 42}, "Ange personnummer som text."),
    ("/admin/api/radera-konto", {"bekrafta": True, "email": ["test@example.test"]},
     "Ange kontouppgifterna som text."),
    ("/admin/api/epost-hashar/komplettera", {"reference_type": {"type": "test"}},
     "Ange referensen och e-postadressen som text."),
    ("/admin/api/konton/uppdatera", {"username": True}, "Ange kontouppgifterna som text."),
    ("/admin/api/konton/losenord-status", {"email": 42},
     "Ange personnummer och e-postadress som text."),
])
def test_legacy_admin_account_actions_validate_text_fields(empty_db, path, payload, message):
    with app.test_client() as client:
        with client.session_transaction() as browser_session:
            bind_test_admin_session(browser_session)
            browser_session["csrf_token"] = "test-csrf"
        response = client.post(path, json=payload, headers={"X-CSRF-Token": "test-csrf"})
    assert response.status_code == 400
    assert response.get_json() == {"status": "error", "message": message}


def test_legacy_admin_account_removal_uses_safe_error(empty_db, monkeypatch):
    def fail_service(*args, **kwargs):
        raise ValueError("Syntetisk intern feldetalj")

    monkeypatch.setattr("functions.admin_delete_user_account_by_hash", fail_service)
    with app.test_client() as client:
        with client.session_transaction() as browser_session:
            bind_test_admin_session(browser_session)
            browser_session["csrf_token"] = "test-csrf"
        response = client.post(
            "/admin/api/radera-konto",
            json={"bekrafta": True, "personnummer": "19900101-1234"},
            headers={"X-CSRF-Token": "test-csrf"},
        )
    assert response.status_code == 500
    assert "Syntetisk intern feldetalj" not in response.get_json()["message"]


# Copyright (c) Liam Suorsa and Mika Suorsa
