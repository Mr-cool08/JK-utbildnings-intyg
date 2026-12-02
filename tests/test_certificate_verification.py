# Copyright (c) Liam Suorsa and Mika Suorsa
from conftest import bind_test_admin_session
import os
import sys

sys.path.append(os.path.dirname(os.path.dirname(__file__)))

import app  # noqa: E402
import functions  # noqa: E402


def test_verify_certificate_caching(empty_db, monkeypatch):
    functions.verify_certificate.cache_clear()
    assert not functions.verify_certificate("19900101-1234")

    def fail_get_engine():
        raise AssertionError("verify_certificate should use cached value")

    monkeypatch.setattr("functions.users.get_engine", fail_get_engine)
    assert not functions.verify_certificate("19900101-1234")


def test_admin_verification_uses_protected_form(empty_db):
    with app.app.test_client() as client:
        with client.session_transaction() as sess:
            bind_test_admin_session(sess)
            sess["csrf_token"] = "test-token"
        response = client.post(
            "/admin/api/intyg/verifiera",
            json={"personnummer": "19900101-0017"},
            headers={"X-CSRF-Token": "test-token"},
        )
        assert response.status_code == 404
        assert "inte verifierat" in response.get_data(as_text=True).lower()
        assert client.get("/verify_certificate/19900101-0017").status_code == 404
