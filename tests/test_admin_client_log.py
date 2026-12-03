# Copyright (c) Liam Suorsa and Mika Suorsa
from conftest import bind_test_admin_session
import app


def _admin_client():
    client = app.app.test_client()
    with client.session_transaction() as sess:
        bind_test_admin_session(sess, "loggadmin")
        sess["csrf_token"] = "test-token"
    return client


def test_admin_client_log_records_warning(_empty_db):
    client = _admin_client()
    payload = {
        "message": "Svarade inte med JSON.",
        "context": "Testlogg",
        "url": "https://example.test/admin/api/ansokningar",
        "status": 502,
        "details": {"contentType": "text/html"},
    }
    response = client.post(
        "/admin/api/klientlogg", json=payload, headers={"X-CSRF-Token": "test-token"}
    )

    assert response.status_code == 200
    assert response.get_json()["status"] == "success"


def test_admin_client_log_rejects_invalid_payload(_empty_db):
    client = _admin_client()

    response = client.post(
        "/admin/api/klientlogg", data="invalid", content_type="text/plain",
        headers={"X-CSRF-Token": "test-token"},
    )

    assert response.status_code == 400
    assert response.get_json()["status"] == "error"

# Copyright (c) Liam Suorsa and Mika Suorsa
