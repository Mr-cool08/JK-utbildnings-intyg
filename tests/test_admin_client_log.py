# Copyright (c) Liam Suorsa and Mika Suorsa
import app


from admin_test_helpers import sign_in_admin


def _admin_client():
    client = app.app.test_client()
    sign_in_admin(client, "loggadmin", csrf_token="test-token")
    return client


def test_admin_client_log_records_warning_without_form_values(_empty_db, caplog, monkeypatch):
    monkeypatch.setattr(app.logger, "propagate", True)
    client = _admin_client()
    payload = {
        "message": "Svarade inte med JSON.",
        "context": "Testlogg",
        "url": "https://example.test/admin/api/ansokningar",
        "status": 502,
        "details": {"contentType": "text/html"},
    }
    response = client.post(
        "/admin/api/klientlogg", json=payload, headers={"X-CSRF-Token": "test-token"},
    )

    assert response.status_code == 200
    assert response.get_json()["status"] == "success"
    assert "HTTP-status 502" in caplog.text
    assert "https://example.test" not in caplog.text
    assert "Svarade inte med JSON" not in caplog.text


def test_admin_client_log_rejects_invalid_payload(_empty_db):
    client = _admin_client()

    response = client.post(
        "/admin/api/klientlogg", data="invalid", content_type="text/plain",
        headers={"X-CSRF-Token": "test-token"},
    )

    assert response.status_code == 400
    assert response.get_json()["status"] == "error"

# Copyright (c) Liam Suorsa and Mika Suorsa
