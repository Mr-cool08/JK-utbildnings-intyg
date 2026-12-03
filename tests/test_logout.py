# Copyright (c) Liam Suorsa and Mika Suorsa
from conftest import bind_test_admin_session
import app


def test_logout_clears_user_session(user_db):
    with app.app.test_client() as client:
        with client.session_transaction() as sess:
            sess["csrf_token"] = "test-token"
        client.post(
            "/login",
            data={
                "personnummer": "9001011234",
                "password": "secret",
                "csrf_token": "test-token",
            },
        )
        with client.session_transaction() as sess:
            assert sess.get("user_logged_in")
        client.get("/logout")
        with client.session_transaction() as sess:
            assert "user_logged_in" not in sess
            assert "personnummer" not in sess


def test_logout_clears_admin_session(user_db):
    with app.app.test_client() as client:
        with client.session_transaction() as sess:
            bind_test_admin_session(sess)
            sess["csrf_token"] = "test-token"
        confirm = client.get("/logout", follow_redirects=True)
        assert confirm.status_code == 200
        with client.session_transaction() as sess:
            assert sess["admin_logged_in"] is True
        assert client.post("/admin/logga-ut").status_code == 400
        response = client.post("/admin/logga-ut", data={"csrf_token": "test-token"})
        assert response.status_code == 303
        with client.session_transaction() as sess:
            assert "admin_logged_in" not in sess
