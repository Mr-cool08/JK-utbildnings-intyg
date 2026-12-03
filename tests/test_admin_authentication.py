from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from types import SimpleNamespace

import pytest
from sqlalchemy import delete, func, select, update

from app import app
from functions import requests as request_limits
from functions.admin_authentication import authenticate_admin_account, record_admin_login
from functions.admin_panel import http as admin_http
from functions.database import admin_accounts_table, admin_audit_log_table
from functions.hashing import verify_password


def _login(client, username: str = "test_admin", password: str = "test_password_123"):
    client.get("/login_admin")
    with client.session_transaction() as browser:
        token = browser["csrf_token"]
    return client.post(
        "/login_admin", data={"username": username, "password": password, "csrf_token": token}
    )


def test_legacy_cookie_cannot_authorize_an_administrative_request(empty_db):
    with app.test_client() as client:
        with client.session_transaction() as browser:
            browser.update(admin_logged_in=True, admin_username="test_admin")
        assert client.get("/admin").status_code == 302
        assert client.get("/admin/api/konton/lista").status_code == 403
        with client.session_transaction() as browser:
            assert "admin_logged_in" not in browser and "admin_username" not in browser


def test_existing_credentials_migrate_once_and_identify_its_actor(empty_db, monkeypatch):
    with app.test_client() as client:
        assert _login(client).status_code == 302
        page = client.get("/admin")
        assert (
            page.status_code == 200 and b"Inloggad som" in page.data and b"test_admin" in page.data
        )
        with client.session_transaction() as browser:
            account_id = browser["admin_id"]
        with empty_db.connect() as conn:
            record = conn.execute(select(admin_accounts_table)).one()
            assert record.id == account_id and record.password_hash != "test_password_123"
            assert verify_password(record.password_hash, "test_password_123")
            assert record.email is None
            assert record.last_login_at is not None
            events = conn.execute(select(admin_audit_log_table)).all()
            assert {event.admin_account_id for event in events} == {account_id}
            assert {event.admin_account_username for event in events} == {"test_admin"}

    monkeypatch.setenv("admin_password", "syntetiskt-nytt-miljolosenord")
    assert _login(app.test_client(), password="syntetiskt-nytt-miljolosenord").status_code == 401
    assert _login(app.test_client()).status_code == 302
    with empty_db.connect() as conn:
        assert conn.scalar(select(func.count()).select_from(admin_accounts_table)) == 1


def test_missing_bootstrap_configuration_leaves_database_ready_for_setup(empty_db, monkeypatch):
    client = app.test_client()
    with monkeypatch.context() as environment:
        environment.delenv("admin_password")
        response = _login(client)

    assert response.status_code == 503
    assert "Administratörsinloggningen är inte tillgänglig." in response.text
    assert client.get("/admin").headers["Location"] == "/login_admin"
    with empty_db.connect() as conn:
        assert conn.scalar(select(func.count()).select_from(admin_accounts_table)) == 0
        assert conn.scalar(select(func.count()).select_from(admin_audit_log_table)) == 0

    assert _login(client).status_code == 302
    assert client.get("/admin").status_code == 200


def test_admin_login_limit_precedes_bootstrap_and_recovers_after_window(empty_db, monkeypatch):
    clock = SimpleNamespace(now=1_000.0)
    monkeypatch.setattr(request_limits, "time", SimpleNamespace(time=lambda: clock.now))
    monkeypatch.setattr(request_limits, "_public_form_attempts", {})
    monkeypatch.setattr(request_limits, "_last_cleanup", 0.0)
    client = app.test_client()

    for _ in range(request_limits._PUBLIC_FORM_LIMIT):
        assert _login(client, password="syntetiskt-fel").status_code == 401
    limited = _login(client)
    assert limited.status_code == 429
    assert "För många inloggningsförsök" in limited.text
    assert client.get("/admin").headers["Location"] == "/login_admin"
    with empty_db.connect() as conn:
        assert conn.scalar(select(func.count()).select_from(admin_accounts_table)) == 0
        assert conn.scalar(select(func.count()).select_from(admin_audit_log_table)) == 0

    clock.now += request_limits._PUBLIC_FORM_WINDOW + 1
    assert _login(client).status_code == 302
    assert client.get("/admin").status_code == 200


def test_admin_session_expiry_revokes_access_to_audit_even_after_read(empty_db, monkeypatch):
    client = app.test_client()
    assert _login(client).status_code == 302
    with client.session_transaction() as browser:
        issued = browser["admin_login_time"]
        csrf = browser["csrf_token"]
    clock = SimpleNamespace(now=issued + 12 * 60 * 60)
    monkeypatch.setattr(admin_http, "time", SimpleNamespace(time=lambda: clock.now))

    audit_path = "/admin/revisionshistorik"
    audit = client.get(audit_path)
    assert audit.status_code == 200 and "loggade in som administratör" in audit.text
    with client.session_transaction() as browser:
        assert browser["admin_login_time"] == issued

    clock.now += 1
    expired = client.post(audit_path, data={"csrf_token": csrf})
    assert expired.status_code == 302 and expired.headers["Location"] == "/login_admin"
    assert "loggade in som administratör" not in expired.text
    with client.session_transaction() as browser:
        assert not {"admin_id", "admin_session_version", "admin_login_time"} & browser.keys()


@pytest.mark.parametrize("database_fixture", ["empty_db", "postgres_admin_db"])
def test_login_timestamp_tracks_only_accepted_logins(request, database_fixture):
    db = request.getfixturevalue(database_fixture)
    client = app.test_client()
    assert _login(client).status_code == 302
    with db.connect() as conn:
        original = conn.execute(select(admin_accounts_table)).one()

    assert client.get("/admin").status_code == 200
    assert _login(app.test_client(), password="syntetiskt-fel").status_code == 401
    with db.connect() as conn:
        record = conn.execute(select(admin_accounts_table)).one()
        assert record.last_login_at == original.last_login_at

    assert _login(app.test_client()).status_code == 302
    with db.connect() as conn:
        record = conn.execute(select(admin_accounts_table)).one()
        assert record.last_login_at > original.last_login_at
        assert record.updated_at == original.updated_at


def test_last_login_rolls_back_if_audit_cannot_be_written(empty_db, monkeypatch):
    actor = authenticate_admin_account("test_admin", "test_password_123")
    assert actor is not None

    def fail_audit(*args, **kwargs):
        raise RuntimeError("Simulerat fel i revisionshistoriken")

    monkeypatch.setattr("functions.admin_authentication.log_admin_action", fail_audit)
    with pytest.raises(RuntimeError, match="Simulerat fel"):
        record_admin_login(actor)
    with empty_db.connect() as conn:
        assert conn.scalar(select(admin_accounts_table.c.last_login_at)) is None
        assert conn.scalar(select(func.count()).select_from(admin_audit_log_table)) == 1


def test_deactivated_account_cannot_record_a_previously_verified_login(empty_db):
    actor = authenticate_admin_account("test_admin", "test_password_123")
    assert actor is not None
    with empty_db.begin() as conn:
        conn.execute(update(admin_accounts_table).values(active=False))

    assert record_admin_login(actor) is None
    with empty_db.connect() as conn:
        assert conn.scalar(select(admin_accounts_table.c.last_login_at)) is None
        assert conn.scalar(select(func.count()).select_from(admin_audit_log_table)) == 1


def test_migration_marker_prevents_legacy_credentials_from_bootstrapping_again(empty_db):
    assert authenticate_admin_account("test_admin", "test_password_123") is not None
    assert authenticate_admin_account("missing", "syntetiskt-fel") is None
    with empty_db.begin() as conn:
        conn.execute(update(admin_accounts_table).values(active=False))
    assert authenticate_admin_account("test_admin", "test_password_123") is None
    # Emulate an accidentally emptied isolated account table while retaining migration state.
    with empty_db.begin() as conn:
        conn.execute(delete(admin_audit_log_table))
        conn.execute(delete(admin_accounts_table))
    assert authenticate_admin_account("test_admin", "test_password_123") is None


def test_legacy_bootstrap_serializes_in_real_postgres(postgres_admin_db):
    start = Barrier(2)

    def authenticate():
        start.wait(timeout=10)
        return authenticate_admin_account("test_admin", "test_password_123")

    with ThreadPoolExecutor(max_workers=2) as pool:
        work = [pool.submit(authenticate) for _ in range(2)]
        actors = [result.result(timeout=15) for result in work]
    assert actors[0] is not None and actors[0] == actors[1]
    with postgres_admin_db.connect() as conn:
        assert conn.scalar(select(func.count()).select_from(admin_accounts_table)) == 1
        assert conn.scalar(select(func.count()).select_from(admin_audit_log_table)) == 1


# Copyright (c) Liam Suorsa and Mika Suorsa
