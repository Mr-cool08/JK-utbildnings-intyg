from concurrent.futures import ThreadPoolExecutor
from secrets import token_urlsafe
from threading import Barrier

import pytest
from sqlalchemy import select

from app import app
from functions.admin_workspace import identity
from functions.database import admin_accounts_table, admin_audit_log_table
from functions.emails import service as email

from admin_test_helpers import sign_in_admin


@pytest.mark.parametrize(("length", "expected"), [(13, 401), (14, 303), (256, 303), (257, 401)])
def test_bootstrap_password_length(empty_db, monkeypatch, length, expected):
    password = "å" + token_urlsafe(200)[:length - 1]
    monkeypatch.setenv("admin_username", "uradmin")
    monkeypatch.setenv("admin_password", password)
    client = app.test_client()
    assert client.get("/login_admin").status_code == 200
    with client.session_transaction() as sess:
        token = sess["csrf_token"]
    response = client.post("/login_admin", data={
        "username": "uradmin", "password": password, "csrf_token": token,
    })
    assert response.status_code == expected
    if expected == 401:
        assert client.get("/admin").status_code == 302
        with empty_db.connect() as conn:
            assert conn.scalar(select(admin_accounts_table.c.id)) is None
            assert conn.scalar(select(admin_audit_log_table.c.id)) is None


def test_admin_login_blocks_sixth_attempt_even_with_valid_password(empty_db, monkeypatch):
    password = token_urlsafe(24)
    monkeypatch.setenv("admin_username", "uradmin")
    monkeypatch.setenv("admin_password", password)
    client = app.test_client()
    assert client.get("/login_admin").status_code == 200
    with client.session_transaction() as sess:
        token = sess["csrf_token"]
    data = {"username": "uradmin", "password": token_urlsafe(24), "csrf_token": token}
    for _ in range(5):
        assert client.post("/login_admin", data=data).status_code == 401
    data["password"] = password
    assert client.post("/login_admin", data=data).status_code == 429
    with empty_db.connect() as conn:
        assert conn.scalar(select(admin_accounts_table.c.id)) is None


def test_original_account_is_used_only_for_bootstrap(empty_db, monkeypatch):
    monkeypatch.setenv("admin_username", "uradmin")
    bootstrap_password = token_urlsafe(24)
    monkeypatch.setenv("admin_password", bootstrap_password)
    client = app.test_client()
    data = {"username": "uradmin", "password": bootstrap_password}
    assert client.post("/login_admin", data=data).status_code == 400
    assert client.get("/login_admin").status_code == 200
    with client.session_transaction() as sess:
        data["csrf_token"] = sess["csrf_token"]
    assert client.post("/login_admin", data=data).status_code == 303
    assert client.get("/admin").status_code == 200
    with empty_db.connect() as conn:
        row = conn.execute(select(admin_accounts_table)).one()
        assert row.password_hash != data["password"]
        record = conn.execute(select(admin_audit_log_table)).one()
        assert record.admin_id == row.id
    changed_environment_password = token_urlsafe(24)
    monkeypatch.setenv("admin_password", changed_environment_password)
    assert identity.authenticate("uradmin", changed_environment_password) is None
    assert identity.authenticate("uradmin", data["password"]).id == row.id


def test_account_access_removed_and_audit_uses_stable_id(empty_db):
    first = app.test_client()
    second = app.test_client()
    owner = sign_in_admin(first, "ansvarig")
    other = sign_in_admin(second, "kollega")
    url = f"/admin/administratorer/{other}"
    assert first.post(url, data={"action": "inaktivera", "version": 1}).status_code == 400
    assert first.post(url, data={
        "action": "inaktivera", "version": 1, "csrf_token": "test-token", "confirm": "ja",
    }).status_code == 303
    assert second.get("/admin").status_code == 302
    assert second.get("/admin/api/konton/lista").status_code == 403
    response = first.post(f"/admin/administratorer/{owner}", data={
        "action": "inaktivera", "version": 1, "csrf_token": "test-token", "confirm": "ja",
    })
    assert response.status_code == 400
    assert "Minst ett fungerande" in response.text
    with empty_db.connect() as conn:
        row = conn.execute(select(admin_audit_log_table)).one()
        assert row.admin_id == owner and row.object_id == other


def test_recovery_link_is_single_use_and_updates_all_sessions(empty_db):
    client = app.test_client()
    pk = sign_in_admin(client, "testadministratör")
    table = admin_accounts_table
    with empty_db.begin() as conn:
        conn.execute(table.update().where(table.c.id == pk).values(
            recovery_email="admin@example.test",
        ))
    issued = identity.issue_recovery("testadministratör")
    assert issued is not None
    _, token, _ = issued
    assert identity.issue_recovery("testadministratör") is None
    password = "Ett syntetiskt nytt testlösenord"
    assert identity.complete_recovery(token, password, password)
    assert not identity.complete_recovery(token, password, password)
    assert client.get("/admin").status_code == 302
    assert identity.authenticate("testadministratör", password).id == pk


@pytest.mark.parametrize(
    ("smtp_result", "expected_status", "expected_result"),
    [
        (True, 303, "smtp-accepterat"),
        (False, 400, "avstängt"),
        ("smtp_mottagare_avvisad", 400, "misslyckat"),
        ("smtp_osakert", 400, "okänt"),
    ],
)
def test_admin_recovery_records_the_real_delivery_result(
    empty_db, monkeypatch, smtp_result, expected_status, expected_result,
):
    client = app.test_client()
    actor = sign_in_admin(client, "ansvarig-handläggare")
    target = sign_in_admin(app.test_client(), "testadministratör")
    accounts = admin_accounts_table
    with empty_db.begin() as conn:
        conn.execute(accounts.update().where(accounts.c.id == target).values(
            recovery_email="admin@example.test",
        ))

    def deliver(recipient, subject, body):
        assert recipient == "admin@example.test"
        assert "30 minuter" in body
        assert "48 timmar" not in body
        if isinstance(smtp_result, str):
            raise email.EmailDeliveryError(smtp_result, "Lokalt provutfall")
        return smtp_result

    monkeypatch.setattr(email, "should_disable_email_sending", lambda: False)
    monkeypatch.setattr(email, "send_email", deliver)
    response = client.post(f"/admin/administratorer/{target}", data={
        "action": "aterstall", "version": 1, "csrf_token": "test-token", "confirm": "ja",
    })
    assert response.status_code == expected_status
    with empty_db.connect() as conn:
        log = admin_audit_log_table
        event = conn.execute(select(log).where(log.c.object_id == target)).one()
    assert event.admin_id == actor
    assert event.result == expected_result
    assert "admin@example.test" not in event.details


def test_old_flag_session_cannot_access_administrative_routes(empty_db):
    client = app.test_client()
    with client.session_transaction() as sess:
        sess["admin_logged_in"] = True
        sess["admin_username"] = "föråldrad session"
    assert client.get("/admin").status_code == 302
    assert client.get("/admin/api/konton/lista").status_code == 403
    assert client.get("/admin/advanced/api/schema/users").status_code == 403


def test_concurrent_postgres_deactivation_leaves_one_admin(admin_postgres):
    first = sign_in_admin(app.test_client(), "testetta")
    second = sign_in_admin(app.test_client(), "testtvåa")
    start = Barrier(2, timeout=5)

    def deactivate(account):
        actor = identity.session_identity(account, 1)
        assert actor is not None
        start.wait()
        try:
            identity.update_administrator(actor, account, 1, action="inaktivera")
        except ValueError as exc:
            assert "Minst ett" in str(exc)
            return False
        return True

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(deactivate, [first, second])) == [False, True]
    with admin_postgres.connect() as conn:
        assert conn.scalars(select(admin_accounts_table.c.active)).all().count(True) == 1


# Copyright (c) Liam Suorsa and Mika Suorsa
