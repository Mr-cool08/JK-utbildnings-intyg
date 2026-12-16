from datetime import datetime, timedelta, timezone
from secrets import token_urlsafe

import pytest
from sqlalchemy import select

from admin_test_helpers import sign_in_admin
from app import app
from functions import password_resets as resets
from functions.database import pending_users_table, supervisors_table, users_table
from functions.hashing import hash_password, hash_value
from functions.password_resets import create_password_reset_token, reset_password_with_token
from functions.supervisors import supervisor_activate_account
from functions.users import user_create_user
from services import account_email_changes as changes
from services import admin_work_companies as companies
from services import admin_work_people as people


_OLD = "befintlig@example.test"
_NEW = "ny-adress@example.test"
_NUMBER = "9001011234"
_ACTION = "/kontouppgifter/epostbyte"


@pytest.fixture
def sent(monkeypatch):
    messages = {}

    def send(address, token, *, owner):
        messages[owner] = (address, token)
        return True

    monkeypatch.setattr(changes, "_send", send)
    return messages


@pytest.fixture
def password():
    return token_urlsafe(24)


def _account(engine, *, old=_OLD, password=None):
    table = users_table if password else pending_users_table
    values = {"password": hash_password(password)} if password else {}
    with engine.begin() as conn:
        return conn.execute(table.insert().values(
            username="Testperson", email=old, personnummer=hash_value(_NUMBER), **values,
        )).inserted_primary_key[0]


def _post(client, path, **fields):
    page = client.get(path)
    assert page.status_code == 200
    with client.session_transaction() as session:
        csrf = session["csrf_token"]
    return client.post(path, data={**fields, "csrf_token": csrf})


def _address(engine, table=users_table):
    with engine.connect() as conn:
        return conn.scalar(select(table.c.email))


@pytest.mark.parametrize("db_fixture", ["empty_db", "admin_postgres"], ids=["sqlite", "postgresql"])
def test_private_reset_rechecks_address_when_issuing(request, db_fixture, password, monkeypatch):
    db = request.getfixturevalue(db_fixture)
    person = _account(db, password=password)
    with db.begin() as conn:
        def change_before_insert(size):
            conn.execute(users_table.update().where(users_table.c.id == person).values(email=_NEW))
            return token_urlsafe(size)

        with monkeypatch.context() as patch:
            patch.setattr(resets.secrets, "token_urlsafe", change_before_insert)
            with pytest.raises(ValueError, match="inget aktivt konto"):
                resets.create_account_reset_token(conn, person, _OLD)
        assert conn.scalar(select(resets.password_resets_table.c.id)) is None
        token = resets.create_account_reset_token(conn, person, _NEW)
    assert reset_password_with_token(token, token_urlsafe(24))


@pytest.mark.parametrize("db_fixture", ["empty_db", "admin_postgres"], ids=["sqlite", "postgresql"])
def test_private_reset_expires_while_waiting_for_lock(request, db_fixture, password, monkeypatch):
    db = request.getfixturevalue(db_fixture)
    _account(db, password=password)
    token = create_password_reset_token(_NUMBER, _OLD)
    issued = resets.get_password_reset(token)["created_at"]
    if issued.tzinfo is None:
        issued = issued.replace(tzinfo=timezone.utc)
    else:
        issued = issued.astimezone(timezone.utc)
    current = issued + timedelta(hours=47)
    lock = resets.lock_private_account_writes

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return current.astimezone(tz)

    def wait_for_lock(*args, **kwargs):
        nonlocal current
        lock(*args, **kwargs)
        current = issued + timedelta(hours=48, seconds=1)

    monkeypatch.setattr(resets, "datetime", Clock)
    monkeypatch.setattr(resets, "lock_private_account_writes", wait_for_lock)
    with db.connect() as conn:
        saved = conn.scalar(select(users_table.c.password))
    assert not reset_password_with_token(token, token_urlsafe(24))
    assert resets.get_password_reset(token)["used_at"] is None
    with db.connect() as conn:
        assert conn.scalar(select(users_table.c.password)) == saved


def test_admin_stages_private_email_change_and_both_mailboxes_confirm(empty_db, sent, password):
    person = _account(empty_db, password=password)
    admin = app.test_client()
    actor = sign_in_admin(admin)
    reset = create_password_reset_token(_NUMBER, _OLD)
    url = f"/admin/konton/active/{person}"
    version = people.person_detail("active", person)["version"]
    response = _post(admin, url, action="email", version=version, email=_NEW)
    assert response.status_code == 303
    assert _address(empty_db) == _OLD
    assert reset and sent[False][0] == _NEW and sent[True][0] == _OLD
    assert all(token not in admin.get(url).get_data(as_text=True) for _, token in sent.values())
    with empty_db.connect() as conn:
        row = conn.execute(select(changes._CHANGES)).mappings().one()
        assert row["actor_id"] == actor
        assert row["old_token"] != sent[True][1] and row["new_token"] != sent[False][1]

    recipient = app.test_client()
    new_path = f"{_ACTION}/{sent[False][1]}"
    old_path = f"{_ACTION}/{sent[True][1]}"
    assert recipient.post(new_path).status_code == 400
    assert _post(recipient, new_path).status_code == 200
    assert recipient.get(new_path).status_code == 410
    assert _address(empty_db) == _OLD
    assert _post(recipient, old_path).status_code == 200
    assert _address(empty_db) == _NEW
    assert recipient.get(old_path).status_code == 410
    assert not reset_password_with_token(reset, token_urlsafe(24))


def test_authenticated_owner_can_confirm_when_older_address_is_hashed(empty_db, sent, password):
    person = _account(empty_db, old=hash_value(_OLD), password=password)
    admin = app.test_client()
    sign_in_admin(admin)
    with app.app_context():
        version = people.person_detail("active", person)["version"]
        changes.request_change("active", person, _NEW, actor=1, version=version)
    assert sent[False][0] == _NEW and True not in sent
    assert admin.get(_ACTION).status_code == 403

    owner = app.test_client()
    login = _post(owner, "/login", personnummer=_NUMBER, password=password)
    assert login.status_code == 302 and login.location == "/dashboard"
    with empty_db.connect() as conn:
        request_id = conn.scalar(select(changes._CHANGES.c.id))
    assert _post(owner, _ACTION, request_id=request_id, password="fel").status_code == 400
    assert _post(owner, _ACTION, request_id=request_id, password=password).status_code == 200
    assert _address(empty_db) == hash_value(_OLD)
    assert _post(owner, f"{_ACTION}/{sent[False][1]}").status_code == 200
    assert _address(empty_db) == _NEW


def test_pending_email_change_does_not_apply_an_expired_or_replaced_request(empty_db, sent, monkeypatch):
    person = _account(empty_db)
    with app.app_context():
        version = people.person_detail("pending", person)["version"]
        changes.request_change("pending", person, _NEW, actor=1, version=version)
        superseded = sent[True][1]
        changes.request_change("pending", person, "annan@example.test", actor=1, version=version)
    recipient = app.test_client()
    assert recipient.get(f"{_ACTION}/{superseded}").status_code == 410
    path = f"{_ACTION}/{sent[True][1]}"
    assert recipient.get(path).status_code == 200
    with empty_db.connect() as conn:
        expiry = conn.scalar(select(changes._CHANGES.c.expires_at))
    monkeypatch.setattr(changes, "time", lambda: expiry)
    assert recipient.get(path).status_code == 410
    assert _address(empty_db, pending_users_table) == _OLD


def test_ordinary_activation_discards_pending_email_change(empty_db, sent, password):
    person = _account(empty_db)
    admin = app.test_client()
    sign_in_admin(admin)
    version = people.person_detail("pending", person)["version"]
    assert _post(
        admin, f"/admin/konton/pending/{person}", action="email", version=version, email=_NEW,
    ).status_code == 303
    with empty_db.connect() as conn:
        generation = conn.scalar(select(pending_users_table.c.activation_generation))
    assert user_create_user(password, hash_value(_NUMBER), activation_generation=generation)
    assert _address(empty_db) == _OLD
    assert admin.get(f"{_ACTION}/{sent[True][1]}").status_code == 410
    with empty_db.connect() as conn:
        assert conn.execute(select(changes._CHANGES)).first() is None


def test_company_activation_discards_pending_email_change(empty_db, sent, password):
    admin = app.test_client()
    actor = sign_in_admin(admin)
    company = companies.create_company({
        "name": "Testföretag", "orgnr": "5569668337", "login_name": "Testkontakt",
        "invoice_address": "Testgatan 1", "invoice_contact": "Testkontakt",
        "invoice_reference": "Repeterbart prov", "email": _OLD,
    }, actor=actor)
    login, = companies.get_company(company)["logins"]
    assert _post(
        admin, f"/admin/foretag/{company}", action="login_email", login_id=str(login["id"]),
        email=_NEW, version=login["version"],
    ).status_code == 303
    assert supervisor_activate_account(_OLD, password)
    assert _address(empty_db, supervisors_table) == _OLD
    assert admin.get(f"{_ACTION}/{sent[True][1]}").status_code == 410
    with empty_db.connect() as conn:
        assert conn.execute(select(changes._CHANGES)).first() is None


# Copyright (c) Liam Suorsa and Mika Suorsa
