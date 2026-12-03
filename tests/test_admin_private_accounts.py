import re

from conftest import bind_test_admin_session
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest
from sqlalchemy import func, select

from app import app
from functions.admin_private_accounts import correct_private_identity, create_standard_account
from functions.database import (
    admin_audit_log_table,
    pending_users_table,
    user_pdfs_table,
    users_table,
)
from functions.hashing import hash_value, normalize_personnummer
from functions.private_accounts import PrivateAccountConflict
from functions.users import user_create_user


_PERSONNUMMER = "19900101-0017"


def _client(is_admin=False):
    client = app.test_client()
    with client.session_transaction() as browser:
        browser["csrf_token"] = "csrf-test"
        if is_admin:
            bind_test_admin_session(browser, "Testadmin")
    return client


def _private_login(client):
    return client.post(
        "/login",
        data={
            "personnummer": _PERSONNUMMER,
            "password": "Losenord-test!",
            "csrf_token": "csrf-test",
        },
    )


def test_admin_creates_and_controls_private_account(empty_db):
    admin = _client(is_admin=True)
    form = {
        "personnummer": _PERSONNUMMER,
        "namn": "Kontotest",
        "epost": "test@example.test",
        "csrf_token": "csrf-test",
    }
    created = admin.post("/admin/konton/skapa", data=form)
    assert created.status_code == 303
    assert admin.post("/admin/konton/skapa", data=form).status_code == 409
    assert _PERSONNUMMER.encode() not in admin.get(created.location).data
    pending_path = created.location
    with empty_db.connect() as conn:
        pnr_hash = conn.scalar(select(pending_users_table.c.personnummer))
    assert pnr_hash == hash_value(normalize_personnummer(_PERSONNUMMER))
    gate = {"csrf_token": "csrf-test", "bekrafta": "ja"}
    assert admin.post(pending_path, data={**gate, "atgard": "sparra"}).status_code == 303
    assert not user_create_user("Losenord-test!", pnr_hash)
    assert admin.post(pending_path, data={**gate, "atgard": "ateraktivera"}).status_code == 303
    assert user_create_user("Losenord-test!", pnr_hash)
    with empty_db.connect() as conn:
        user_id = conn.scalar(select(users_table.c.id))

    user = _client()
    assert _private_login(user).status_code == 302
    login_cookie = user.get_cookie("session")
    assert user.get("/dashboard").status_code == 200
    active_path = f"/admin/konton/aktiv/{user_id}"
    assert admin.post(active_path, data={**gate, "atgard": "sparra"}).status_code == 303
    assert user.get("/dashboard").status_code == 302
    assert _private_login(_client()).status_code == 401
    assert admin.post(active_path, data={**gate, "atgard": "ateraktivera"}).status_code == 303
    user.set_cookie("session", login_cookie.value)
    assert user.get("/dashboard").status_code == 302
    assert _private_login(_client()).status_code == 302

    assert (
        admin.post(active_path, data={"atgard": "radera", "csrf_token": "csrf-test"}).status_code
        == 400
    )
    assert admin.post(active_path, data={**gate, "atgard": "radera"}).status_code == 303
    with empty_db.connect() as conn:
        assert conn.scalar(select(func.count()).select_from(users_table)) == 0
        assert conn.scalar(select(func.count()).select_from(admin_audit_log_table)) == 6


def test_private_account_registration_serializes_on_real_postgres(postgres_admin_db):
    barrier = Barrier(2)

    def create(email):
        barrier.wait(timeout=10)
        try:
            return create_standard_account(_PERSONNUMMER, email, "Samtidigt testkonto", "test")
        except PrivateAccountConflict:
            return None

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(create, ("first@example.test", "second@example.test")))
    assert sum(result is not None for result in results) == 1
    with postgres_admin_db.connect() as conn:
        assert conn.scalar(select(func.count()).select_from(pending_users_table)) == 1
        assert conn.scalar(select(func.count()).select_from(admin_audit_log_table)) == 1


def test_private_identity_correction_keeps_certificate_id(empty_db):
    create_standard_account(_PERSONNUMMER, "test@example.test", "Testkonto", "test")
    old_identity = hash_value(normalize_personnummer(_PERSONNUMMER))
    assert user_create_user("Losenord-test!", old_identity)
    new_personnummer = "19900201-0015"
    new_identity = hash_value(normalize_personnummer(new_personnummer))
    with empty_db.begin() as conn:
        account_id = conn.scalar(select(users_table.c.id))
        pdf_id = conn.execute(
            user_pdfs_table.insert().values(
                personnummer=old_identity,
                filename="syntetiskt.pdf",
                content=b"%PDF-test",
            )
        ).inserted_primary_key[0]
    correct_private_identity(account_id, old_identity, new_personnummer, "felskrivning", "test")
    with empty_db.connect() as conn:
        assert (
            conn.scalar(
                select(user_pdfs_table.c.personnummer).where(user_pdfs_table.c.id == pdf_id)
            )
            == new_identity
        )
        assert (
            conn.scalar(select(users_table.c.personnummer).where(users_table.c.id == account_id))
            == new_identity
        )
        details = conn.scalar(
            select(admin_audit_log_table.c.details).where(
                admin_audit_log_table.c.action == "rättade standardkontots identitet"
            )
        )
    assert old_identity not in details and new_identity not in details


def test_account_list_filters_survive_detail_and_change(empty_db):
    account_id = create_standard_account(_PERSONNUMMER, "test@example.test", "Testkonto", "test")
    admin = _client(is_admin=True)
    result = admin.post("/admin/konton", data={
        "csrf_token": "csrf-test", "sok": "test@example.test", "status": "vantande",
        "sortering": "namn-fallande",
    })
    assert result.status_code == 200
    detail_link = re.search(
        rf'href="(/admin/konton/vantande/{account_id}\?lista=[^"]+)"',
        result.get_data(as_text=True),
    ).group(1)
    assert "test@example.test" not in detail_link
    detail = admin.post(detail_link, data={
        "csrf_token": "csrf-test", "namn": "Nytt namn", "epost": "test@example.test",
        "atgard": "uppdatera",
    }, follow_redirects=True)
    assert detail.status_code == 200
    back_link = re.search(
        r'href="(/admin/konton\?lista=[^"]+)">Tillbaka till standardkonton',
        detail.get_data(as_text=True),
    ).group(1)
    restored = admin.get(back_link).get_data(as_text=True)
    assert 'type="search" value="test@example.test"' in restored
    assert 'value="vantande" selected' in restored
    assert 'value="namn-fallande" selected' in restored
    assert "Nytt namn" in restored

    second_session = _client(is_admin=True)
    with second_session.session_transaction() as browser:
        browser["csrf_token"] = "annat-testvärde"
    assert 'type="search" value=""' in second_session.get(back_link).get_data(as_text=True)


@pytest.mark.parametrize("detail, status, message", [
    ("Det väntande kontot är spärrat.", 400, "Det väntande kontot är spärrat."),
    ("Syntetisk intern feldetalj", 503, "Kunde inte köa skapa-konto-länken."),
])
def test_activation_exposes_only_approved_error_messages(empty_db, monkeypatch, detail, status, message):
    create_standard_account(_PERSONNUMMER, "test@example.test", "Testkonto", "test")

    def fail_service(*args, **kwargs):
        raise ValueError(detail)

    monkeypatch.setattr("functions.admin_panel.accounts._deliver_private_activation", fail_service)
    response = _client(is_admin=True).post(
        "/admin/api/konton/skapa-losenordslank",
        json={"personnummer": _PERSONNUMMER},
        headers={"X-CSRF-Token": "csrf-test"},
    )
    assert response.status_code == status
    assert response.get_json() == {"status": "error", "message": message}


# Copyright (c) Liam Suorsa and Mika Suorsa
