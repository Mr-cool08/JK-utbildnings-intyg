from flask import g
import pytest
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError

import functions
from app import app
from functions import password_resets
from functions.admin import AdminActor, log_admin_action
from functions.admin_panel.audit import admin_audit
from functions.database import (
    admin_accounts_table, admin_audit_log_table, companies_table, password_resets_table,
)


def _actor(conn, username, *, password_hash="oanvand-syntetisk-referens"):
    display_name = "Syntetisk administratör"
    version = "V" * 32
    result = conn.execute(admin_accounts_table.insert().values(
        username=username,
        username_key=username.casefold(),
        display_name=display_name,
        password_hash=password_hash,
        session_version=version,
    ))
    return AdminActor(result.inserted_primary_key[0], username, display_name, version)


def test_audit_identifies_two_actors_and_survives_rename_and_deactivation(empty_db):
    with empty_db.begin() as conn:
        first = _actor(conn, "syntetisk-etta")
        second = _actor(conn, "syntetisk-tvaa")
        log_admin_action("Äldre namn", "ändrade äldre post", "intyg=1", conn=conn)

    with app.test_request_context("/admin/intyg/2", method="POST"):
        g.admin_actor = first
        log_admin_action("gemensamt gamla namnet", "ändrade första intyget", "intyg=2")

    with app.test_request_context("/admin/intyg/3", method="POST"):
        g.admin_actor = second
        log_admin_action("gemensamt gamla namnet", "ändrade andra intyget", "intyg=3")

    with empty_db.begin() as conn:
        conn.execute(admin_accounts_table.update().where(admin_accounts_table.c.id == first.id).values(
            display_name="Ändrat namn", username="nytt-login", username_key="nytt-login", active=False,
        ))

    audit = admin_audit_log_table.c
    with empty_db.connect() as conn:
        legacy, event_one, event_two = conn.execute(select(admin_audit_log_table).order_by(audit.id)).mappings()
    assert legacy["admin"] == "Äldre namn"
    assert legacy["admin_account_id"] is None and legacy["admin_account_username"] is None
    assert event_one["admin_account_id"] == first.id
    assert event_two["admin_account_id"] == second.id
    assert event_one["admin"] == event_two["admin"] == "Syntetisk administratör"
    assert event_one["admin_account_username"] == "syntetisk-etta"
    assert event_two["admin_account_username"] == "syntetisk-tvaa"

    with app.test_request_context(f"/admin/revisionshistorik?administratorkonto={first.id}"):
        selected, status = admin_audit()
    assert status == 200 and "ändrade första intyget" in selected
    assert "ändrade andra intyget" not in selected and "ändrade äldre post" not in selected
    assert "syntetisk-etta · Konto" in selected and "nytt-login" in selected
    with app.test_request_context("/admin/revisionshistorik", method="POST", data={"administratorkonto": "aldre"}):
        legacy_view, status = admin_audit()
    assert status == 200 and "Äldre post · Konto okänt" in legacy_view
    assert "ändrade äldre post" in legacy_view and "ändrade första intyget" not in legacy_view


def test_verified_explicit_actor_overrides_unrelated_session_for_self_recovery(empty_db):
    with empty_db.begin() as conn:
        target = _actor(conn, "syntetisk-aterstallning")
        other = _actor(conn, "syntetisk-befintlig-session")
    with app.test_request_context("/login_admin/aterstallning/test", method="POST"):
        g.admin_actor = other
        log_admin_action("okänd", "återställde eget administratörslösenord", "", actor=target)
    with empty_db.connect() as conn:
        event = conn.execute(select(admin_audit_log_table)).mappings().one()
        assert event["admin_account_id"] == target.id
        assert event["admin_account_username"] == target.username
        assert target.session_version not in str(event) and target.session_version not in repr(target)


def test_two_real_admin_sessions_attribute_http_edits_to_their_own_accounts(empty_db):
    password = "Syntetisk testfras!42"
    password_hash = functions.hash_password(password)
    with empty_db.begin() as conn:
        first = _actor(conn, "syntetisk-a", password_hash=password_hash)
        second = _actor(conn, "syntetisk-b", password_hash=password_hash)
        row_id = conn.execute(companies_table.insert().values(
            name="Syntetiskt bolag", orgnr="0000000018",
        )).inserted_primary_key[0]

    rows_url = "/admin/advanced/api/rows/companies"
    for actor, ip in ((first, "192.0.2.1"), (second, "192.0.2.2")):
        client = app.test_client()
        client.environ_base["REMOTE_ADDR"] = ip
        assert client.get("/login_admin").status_code == 200
        with client.session_transaction() as browser:
            token = browser["csrf_token"]
        logged_in = client.post("/login_admin", data={
            "username": actor.username, "password": password, "csrf_token": token,
        })
        assert logged_in.status_code == 302
        with client.session_transaction() as browser:
            token = browser["csrf_token"]
        row, = client.get(rows_url).get_json()["rows"]
        response = client.put(f"{rows_url}/{row_id}", json={
            "revision": row["revision"], "values": {"invoice_reference": f"Testreferens {actor.id}"},
        }, headers={"X-CSRF-Token": token})
        assert response.status_code == 200

    audit = admin_audit_log_table.c
    with empty_db.connect() as conn:
        events = conn.execute(select(audit.admin_account_id, audit.admin_account_username).where(
            audit.action == "uppdaterade post"
        ).order_by(audit.id)).all()
    assert events == [(first.id, first.username), (second.id, second.username)]


def test_reset_token_and_individual_audit_roll_back_together(empty_db, monkeypatch):
    identity = functions.hash_value("9001011234")
    recipient = "syntetisk@example.invalid"
    with empty_db.begin() as conn:
        actor = _actor(conn, "syntetisk-reset")
        conn.execute(functions.users_table.insert().values(
            username="Syntetiskt standardkonto", email=recipient,
            personnummer=identity, password="oanvand-syntetisk-referens",
        ))

    def failed_audit(*args, **kwargs):
        log_admin_action(*args, **kwargs)
        raise SQLAlchemyError("Syntetiskt revisionsfel")

    with app.test_request_context("/admin/konton/aktiv/1", method="POST"):
        g.admin_actor = actor
        with monkeypatch.context() as context:
            context.setattr(password_resets, "log_admin_action", failed_audit)
            with pytest.raises(SQLAlchemyError, match="Syntetiskt revisionsfel"):
                password_resets.create_private_reset_token(identity, recipient, admin=actor.username)

        with empty_db.connect() as conn:
            assert conn.execute(select(admin_audit_log_table)).first() is None
            assert conn.execute(select(password_resets_table)).first() is None

        token = password_resets.create_private_reset_token(identity, recipient, admin=actor.username)

    with empty_db.connect() as conn:
        event = conn.execute(select(admin_audit_log_table)).mappings().one()
        conn.execute(select(password_resets_table)).one()
    assert event["admin_account_id"] == actor.id
    assert event["action"] == "begärde lösenordsåterställning"
    assert event["details"].startswith("konto=aktiv:")
    assert all(value not in str(event) for value in (recipient, token, identity))


def test_legacy_contact_correction_has_individual_audit_and_no_contact_snapshot(empty_db):
    recipient = "aldre-referens@example.invalid"
    email_hash = functions.hash_value(recipient)
    personnummer_hash = functions.hash_value("9101011234")
    with empty_db.begin() as conn:
        actor = _actor(conn, "syntetisk-rattelse")
        result = conn.execute(functions.pending_users_table.insert().values(
            username="Syntetiskt väntande konto", email=email_hash, personnummer=personnummer_hash,
        ))
        account_id = result.inserted_primary_key[0]
    with app.test_request_context("/admin/api/epost-hashar/komplettera", method="POST"):
        g.admin_actor = actor
        changed, _, _ = functions.complete_legacy_email_reference(
            "standardkonto", email_hash, recipient, personnummer_hash, admin=actor.username,
        )
    assert changed
    with empty_db.connect() as conn:
        entry = conn.execute(select(admin_audit_log_table)).mappings().one()
    assert entry["admin_account_id"] == actor.id
    assert f"konto=vantande:{account_id}" in entry["details"]
    assert all(value not in entry["details"] for value in (recipient, email_hash, personnummer_hash))


# Copyright (c) Liam Suorsa and Mika Suorsa
