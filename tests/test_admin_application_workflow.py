from conftest import bind_test_admin_session
import re
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError

import app
import functions
from functions import applications
from functions.admin_panel import applications as application_routes
from functions.database import admin_mail_attempts_table as applications_mail


@pytest.fixture
def admin_client(empty_db):
    with app.app.test_client() as client:
        with client.session_transaction() as session:
            bind_test_admin_session(session, "testgranskare")
            session["csrf_token"] = "test-token"
        yield client


def _standard_application(email="sokande@example.invalid", personnummer="9001011234", name="Test Sökande"):
    return applications.create_application_request(
        "standard", name, email, "", "", "Syntetisk ansökan", personnummer=personnummer
    )


@pytest.mark.parametrize(
    ("error", "status", "message"),
    [
        (
            applications.ApplicationNotFound("Syntetisk intern feldetalj"),
            404, "Ansökan hittades inte.",
        ),
        (
            applications.ApplicationConflict("Syntetisk intern feldetalj"),
            409, "Ansökan kan inte behandlas i sitt nuvarande läge.",
        ),
        (
            applications.ApplicationConflict("Ansökan är redan hanterad."),
            409, "Ansökan är redan hanterad.",
        ),
    ],
)
def test_application_decision_returns_approved_error_text(
    admin_client, monkeypatch, error, status, message,
):
    def fail_decision(*args, **kwargs):
        raise error

    monkeypatch.setattr(functions, "approve_application_request", fail_decision)
    response = admin_client.post(
        "/admin/api/ansokningar/1/godkann",
        headers={"X-CSRF-Token": "test-token"}, json={},
    )

    assert response.status_code == status
    assert response.get_json() == {"status": "error", "message": message}


def test_application_list_hides_unknown_validation_detail(admin_client, monkeypatch):
    def fail_search(**kwargs):
        raise ValueError("Syntetisk intern feldetalj")

    monkeypatch.setattr(application_routes, "search_application_requests", fail_search)
    response = admin_client.get("/admin/ansokningar")
    body = response.get_data(as_text=True)

    assert response.status_code == 400
    assert "Kontrollera sökfiltren och försök igen." in body
    assert "Syntetisk intern feldetalj" not in body


def test_review_application_in_list_detail_and_form(admin_client):
    application_id = _standard_application(name="Sökande <em>Exempel</em>")
    earlier = _standard_application("tidigare@example.invalid", "9101011234", "Tidigare ansökan")
    applications.reject_application_request(earlier, "annan", "Ofullständig")
    listing = admin_client.get("/admin/ansokningar?status=pending").get_data(as_text=True)
    assert "Sökande &lt;em&gt;Exempel&lt;/em&gt;" in listing
    assert "Tidigare ansökan" not in listing

    csrf = {"csrf_token": "test-token"}
    search = admin_client.post(
        "/admin/ansokningar/sok",
        data={**csrf, "status": "rejected", "account_type": "standard", "search": "tidigare@"},
    )
    assert search.status_code == 200 and "Tidigare ansökan" in search.get_data(as_text=True)
    invalid = admin_client.post(
        "/admin/ansokningar/sok", data={**csrf, "from_date": "2026-02-31"}
    )
    assert invalid.status_code == 400
    assert "Ange giltiga datum för sökningen." in invalid.get_data(as_text=True)

    url = f"/admin/ansokningar/{application_id}"
    detail = admin_client.get(url).get_data(as_text=True)
    assert "Ersätt eller komplettera personnummer" in detail
    revision = admin_client.get(f"/admin/api/ansokningar/{application_id}").get_json()["data"]["revision"]
    corrected = {**csrf, "revision": revision, "action": "edit", "email": "korrigerad@example.invalid"}
    assert admin_client.post(url, data=corrected).status_code == 303
    stale = {**csrf, "revision": revision, "action": "approved", "confirm": "yes"}
    assert admin_client.post(url, data=stale).status_code == 409

    row = applications.get_application_request(application_id)
    assert row["status"] == "pending" and row["email"] == "korrigerad@example.invalid"
    updated = applications.application_revision(row)
    decision = admin_client.post(
        url, data={
            **csrf, "revision": updated, "action": "approved", "confirm": "yes",
            "reason": "Uppgifter bekräftade",
        },
        follow_redirects=True,
    )
    assert decision.status_code == 200
    body = decision.get_data(as_text=True)
    assert "Uppgifter bekräftade" in body and "testgranskare" in body
    assert "Skicka aktiveringsmejl igen" in body
    assert "Ersätt eller komplettera personnummer" not in body


def test_application_detail_keeps_posted_search_after_edit(admin_client):
    application_id = _standard_application()
    _standard_application("annan@example.invalid", "9101011234", "Annan sökande")
    listing = admin_client.post(
        "/admin/ansokningar/sok",
        data={"csrf_token": "test-token", "search": "sokande@example.invalid"},
    ).get_data(as_text=True)
    target = re.search(
        rf'href="(/admin/ansokningar/{application_id}\?lista=([^"]+))"', listing
    )
    assert target is not None
    assert "sokande" not in target[1]
    revision = applications.application_revision(
        applications.get_application_request(application_id)
    )
    edited = admin_client.post(
        target[1],
        data={"csrf_token": "test-token", "revision": revision, "action": "edit", "name": "Ändrat namn"},
        follow_redirects=True,
    )
    assert edited.status_code == 200
    return_url = f"/admin/ansokningar?lista={target[2]}"
    assert f'href="{return_url}"' in edited.get_data(as_text=True)
    returned = admin_client.get(return_url).get_data(as_text=True)
    assert 'value="sokande@example.invalid"' in returned
    assert "Ändrat namn" in returned
    assert "Annan sökande" not in returned


def test_main_decision_keeps_saved_status_when_mail_fails_and_resend_reuses_account(
    admin_client, empty_db, monkeypatch
):
    application_id = _standard_application()
    monkeypatch.setattr(app.email_service, "send_email", lambda *_args, **_kwargs: None)
    monkeypatch.setenv("DISABLE_EMAILS", "false")

    def failed_delivery(_recipient, _link):
        raise RuntimeError("Syntetiskt e-postfel med känslig teknisk text")

    monkeypatch.setattr(app.email_service, "send_creation_email", failed_delivery)
    response = admin_client.post(
        f"/admin/api/ansokningar/{application_id}/godkann", json={"csrf_token": "test-token"}
    )
    assert response.status_code == 200
    assert response.get_json()["status"] == "success"
    assert response.get_json()["email_status"] == "failed"
    assert "känslig teknisk text" not in response.get_data(as_text=True)
    assert applications.get_application_request(application_id)["status"] == "approved"

    captured = []
    monkeypatch.setattr(app.email_service, "send_creation_email", lambda *result: captured.append(result))
    response = admin_client.post(
        f"/admin/ansokningar/{application_id}", data={"csrf_token": "test-token", "action": "resend"},
        follow_redirects=True,
    )
    assert response.status_code == 200
    (recipient, link), = captured
    assert recipient == "sokande@example.invalid"
    body = response.get_data(as_text=True)
    assert link not in body and "Accepterat av e-postservern" in body
    with empty_db.connect() as conn:
        assert len(conn.execute(select(functions.pending_users_table)).all()) == 1
        actions = conn.scalars(select(functions.admin_audit_log_table.c.action)).all()
        states = conn.execute(select(applications_mail.c.target, applications_mail.c.state)).all()
    assert actions == ["godkände ansökan", "begärde nytt aktiveringsmejl"]
    assert states == [(f"ansokan:{application_id}", "misslyckat"), (f"ansokan:{application_id}", "accepterat_av_smtp")]


def test_application_audit_failure_rolls_back_status_and_accounts(empty_db, monkeypatch):
    application_id = _standard_application()
    audit = applications.log_admin_action

    def failed_audit(*args, **kwargs):
        audit(*args, **kwargs)
        raise SQLAlchemyError("Syntetiskt databasfel")

    monkeypatch.setattr(applications, "log_admin_action", failed_audit)
    with pytest.raises(SQLAlchemyError, match="Syntetiskt databasfel"):
        applications.approve_application_request(application_id, "testgranskare")

    with empty_db.connect() as conn:
        assert conn.execute(select(functions.pending_users_table)).first() is None
        assert conn.execute(select(functions.company_users_table)).first() is None
        assert conn.execute(select(functions.admin_audit_log_table)).first() is None
        row = conn.execute(select(functions.application_requests_table)).mappings().one()
        assert row["status"] == "pending" and row["reviewed_by"] is None


def test_legacy_invalid_identity_must_be_corrected_before_approval(admin_client, empty_db):
    application_id = _standard_application()
    table = functions.application_requests_table
    with empty_db.begin() as conn:
        conn.execute(table.update().where(table.c.id == application_id).values(personnummer_hash="ogiltig"))
    with pytest.raises(ValueError, match="saknar personnummer"):
        applications.approve_application_request(application_id, "testgranskare")
    detail = admin_client.get(f"/admin/api/ansokningar/{application_id}").get_json()["data"]
    assert detail["status"] == "pending" and detail["has_personnummer"] is False
    assert applications.update_pending_application(
        application_id, "testgranskare", {"personnummer": "9001011234"}, revision=detail["revision"]
    )
    assert applications.approve_application_request(application_id, "testgranskare")["user_activation_required"]


@pytest.fixture(params=["empty_db", "postgres_admin_db"])
def application_db(request):
    return request.getfixturevalue(request.param)


@pytest.mark.parametrize("other_decision", ["approved", "rejected"])
def test_concurrent_application_decisions_have_one_winner(application_db, other_decision):
    application_id = _standard_application()
    barrier = Barrier(2, timeout=10)

    def decide(status, reviewer):
        barrier.wait()
        try:
            if status == "approved":
                applications.approve_application_request(application_id, reviewer)
            else:
                applications.reject_application_request(application_id, reviewer, "Syntetiskt avslag")
        except applications.ApplicationConflict:
            return None
        return status, reviewer

    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(decide, "approved", "granskare-1")
        second = pool.submit(decide, other_decision, "granskare-2")
        outcome = [first.result(timeout=15), second.result(timeout=15)]

    (status, reviewer), = [result for result in outcome if result is not None]
    row = applications.get_application_request(application_id)
    assert row["status"] == status and row["reviewed_by"] == reviewer
    with application_db.connect() as conn:
        audit, = conn.execute(select(functions.admin_audit_log_table)).mappings().all()
        assert audit["admin"] == reviewer
        assert audit["action"] == ("godkände ansökan" if status == "approved" else "avslog ansökan")
        assert audit["details"] == f"application_id={application_id}"
        assert len(conn.execute(select(functions.pending_users_table)).all()) == int(status == "approved")
        assert len(conn.execute(select(functions.company_users_table)).all()) == int(status == "approved")


# Copyright (c) Liam Suorsa and Mika Suorsa
