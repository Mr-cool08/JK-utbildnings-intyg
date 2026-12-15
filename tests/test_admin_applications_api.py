# Copyright (c) Liam Suorsa and Mika Suorsa
import re
from secrets import token_urlsafe
from unittest.mock import Mock
from urllib.parse import parse_qs, urlsplit

import pytest
from sqlalchemy import select

import app
import functions
from admin_test_helpers import sign_in_admin
from functions import outbound_mail


CSRF_TOKEN = "test-csrf"
COMPANY_ORGNR = "5569668337"
COMPANY_EMAIL = "kontakt@example.com"


@pytest.fixture
def admin_client(empty_db):
    client = app.app.test_client()
    sign_in_admin(client, "admin", csrf_token=CSRF_TOKEN)
    return client


def _company_application(email=COMPANY_EMAIL):
    return functions.create_application_request(
        "foretagskonto",
        "Ansökande kontakt",
        email,
        COMPANY_ORGNR,
        "Exempelbolaget AB",
        "Kommentar",
        "Fakturavägen 1",
        "Fakturakontakt",
        "Referens 123",
    )


def _post_decision(client, application_id, action, reason=""):
    return client.post(
        f"/admin/ansokningar/{application_id}",
        data={
            "action": action,
            "confirm": "yes",
            "reason": reason,
            "csrf_token": CSRF_TOKEN,
        },
    )


def _assert_no_account_or_mail_writes(engine):
    tables = (
        functions.companies_table,
        functions.company_users_table,
        functions.pending_supervisors_table,
        functions.supervisors_table,
        functions.pending_users_table,
        functions.users_table,
        functions.supervisor_password_resets_table,
        functions.password_resets_table,
        outbound_mail.mail_deliveries_table,
    )
    with engine.connect() as conn:
        for table in tables:
            assert conn.execute(select(table.c.id).limit(1)).first() is None, table.name


def test_admin_list_applications(admin_client):
    application_id = _company_application()

    response = admin_client.get("/admin/api/ansokningar?status=pending")
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["status"] == "success"
    assert [entry["id"] for entry in payload["data"]] == [application_id]

    listing = admin_client.get("/admin/ansokningar?status=pending&account_type=foretagskonto")
    assert listing.status_code == 200
    assert f"/admin/ansokningar/{application_id}" in listing.get_data(as_text=True)
    assert "Exempelbolaget AB" in listing.get_data(as_text=True)


def test_admin_get_application_by_id(admin_client):
    application_id = _company_application()

    response = admin_client.get(f"/admin/api/ansokningar/{application_id}")
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["status"] == "success"
    assert payload["data"]["id"] == application_id
    assert payload["data"]["email"] == COMPANY_EMAIL
    assert payload["data"]["account_type"] == "foretagskonto"
    assert payload["data"]["company_name"] == "Exempelbolaget AB"

    detail = admin_client.get(f"/admin/ansokningar/{application_id}")
    assert detail.status_code == 200
    body = detail.get_data(as_text=True)
    assert COMPANY_EMAIL in body
    assert "Exempelbolaget AB" in body
    assert "Fakturavägen 1" in body


def test_admin_application_api_hides_legacy_account_references(admin_client, empty_db):
    email_hash = functions.hash_value(COMPANY_EMAIL)
    identity = functions.hash_value("9001011234")
    with empty_db.begin() as conn:
        application_id = conn.execute(functions.application_requests_table.insert().values(
            account_type="standardkonto", name="Äldre ansökan", email=email_hash,
            orgnr_normalized="", company_name="", personnummer_hash=identity,
        )).inserted_primary_key[0]

    for path in ("/admin/api/ansokningar", f"/admin/api/ansokningar/{application_id}"):
        response = admin_client.get(path)
        assert response.status_code == 200
        assert email_hash not in response.text and identity not in response.text


@pytest.mark.allow_public_rate_limited
def test_company_application_approval_sends_usable_link_only_by_email(admin_client, monkeypatch):
    customer = app.app.test_client()
    assert customer.get("/ansok/foretagskonto").status_code == 200
    with customer.session_transaction() as session:
        public_csrf = session["csrf_token"]
    submitted = customer.post(
        "/ansok/foretagskonto",
        data={
            "csrf_token": public_csrf,
            "name": "Ansökande kontakt",
            "email": COMPANY_EMAIL,
            "orgnr": COMPANY_ORGNR,
            "company_name": "Exempelbolaget AB",
            "invoice_address": "Fakturavägen 1",
            "invoice_contact": "Fakturakontakt",
            "invoice_reference": "Referens 123",
            "terms_confirmed": "1",
        },
        follow_redirects=True,
    )
    assert submitted.status_code == 200
    assert "Tack! Vi hör av oss så snart vi granskat ansökan." in submitted.get_data(as_text=True)
    application, = functions.list_application_requests("pending")

    send_creation = Mock(return_value=True)
    monkeypatch.setattr(app.email_service, "should_disable_email_sending", lambda: False)
    monkeypatch.setattr(app.email_service, "send_creation_email", send_creation)
    approved = _post_decision(admin_client, application["id"], "approved")

    assert approved.status_code == 303
    assert approved.location == f"/admin/ansokningar/{application['id']}"
    send_creation.assert_called_once()
    recipient, link = send_creation.call_args.args
    assert recipient == COMPANY_EMAIL
    activation_path = urlsplit(link).path
    assert activation_path.startswith("/foretagskonto/skapa/")
    assert COMPANY_EMAIL not in link
    activation_token = activation_path.rsplit("/", 1)[-1]
    assert functions.get_pending_supervisor_email_by_token(activation_token) == COMPANY_EMAIL

    detail = admin_client.get(approved.location)
    assert "Godkänd" in detail.get_data(as_text=True)
    assert activation_token not in approved.get_data(as_text=True)
    assert activation_token not in detail.get_data(as_text=True)
    assert functions.get_application_request(application["id"])["status"] == "approved"

    assert customer.get(activation_path).status_code == 200
    activated = customer.post(
        activation_path,
        data={"password": "Foretagskonto123", "confirm": "Foretagskonto123"},
    )
    assert activated.status_code == 302
    assert activated.location.endswith("/foretagskonto/login")
    assert functions.verify_supervisor_credentials(COMPANY_EMAIL, "Foretagskonto123")
    assert functions.get_pending_supervisor_email_by_token(activation_token) is None


def test_legacy_standard_application_approval_sends_private_activation(admin_client, monkeypatch):
    personnummer = "9001011234"
    email = "standard@example.com"
    application_id = functions.create_application_request(
        "standard", "Standard Användare", email, "", "", "Hej", personnummer=personnummer,
    )
    send_creation = Mock(return_value=True)
    monkeypatch.setattr(app.email_service, "should_disable_email_sending", lambda: False)
    monkeypatch.setattr(app.email_service, "send_creation_email", send_creation)

    approved = _post_decision(admin_client, application_id, "approved")

    assert approved.status_code == 303
    send_creation.assert_called_once()
    recipient, link = send_creation.call_args.args
    assert recipient == email
    activation = urlsplit(link)
    assert activation.path == f"/create_user/{functions.hash_value(personnummer)}"
    assert "activation_token" in parse_qs(activation.query)
    assert activation.path not in approved.get_data(as_text=True)
    activation_url = activation._replace(scheme="", netloc="").geturl()
    assert app.app.test_client().get(activation_url).status_code == 200
    assert functions.get_application_request(application_id)["status"] == "approved"
    with functions.get_engine().connect() as conn:
        assert conn.scalar(select(functions.pending_users_table.c.email)) == email
        account_id = conn.scalar(select(functions.pending_users_table.c.id))
        assert conn.execute(select(functions.pending_supervisors_table.c.id)).first() is None
    person = admin_client.get(f"/admin/konton/pending/{account_id}")
    assert person.status_code == 200
    assert "Godkännande och privat aktivering" in person.get_data(as_text=True)
    assert "Accepterat av e-postservern" in person.get_data(as_text=True)


def test_person_view_respects_uncertain_activation_from_legacy_approval(admin_client, monkeypatch):
    application_id = functions.create_application_request(
        "standard", "Exempel Privat", "ansokan@example.test", "", "", None,
        personnummer="9001011234",
    )
    send_creation = Mock(side_effect=app.email_service.EmailDeliveryError(
        "smtp_osakert", "Testtransporten saknar ett slutligt svar.",
    ))
    monkeypatch.setattr(app.email_service, "should_disable_email_sending", lambda: False)
    monkeypatch.setattr(app.email_service, "send_creation_email", send_creation)
    assert _post_decision(admin_client, application_id, "approved").status_code == 303

    with functions.get_engine().connect() as conn:
        before = conn.execute(select(outbound_mail.mail_deliveries_table)).one()
    assert before.kind == "application_private_activation"
    assert before.state == "uncertain"
    assert before.attempts == 1
    details_url = f"/admin/konton/pending/{before.account_id}"
    page = admin_client.get(details_url)
    assert page.status_code == 200
    assert "Godkännande och privat aktivering" in page.get_data(as_text=True)
    assert "Osäkert utfall" in page.get_data(as_text=True)
    version = re.search(r'name="version" value="([^"]+)"', page.get_data(as_text=True))
    assert version is not None
    resend = admin_client.post(details_url, data={
        "csrf_token": CSRF_TOKEN, "action": "activation", "confirm": "yes",
        "version": version.group(1), "mail_operation": token_urlsafe(24),
    }, follow_redirects=True)

    assert resend.status_code == 200
    assert [redirect.status_code for redirect in resend.history] == [303]
    send_creation.assert_called_once()
    with functions.get_engine().connect() as conn:
        after = conn.execute(select(outbound_mail.mail_deliveries_table)).one()
    assert after.id == before.id
    assert after.state == "uncertain"
    assert after.attempts == 1


def test_active_supervisor_receives_access_email_on_approval(admin_client, monkeypatch):
    assert functions.admin_create_supervisor(COMPANY_EMAIL, "Aktivt Företagskonto")
    assert functions.supervisor_activate_account(COMPANY_EMAIL, "Foretagskonto123")
    application_id = _company_application()
    send_creation = Mock(return_value=True)
    send_reset = Mock(return_value=True)
    monkeypatch.setattr(app.email_service, "should_disable_email_sending", lambda: False)
    monkeypatch.setattr(app.email_service, "send_creation_email", send_creation)
    monkeypatch.setattr(app.email_service, "send_password_reset_email", send_reset)

    approved = _post_decision(admin_client, application_id, "approved")

    assert approved.status_code == 303
    assert functions.get_application_request(application_id)["status"] == "approved"
    send_creation.assert_not_called()
    send_reset.assert_called_once()
    recipient, link = send_reset.call_args.args
    assert recipient == COMPANY_EMAIL
    reset_path = urlsplit(link).path
    assert reset_path.startswith("/foretagskonto/aterstall-losenord/")
    reset_token = reset_path.rsplit("/", 1)[-1]
    assert functions.get_supervisor_password_reset(reset_token)["email"] == COMPANY_EMAIL
    assert reset_token not in approved.get_data(as_text=True)
    assert reset_token not in admin_client.get(approved.location).get_data(as_text=True)
    assert app.app.test_client().get(reset_path).status_code == 200


def test_new_rejection_requires_reason_and_sends_rejection_email(admin_client, monkeypatch):
    application_id = _company_application()
    send_rejection = Mock(return_value=True)
    monkeypatch.setattr(app.email_service, "should_disable_email_sending", lambda: False)
    monkeypatch.setattr(app.email_service, "send_application_rejection_email", send_rejection)

    missing_reason = _post_decision(admin_client, application_id, "rejected")
    assert missing_reason.status_code == 400
    assert "Ange en motivering för avslaget." in missing_reason.get_data(as_text=True)
    assert functions.get_application_request(application_id)["status"] == "pending"
    send_rejection.assert_not_called()

    reason = "Ofullständig ansökan"
    rejected = _post_decision(admin_client, application_id, "rejected", reason)
    assert rejected.status_code == 303
    send_rejection.assert_called_once_with(COMPANY_EMAIL, "Exempelbolaget AB", reason)
    application = functions.get_application_request(application_id)
    assert application["status"] == "rejected"
    assert application["decision_reason"] == reason


def test_rejection_queue_error_rolls_back_the_decision(admin_client, empty_db, monkeypatch):
    application_id = _company_application()
    before = functions.get_application_request(application_id)
    monkeypatch.setitem(app.app.config, "PROPAGATE_EXCEPTIONS", False)
    monkeypatch.setattr(
        outbound_mail, "queue_application_mail", Mock(side_effect=RuntimeError("Testfel i kön")),
    )

    response = _post_decision(admin_client, application_id, "rejected", "Ofullständig ansökan")

    assert response.status_code == 500
    assert functions.get_application_request(application_id) == before
    _assert_no_account_or_mail_writes(empty_db)


@pytest.mark.parametrize(
    ("route", "decision"),
    [
        ("godkann", "approved"),
        ("avslag", "rejected"),
        ("form", "approved"),
        ("form", "rejected"),
    ],
)
def test_retired_application_post_returns_gone_without_side_effects(
    admin_client, empty_db, monkeypatch, route, decision,
):
    application_id = _company_application()
    before = functions.get_application_request(application_id)
    send_creation = Mock()
    send_rejection = Mock()
    monkeypatch.setattr(app.email_service, "send_creation_email", send_creation)
    monkeypatch.setattr(app.email_service, "send_application_rejection_email", send_rejection)

    if route == "form":
        response = admin_client.post(
            "/admin/ansokningar",
            data={
                "application_id": str(application_id),
                "application_status": decision,
                "reason": "Syntetisk motivering",
                "csrf_token": CSRF_TOKEN,
            },
        )
    else:
        response = admin_client.post(
            f"/admin/api/ansokningar/{application_id}/{route}",
            headers={"X-CSRF-Token": CSRF_TOKEN},
            json={"csrf_token": CSRF_TOKEN, "reason": "Syntetisk motivering"},
        )

    assert response.status_code == 410
    assert functions.get_application_request(application_id) == before
    _assert_no_account_or_mail_writes(empty_db)
    send_creation.assert_not_called()
    send_rejection.assert_not_called()
