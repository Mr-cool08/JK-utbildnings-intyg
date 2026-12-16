from urllib.parse import parse_qs, urlsplit

import pytest
from sqlalchemy import event
from sqlalchemy.exc import SQLAlchemyError

import app
import functions
from functions import outbound_mail


def _client():
    return app.app.test_client()


def test_apply_landing_has_links(empty_db):
    with _client() as client:
        response = client.get("/ansok")
        assert response.status_code == 200
        body = response.data.decode("utf-8")
        assert "/ansok/standardkonto" in body
        assert "/ansok/foretagskonto" in body
        assert "Privatkonto är alltid gratis." in body
        assert "Skapa privatkonto" in body


@pytest.mark.allow_public_rate_limited
def test_user_account_registration_ignores_orgnr_and_requires_email_verification(
    empty_db, monkeypatch
):
    sent = {}

    def _fake_send_creation_email(to_email, link):
        sent["email"] = to_email
        sent["link"] = link
        return True

    monkeypatch.setattr(app.email_service, "send_creation_email", _fake_send_creation_email)

    with _client() as client:
        with client.session_transaction() as session:
            session["csrf_token"] = "test-token"
        response = client.post(
            "/ansok/standardkonto",
            data={
                "csrf_token": "test-token",
                "name": "Anna Användare",
                "email": "anna@example.com",
                "personnummer": "9001011234",
                "orgnr": "556966-8337",
                "terms_confirmed": "1",
            },
            follow_redirects=True,
        )
        assert response.status_code == 200
        body = response.data.decode("utf-8")
        assert "Kontrollera din e-post" in body
        assert "Verifiera kontot genom att öppna länken i mejlet." in body
        assert "Fortsätt till inloggning" in body

    with empty_db.connect() as conn:
        pending_users = conn.execute(functions.pending_users_table.select()).fetchall()
        assert len(pending_users) == 1
        pending_user = pending_users[0]
        assert pending_user.username == "Anna Användare"
        assert pending_user.orgnr_normalized == ""
        assert pending_user.activation_generation is not None

        org_requests = conn.execute(functions.organization_link_requests_table.select()).fetchall()
        assert org_requests == []

        applications = conn.execute(functions.application_requests_table.select()).fetchall()
        assert applications == []

    assert sent["email"] == "anna@example.com"
    activation = urlsplit(sent["link"])
    assert activation.path.startswith("/create_user/")
    assert "activation_token" in parse_qs(activation.query)
    rows, total = outbound_mail.list_mail_history(kind=outbound_mail.REGISTRATION_ACTIVATION)
    assert total == 1
    assert rows[0]["status"] == "accepted"
    assert rows[0]["attempts"] == 1


@pytest.mark.allow_public_rate_limited
def test_rolled_back_registration_link_cannot_activate_a_later_account(empty_db, monkeypatch):
    links = []

    def reject_commit(_conn):
        raise SQLAlchemyError("Avbruten registrering")

    def accept(_email, link):
        links.append(link)
        if len(links) == 1:
            event.listen(empty_db, "commit", reject_commit, once=True)
        return True

    monkeypatch.setattr(app.email_service, "send_creation_email", accept)
    with _client() as client:
        with client.session_transaction() as session:
            session["csrf_token"] = "test-token"
        data = {
            "csrf_token": "test-token", "name": "Testperson", "personnummer": "9001011234",
            "email": "testperson@example.test", "terms_confirmed": "1",
        }
        try:
            failed = client.post("/ansok/standardkonto", data=data)
        finally:
            if event.contains(empty_db, "commit", reject_commit):
                event.remove(empty_db, "commit", reject_commit)
        assert "Det gick inte att skapa kontot" in failed.get_data(as_text=True)
        assert len(links) == 1
        assert client.get(links[0]).status_code == 404
        assert client.post("/ansok/standardkonto", data=data).status_code == 302
        assert len(links) == 2 and links[0] != links[1]
        assert client.get(links[0]).status_code == 404
        assert client.get(links[1]).status_code == 200


@pytest.mark.allow_public_rate_limited
@pytest.mark.parametrize(("send_outcome", "history_error"), [
    (False, False), (False, True), (None, False),
])
def test_user_account_registration_without_orgnr_only_creates_pending_user(
    empty_db, monkeypatch, send_outcome, history_error,
):
    calls = []

    def send(email, link):
        calls.append((email, link))
        return send_outcome

    monkeypatch.setattr(app.email_service, "send_creation_email", send)
    if history_error:
        record = outbound_mail.record_registration_activation

        def fail_record(conn, account_id, *, sent):
            record(conn, account_id, sent=sent)
            raise SQLAlchemyError("Syntetiskt fel vid registrering av utskick")

        monkeypatch.setattr(outbound_mail, "record_registration_activation", fail_record)

    with _client() as client:
        with client.session_transaction() as session:
            session["csrf_token"] = "test-token"
        response = client.post(
            "/ansok/standardkonto",
            data={
                "csrf_token": "test-token",
                "name": "Anna Användare",
                "email": "anna@example.com",
                "personnummer": "9001011234",
                "terms_confirmed": "1",
            },
            follow_redirects=False,
        )
        assert response.status_code == 302
        assert response.headers["Location"].endswith("/ansok/standardkonto/klart")

    with empty_db.connect() as conn:
        pending_user = conn.execute(functions.pending_users_table.select()).first()
        assert pending_user is not None
        assert pending_user.orgnr_normalized == ""
        org_requests = conn.execute(functions.organization_link_requests_table.select()).fetchall()
        assert org_requests == []
    assert len(calls) == 1
    rows, total = outbound_mail.list_mail_history(kind=outbound_mail.REGISTRATION_ACTIVATION)
    if history_error or send_outcome is None:
        assert total == 0
    else:
        assert total == 1
        assert rows[0]["status"] == "disabled"
        assert not rows[0]["retryable"]


@pytest.mark.allow_public_rate_limited
def test_user_account_registration_rolls_back_when_activation_email_fails(
    empty_db, monkeypatch
):
    failure_message = "smtp nere"
    send_state = {"fail": True}

    def _fake_send_creation_email(_to_email, _link):
        if send_state["fail"]:
            raise RuntimeError(failure_message)

    monkeypatch.setattr(app.email_service, "send_creation_email", _fake_send_creation_email)

    with _client() as client:
        with client.session_transaction() as session:
            session["csrf_token"] = "test-token"
        response = client.post(
            "/ansok/standardkonto",
            data={
                "csrf_token": "test-token",
                "name": "Anna Användare",
                "email": "anna@example.com",
                "personnummer": "9001011234",
                "terms_confirmed": "1",
            },
            follow_redirects=True,
        )
        assert response.status_code == 200
        body = response.data.decode("utf-8")
        assert "Det gick inte att skicka aktiveringsmejlet just nu." in body

    with empty_db.connect() as conn:
        pending_users = conn.execute(functions.pending_users_table.select()).fetchall()
        org_requests = conn.execute(functions.organization_link_requests_table.select()).fetchall()
        assert pending_users == []
        assert org_requests == []
        assert conn.execute(outbound_mail.mail_deliveries_table.select()).first() is None

    send_state["fail"] = False
    with _client() as client:
        with client.session_transaction() as session:
            session["csrf_token"] = "retry-token"
        retry_response = client.post(
            "/ansok/standardkonto",
            data={
                "csrf_token": "retry-token",
                "name": "Anna Användare",
                "email": "anna@example.com",
                "personnummer": "9001011234",
                "terms_confirmed": "1",
            },
            follow_redirects=False,
        )
        assert retry_response.status_code == 302
        assert retry_response.headers["Location"].endswith("/ansok/standardkonto/klart")

    with empty_db.connect() as conn:
        pending_user = conn.execute(functions.pending_users_table.select()).first()
        org_request = conn.execute(functions.organization_link_requests_table.select()).first()
        assert pending_user is not None
        assert pending_user.orgnr_normalized == ""
        assert org_request is None


@pytest.mark.allow_public_rate_limited
def test_foretagskonto_application_submission(empty_db):
    with _client() as client:
        with client.session_transaction() as session:
            session["csrf_token"] = "test-token"
        response = client.post(
            "/ansok/foretagskonto",
            data={
                "csrf_token": "test-token",
                "name": "Helena Företagskonto",
                "email": "helena@example.com",
                "company_name": "Handledarbolaget AB",
                "invoice_address": "Fakturagatan 1",
                "invoice_contact": "Helena Företagskonto",
                "invoice_reference": "Märkning 123",
                "orgnr": "5569668337",
                "comment": "Vi vill administrera våra kursdeltagare.",
                "terms_confirmed": "1",
            },
            follow_redirects=True,
        )
        assert response.status_code == 200
        text = response.data.decode("utf-8")
        assert "Tack! Vi hör av oss så snart vi granskat ansökan." in text

    with empty_db.connect() as conn:
        stored = conn.execute(functions.application_requests_table.select()).fetchall()
        assert len(stored) == 1
        row = stored[0]
        assert row.account_type == "foretagskonto"
        assert row.invoice_address == "Fakturagatan 1"
        assert row.invoice_contact == "Helena Företagskonto"
        assert row.invoice_reference == "Märkning 123"


@pytest.mark.allow_public_rate_limited
def test_user_account_registration_requires_terms_confirmation(empty_db):
    with _client() as client:
        with client.session_transaction() as session:
            session["csrf_token"] = "test-token"
        response = client.post(
            "/ansok/standardkonto",
            data={
                "csrf_token": "test-token",
                "name": "Anna Användare",
                "email": "anna@example.com",
                "personnummer": "9001011234",
            },
            follow_redirects=True,
        )
        body = response.data.decode("utf-8")
        assert response.status_code == 200
        assert "innan du skapar kontot" in body

    with empty_db.connect() as conn:
        pending_users = conn.execute(functions.pending_users_table.select()).fetchall()
        assert pending_users == []


def test_standard_account_registered_page_renders_continue_button(empty_db):
    with _client() as client:
        response = client.get("/ansok/standardkonto/klart")
        assert response.status_code == 200
        body = response.get_data(as_text=True)

    assert "Kontrollera din e-post" in body
    assert "Verifiera kontot genom att öppna länken i mejlet." in body
    assert 'href="/login"' in body
    assert "Fortsätt till inloggning" in body


def test_public_organization_search_shows_active_user_count_and_company_name(empty_db):
    personnummer_hash = functions.hash_value(functions.normalize_personnummer("19900101-1234"))
    with empty_db.begin() as conn:
        conn.execute(
            functions.users_table.insert().values(
                username="Aktiv Person",
                email=functions.hash_value(functions.normalize_email("aktiv@example.com")),
                password="hashed-password",
                personnummer=personnummer_hash,
                orgnr_normalized="5569668337",
            )
        )
        company_result = conn.execute(
            functions.companies_table.insert().values(
                orgnr="5569668337",
                name="Handledarbolaget AB",
                invoice_address="Adress",
                invoice_contact="Kontakt",
                invoice_reference="Ref",
            )
        )
        company_id = company_result.inserted_primary_key[0]
        conn.execute(
            functions.company_users_table.insert().values(
                company_id=company_id,
                role="foretagskonto",
                name="Chef",
                email="chef@example.com",
            )
        )

    with _client() as client:
        response = client.get("/organisationer?orgnr=556966-8337")
        assert response.status_code == 200
        body = response.data.decode("utf-8")
        assert "5569668337" in body
        assert "Handledarbolaget AB" in body
        assert "Registrerade privatkonton" in body
        assert ">1<" in body or " 1" in body


def test_public_organization_search_rejects_invalid_orgnr(empty_db):
    with _client() as client:
        response = client.get("/organisationer?orgnr=123")
        assert response.status_code == 200
        body = response.data.decode("utf-8")
        assert "Kontrollera organisationsnumret" in body


# Copyright (c) Liam Suorsa and Mika Suorsa
