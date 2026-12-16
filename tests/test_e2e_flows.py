import io
import re
from urllib.parse import urlsplit

import app
import functions
from secrets import token_urlsafe
import pytest
from admin_test_helpers import activate_private_test_account
from course_categories import COURSE_CATEGORIES
from services.admin_work_companies import create_company
from sqlalchemy import select


_LINK_PERSONNUMMER = "9001011234"
_LINK_PDF_NAME = "Syntetiskt utbildningsintyg.pdf"
_LINK_PDF = b"%PDF-1.4\n%%EOF"


def _csrf_token(client) -> str:
    with client.session_transaction() as session_data:
        return str(session_data["csrf_token"])


def _admin_login(client) -> None:
    assert client.get("/login_admin").status_code == 200
    response = client.post(
        "/login_admin",
        data={"username": "test_admin", "password": "test_password_123", "csrf_token": _csrf_token(client)},
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert response.headers.get("Location", "").endswith("/admin")


def _user_login(client, personnummer: str, password: str) -> None:
    get_response = client.get("/login")
    assert get_response.status_code == 200
    csrf_token = _csrf_token(client)
    response = client.post(
        "/login",
        data={
            "personnummer": personnummer,
            "password": password,
            "csrf_token": csrf_token,
        },
        follow_redirects=False,
    )
    assert response.status_code == 302
    assert response.headers.get("Location", "").endswith("/dashboard")


def _supervisor_login(client, orgnr: str, password: str) -> None:
    get_response = client.get("/foretagskonto/login")
    assert get_response.status_code == 200
    csrf_token = _csrf_token(client)
    response = client.post(
        "/foretagskonto/login",
        data={"orgnr": orgnr, "password": password, "csrf_token": csrf_token},
        follow_redirects=False,
    )
    assert response.status_code == 302
    assert response.headers.get("Location", "").endswith("/foretagskonto")


def _dashboard_form(client, path: str, *, owner: str | None = None) -> dict[str, str]:
    response = client.get("/dashboard")
    assert response.status_code == 200
    dashboard = response.get_data(as_text=True)
    form = re.search(
        rf'<form\b[^>]*\baction="{re.escape(path)}"[^>]*>(.*?)</form>',
        dashboard,
        re.DOTALL,
    )
    assert form is not None, f"Hittade inget formulär för {path}"
    if owner is not None:
        row_start = dashboard.rfind("<li>", 0, form.start())
        assert row_start >= 0
        assert f"<strong>{owner}</strong>" in dashboard[row_start:form.start()]
    fields = re.findall(
        r'\bname="(csrf_token|request_proof|connection_proof)"\s+value="([^"]+)"',
        form[1],
    )
    return dict(fields)


def _active_company(orgnr: str, name: str, address: str, password: str) -> int:
    company_id = create_company(
        {
            "orgnr": orgnr,
            "name": name,
            "email": address,
            "login_name": name,
            "invoice_address": "Exempelgatan 1",
            "invoice_contact": "Testkontakt",
            "invoice_reference": "Prov",
        },
        actor=1,
    )
    assert functions.supervisor_activate_account(address, password)
    return company_id


def _private_account_with_certificate(engine):
    password = token_urlsafe(24)
    registered = functions.register_standard_account(
        "Syntetisk privatkund", "privatkund@example.test", _LINK_PERSONNUMMER,
    )
    identity = registered["personnummer_hash"]
    assert activate_private_test_account(password, identity)
    with engine.begin() as conn:
        pdf_id = conn.execute(
            functions.user_pdfs_table.insert().values(
                personnummer=identity, filename=_LINK_PDF_NAME, content=_LINK_PDF,
            )
        ).inserted_primary_key[0]
    client = app.app.test_client()
    _user_login(client, _LINK_PERSONNUMMER, password)
    return client, identity, f"/foretagskonto/standardkonto/{identity}/pdf/{pdf_id}"


def _company_request(client) -> str:
    response = client.post(
        "/foretagskonto/kopplingsforfragan",
        data={"personnummer": _LINK_PERSONNUMMER, "csrf_token": _csrf_token(client)},
        follow_redirects=True,
    )
    assert response.status_code == 200
    return response.get_data(as_text=True)


def _assert_company_certificate(client, path: str, *, visible: bool) -> None:
    portal = client.get("/foretagskonto")
    assert portal.status_code == 200
    assert (_LINK_PDF_NAME in portal.get_data(as_text=True)) == visible
    document = client.get(path)
    assert document.status_code == (200 if visible else 404)
    if visible:
        assert document.data == _LINK_PDF


@pytest.mark.allow_public_rate_limited
def test_e2e_standardkonto_flow_registration_to_upload_and_share(empty_db, monkeypatch):
    sent = {}

    def _fake_creation_email(recipient, link):
        sent["recipient"] = recipient
        sent["link"] = link

    monkeypatch.setattr(app.email_service, "send_creation_email", _fake_creation_email)

    public_client = app.app.test_client()
    apply_get = public_client.get("/ansok/standardkonto")
    assert apply_get.status_code == 200
    csrf_token = _csrf_token(public_client)

    apply_response = public_client.post(
        "/ansok/standardkonto",
        data={
            "csrf_token": csrf_token,
            "name": "E2E Standard",
            "email": "e2e.standard@example.com",
            "personnummer": "9001011234",
            "terms_confirmed": "1",
        },
        follow_redirects=True,
    )
    assert apply_response.status_code == 200
    apply_body = apply_response.get_data(as_text=True)
    assert "Kontrollera din e-post" in apply_body
    assert "Fortsätt till inloggning" in apply_body

    with empty_db.connect() as conn:
        pending_user = conn.execute(
            functions.pending_users_table.select().where(
                functions.pending_users_table.c.personnummer
                == functions.hash_value("9001011234")
            )
        ).first()
        application = conn.execute(functions.application_requests_table.select()).fetchall()

    assert pending_user is not None
    assert pending_user.orgnr_normalized == ""
    assert application == []

    activation_path = urlsplit(sent["link"])._replace(scheme="", netloc="").geturl()
    assert sent["recipient"] == "e2e.standard@example.com"

    activation_client = app.app.test_client()
    activation_get = activation_client.get(activation_path)
    assert activation_get.status_code == 200
    activation_post = activation_client.post(
        activation_path,
        data={"password": "NyttLosenord123", "confirm": "NyttLosenord123"},
        follow_redirects=False,
    )
    assert activation_post.status_code == 302
    assert activation_post.headers.get("Location", "").endswith("/login")

    user_client = app.app.test_client()
    _user_login(user_client, "9001011234", "NyttLosenord123")

    dashboard_get = user_client.get("/dashboard")
    assert dashboard_get.status_code == 200
    assert "Här är dina intyg." in dashboard_get.get_data(as_text=True)

    upload_csrf = _csrf_token(user_client)
    upload_response = user_client.post(
        "/dashboard/ladda-upp",
        data={
            "csrf_token": upload_csrf,
            "category": COURSE_CATEGORIES[0][0],
            "note": "E2E-uppladdning",
            "certificate": (io.BytesIO(b"%PDF-1.4 e2e"), "e2e-intyg.pdf"),
        },
        content_type="multipart/form-data",
        follow_redirects=True,
    )
    assert upload_response.status_code == 200
    assert "Intyget har laddats upp och sparats som PDF." in upload_response.get_data(
        as_text=True
    )

    personnummer_hash = functions.hash_value("9001011234")
    with empty_db.connect() as conn:
        uploaded = conn.execute(
            functions.user_pdfs_table.select().where(
                functions.user_pdfs_table.c.personnummer == personnummer_hash
            )
        ).first()

    assert uploaded is not None
    assert uploaded.note == "E2E-uppladdning"

    shared = {}

    def _fake_share(
        recipient,
        attachments,
        sender_name,
        owner_name=None,
        category_labels=None,
    ):
        shared["recipient"] = recipient
        shared["attachments"] = attachments
        shared["sender"] = sender_name
        shared["owner"] = owner_name
        shared["category_labels"] = category_labels

    monkeypatch.setattr(app.email_service, "send_pdf_share_email", _fake_share)

    share_response = user_client.post(
        "/share_pdf",
        json={"pdf_id": uploaded.id, "recipient_email": "mottagare@example.com"},
    )
    assert share_response.status_code == 200
    share_payload = share_response.get_json()
    assert share_payload is not None
    assert share_payload["meddelande"] == "Intyget har skickats via e-post."
    assert shared["recipient"] == "mottagare@example.com"
    assert shared["attachments"][0][0] == uploaded.filename
    assert shared["category_labels"] == [[COURSE_CATEGORIES[0][1]]]


@pytest.mark.allow_public_rate_limited
def test_e2e_foretagskonto_flow_application_to_link_request_and_acceptance(
    empty_db, monkeypatch,
):
    personnummer = "9112121234"
    personnummer_hash = functions.hash_value(functions.normalize_personnummer(personnummer))
    assert functions.admin_create_user("e2e.user@example.com", "E2E User", personnummer)
    assert activate_private_test_account("UserStart123", personnummer_hash)

    public_client = app.app.test_client()
    apply_get = public_client.get("/ansok/foretagskonto")
    assert apply_get.status_code == 200
    csrf_token = _csrf_token(public_client)

    apply_response = public_client.post(
        "/ansok/foretagskonto",
        data={
            "csrf_token": csrf_token,
            "name": "E2E Företagskonto",
            "email": "e2e.foretag@example.com",
            "company_name": "E2E Bolaget AB",
            "orgnr": "5569668337",
            "invoice_address": "E2E-gatan 1",
            "invoice_contact": "E2E Kontakt",
            "invoice_reference": "E2E-REF",
            "comment": "E2E testflöde för företagskonto.",
            "terms_confirmed": "1",
        },
        follow_redirects=True,
    )
    assert apply_response.status_code == 200
    apply_body = apply_response.get_data(as_text=True)
    assert "Tack! Vi hör av oss så snart vi granskat ansökan." in apply_body
    assert "företagskonto" in apply_body

    with empty_db.connect() as conn:
        application = conn.execute(
            functions.application_requests_table.select().where(
                functions.application_requests_table.c.email == "e2e.foretag@example.com"
            )
        ).first()

    assert application is not None
    application_id = application.id
    outgoing_links = []

    def capture_creation_mail(email, link):
        assert email == "e2e.foretag@example.com"
        outgoing_links.append(link)
        return True

    monkeypatch.setattr(app.email_service, "should_disable_email_sending", lambda: False)
    monkeypatch.setattr(app.email_service, "send_creation_email", capture_creation_mail)

    admin_client = app.app.test_client()
    _admin_login(admin_client)
    admin_get = admin_client.get("/admin/ansokningar")
    assert admin_get.status_code == 200
    admin_csrf = _csrf_token(admin_client)

    approve_response = admin_client.post(
        f"/admin/ansokningar/{application_id}",
        data={"csrf_token": admin_csrf, "action": "approved", "confirm": "yes"},
    )
    assert approve_response.status_code == 303
    assert len(outgoing_links) == 1
    activation_path = urlsplit(outgoing_links[0]).path
    assert activation_path.startswith("/foretagskonto/skapa/")
    assert activation_path not in approve_response.get_data(as_text=True)

    supervisor_activation_client = app.app.test_client()
    activation_get = supervisor_activation_client.get(activation_path)
    assert activation_get.status_code == 200
    activation_post = supervisor_activation_client.post(
        activation_path,
        data={"password": "Supervisor123", "confirm": "Supervisor123"},
        follow_redirects=False,
    )
    assert activation_post.status_code == 302
    assert activation_post.headers.get("Location", "").endswith("/foretagskonto/login")
    supervisor_hash = functions.get_supervisor_email_hash("e2e.foretag@example.com")

    supervisor_client = app.app.test_client()
    _supervisor_login(supervisor_client, "5569668337", "Supervisor123")
    supervisor_dashboard = supervisor_client.get("/foretagskonto")
    assert supervisor_dashboard.status_code == 200
    assert "Företagsportal" in supervisor_dashboard.get_data(as_text=True)

    supervisor_csrf = _csrf_token(supervisor_client)
    request_link = supervisor_client.post(
        "/foretagskonto/kopplingsforfragan",
        data={"personnummer": personnummer, "csrf_token": supervisor_csrf},
        follow_redirects=True,
    )
    assert request_link.status_code == 200
    assert "Kopplingsförfrågan har skickats." in request_link.get_data(as_text=True)

    user_client = app.app.test_client()
    _user_login(user_client, personnummer, "UserStart123")
    dashboard = user_client.get("/dashboard")
    assert dashboard.status_code == 200
    assert "Väntande kopplingsförfrågningar" in dashboard.get_data(as_text=True)

    requests = functions.supervisor_link_requests_table.c
    with empty_db.connect() as conn:
        request_id = conn.execute(
            select(requests.id).where(requests.user_personnummer == personnummer_hash)
        ).scalar_one()
    approve_path = f"/dashboard/kopplingsforfragan/id/{request_id}/godkann"
    accept_response = user_client.post(
        approve_path, data=_dashboard_form(user_client, approve_path), follow_redirects=True,
    )
    assert accept_response.status_code == 200
    assert "Kopplingen är nu aktiv." in accept_response.get_data(as_text=True)

    with empty_db.connect() as conn:
        connection = conn.execute(
            functions.supervisor_connections_table.select().where(
                functions.supervisor_connections_table.c.supervisor_email == supervisor_hash,
                functions.supervisor_connections_table.c.user_personnummer == personnummer_hash,
            )
        ).first()

    assert connection is not None


def test_company_requests_and_private_decisions_follow_the_selected_owner(empty_db):
    alpha_orgnr, beta_orgnr = "5500000012", "5500000020"
    alpha_address = "alfa@example.test"
    beta_address = "beta@example.test"
    alpha_reference = functions.hash_value(beta_address)
    alpha_password, beta_password = token_urlsafe(24), token_urlsafe(24)
    alpha_company_id = _active_company(
        alpha_orgnr, "Syntetiska Alfa AB", alpha_address, alpha_password,
    )
    _active_company(beta_orgnr, "Syntetiska Beta AB", beta_address, beta_password)
    # Äldre data kan innehålla olika företagsinloggningar med hash- och klartextreferenser.
    with empty_db.begin() as conn:
        logins = functions.company_users_table
        conn.execute(
            logins.update().where(logins.c.company_id == alpha_company_id).values(email=alpha_reference)
        )
        credentials = functions.supervisors_table
        conn.execute(
            credentials.update().where(credentials.c.email == alpha_address).values(email=alpha_reference)
        )

    alpha, beta = app.app.test_client(), app.app.test_client()
    _supervisor_login(alpha, alpha_orgnr, alpha_password)
    _supervisor_login(beta, beta_orgnr, beta_password)
    private, identity, document = _private_account_with_certificate(empty_db)
    _assert_company_certificate(alpha, document, visible=False)
    _assert_company_certificate(beta, document, visible=False)

    assert "Kopplingsförfrågan har skickats." in _company_request(alpha)
    assert "Kopplingsförfrågan har skickats." in _company_request(beta)
    assert "Det finns redan en kopplingsförfrågan" in _company_request(beta)

    requests = functions.supervisor_link_requests_table.c
    pending = select(requests.supervisor_email, requests.id).where(requests.user_personnummer == identity)
    with empty_db.connect() as conn:
        request_ids = dict(conn.execute(pending).tuples().all())
    assert request_ids.keys() == {alpha_reference, beta_address}
    alpha_approve = f"/dashboard/kopplingsforfragan/id/{request_ids[alpha_reference]}/godkann"
    beta_reject = f"/dashboard/kopplingsforfragan/id/{request_ids[beta_address]}/avsla"

    old_alpha_form = _dashboard_form(private, alpha_approve, owner="Syntetiska Alfa AB")
    assert old_alpha_form["request_proof"]
    beta_form = _dashboard_form(private, beta_reject, owner="Syntetiska Beta AB")
    rejected = private.post(beta_reject, data=beta_form, follow_redirects=True)
    assert "Kopplingsförfrågan har avböjts." in rejected.get_data(as_text=True)
    with empty_db.connect() as conn:
        assert conn.execute(pending).one() == (alpha_reference, request_ids[alpha_reference])
    _assert_company_certificate(alpha, document, visible=False)
    _assert_company_certificate(beta, document, visible=False)
    assert "Kopplingsförfrågan har skickats." in _company_request(beta)
    with empty_db.connect() as conn:
        assert dict(conn.execute(pending).tuples().all()) == request_ids

    approved = private.post(alpha_approve, data=old_alpha_form, follow_redirects=True)
    assert "Kopplingen är nu aktiv." in approved.get_data(as_text=True)
    with empty_db.connect() as conn:
        assert conn.execute(pending).one() == (beta_address, request_ids[beta_address])
    _assert_company_certificate(alpha, document, visible=True)
    _assert_company_certificate(beta, document, visible=False)

    rejected = private.post(
        beta_reject, data=_dashboard_form(private, beta_reject), follow_redirects=True,
    )
    assert "Kopplingsförfrågan har avböjts." in rejected.get_data(as_text=True)
    with empty_db.connect() as conn:
        assert conn.execute(pending).first() is None
    _assert_company_certificate(alpha, document, visible=True)
    _assert_company_certificate(beta, document, visible=False)

    assert "Standardkontot är redan kopplat till ditt konto." in _company_request(alpha)
    assert "Kopplingsförfrågan har skickats." in _company_request(beta)
    with empty_db.connect() as conn:
        assert conn.execute(pending).one() == (beta_address, request_ids[alpha_reference])
    # SQLite kan återanvända Alfa-radens nummer. Det öppna gamla formuläret avser ändå Alfa.
    old_alpha_form["csrf_token"] = _csrf_token(private)
    stale = private.post(alpha_approve, data=old_alpha_form, follow_redirects=True)
    assert "Kopplingsförfrågan kunde inte godkännas." in stale.get_data(as_text=True)
    with empty_db.connect() as conn:
        assert conn.execute(pending).one() == (beta_address, request_ids[alpha_reference])
    _assert_company_certificate(beta, document, visible=False)

    approved = private.post(
        alpha_approve, data=_dashboard_form(private, alpha_approve), follow_redirects=True,
    )
    assert "Kopplingen är nu aktiv." in approved.get_data(as_text=True)
    _assert_company_certificate(alpha, document, visible=True)
    _assert_company_certificate(beta, document, visible=True)

    connections = functions.supervisor_connections_table.c
    linked = select(connections.supervisor_email, connections.id).where(
        connections.user_personnummer == identity,
    )
    with empty_db.connect() as conn:
        connection_ids = dict(conn.execute(linked).tuples().all())
    assert connection_ids.keys() == {alpha_reference, beta_address}
    disconnect = f"/dashboard/kopplingar/id/{connection_ids[beta_address]}/ta-bort"
    old_beta_link_form = _dashboard_form(private, disconnect, owner="Syntetiska Beta AB")
    removed = private.post(disconnect, data=old_beta_link_form, follow_redirects=True)
    assert "Kopplingen har tagits bort." in removed.get_data(as_text=True)
    with empty_db.connect() as conn:
        assert conn.execute(linked).one() == (alpha_reference, connection_ids[alpha_reference])
    _assert_company_certificate(alpha, document, visible=True)
    _assert_company_certificate(beta, document, visible=False)

    assert "Kopplingsförfrågan har skickats." in _company_request(beta)
    approved = private.post(
        alpha_approve, data=_dashboard_form(private, alpha_approve), follow_redirects=True,
    )
    assert "Kopplingen är nu aktiv." in approved.get_data(as_text=True)
    with empty_db.connect() as conn:
        assert dict(conn.execute(linked).tuples().all()) == connection_ids
    old_beta_link_form["csrf_token"] = _csrf_token(private)
    stale = private.post(disconnect, data=old_beta_link_form, follow_redirects=True)
    assert "Kopplingen kunde inte tas bort." in stale.get_data(as_text=True)
    _assert_company_certificate(alpha, document, visible=True)
    _assert_company_certificate(beta, document, visible=True)


def test_private_portal_preserves_verified_legacy_company_records(empty_db):
    orgnr, address = "5500000012", "alfa@example.test"
    password = token_urlsafe(24)
    _active_company(orgnr, "Syntetiska Alfa AB", address, password)
    legacy_reference = functions.hash_value(address)
    company = app.app.test_client()
    _supervisor_login(company, orgnr, password)
    private, identity, document = _private_account_with_certificate(empty_db)

    requests = functions.supervisor_link_requests_table
    connections = functions.supervisor_connections_table
    with empty_db.begin() as conn:
        pending_id = conn.execute(
            requests.insert().values(supervisor_email=legacy_reference, user_personnummer=identity)
        ).inserted_primary_key[0]
    assert "Det finns redan en kopplingsförfrågan" in _company_request(company)
    _assert_company_certificate(company, document, visible=False)

    approve_path = f"/dashboard/kopplingsforfragan/id/{pending_id}/godkann"
    approved = private.post(
        approve_path, data=_dashboard_form(private, approve_path), follow_redirects=True,
    )
    assert "Kopplingen är nu aktiv." in approved.get_data(as_text=True)
    _assert_company_certificate(company, document, visible=True)
    with empty_db.begin() as conn:
        assert conn.scalar(select(requests.c.id)) is None
        assert conn.execute(select(connections.c.supervisor_email)).one() == (address,)
        old_connection_id = conn.execute(
            connections.insert().values(supervisor_email=legacy_reference, user_personnummer=identity)
        ).inserted_primary_key[0]
        conn.execute(connections.delete().where(connections.c.supervisor_email == address))

    _assert_company_certificate(company, document, visible=True)
    assert "Standardkontot är redan kopplat till ditt konto." in _company_request(company)
    disconnect = f"/dashboard/kopplingar/id/{old_connection_id}/ta-bort"
    removed = private.post(
        disconnect, data=_dashboard_form(private, disconnect), follow_redirects=True,
    )
    assert "Kopplingen har tagits bort." in removed.get_data(as_text=True)
    _assert_company_certificate(company, document, visible=False)
    with empty_db.connect() as conn:
        assert conn.scalar(select(connections.c.id)) is None
        assert conn.scalar(select(requests.c.id)) is None


def test_company_can_request_readable_access_with_a_legacy_plaintext_link(empty_db):
    orgnr, address = "5500000012", "alfa@example.test"
    name, password = "Syntetiska Alfa AB", token_urlsafe(24)
    _active_company(orgnr, name, address, password)
    company_reference = functions.hash_value(address)
    private, identity, document = _private_account_with_certificate(empty_db)
    credentials = functions.supervisors_table
    links = functions.supervisor_connections_table
    requests = functions.supervisor_link_requests_table
    with empty_db.begin() as conn:
        conn.execute(credentials.update().where(credentials.c.email == address).values(
            email=company_reference,
        ))
        conn.execute(links.insert().values(supervisor_email=address, user_personnummer=identity))

    company = app.app.test_client()
    _supervisor_login(company, orgnr, password)
    _assert_company_certificate(company, document, visible=False)
    assert "Kopplingsförfrågan har skickats." in _company_request(company)
    assert "Det finns redan en kopplingsförfrågan" in _company_request(company)

    with empty_db.connect() as conn:
        request_id = conn.scalar(select(requests.c.id).where(requests.c.supervisor_email == company_reference))
    approve_path = f"/dashboard/kopplingsforfragan/id/{request_id}/godkann"
    response = private.post(
        approve_path, data=_dashboard_form(private, approve_path, owner=name), follow_redirects=True,
    )
    assert "Kopplingen är nu aktiv." in response.get_data(as_text=True)
    _assert_company_certificate(company, document, visible=True)
    assert "Standardkontot är redan kopplat till ditt konto." in _company_request(company)
    with empty_db.connect() as conn:
        assert set(conn.scalars(select(links.c.supervisor_email))) == {address, company_reference}
        assert conn.scalar(select(requests.c.id)) is None


@pytest.mark.parametrize("replace_login", (False, True), ids=("company-reassigned", "login-replaced"))
def test_private_portal_requires_fresh_approval_after_company_owner_changes(empty_db, replace_login):
    original_orgnr, destination_orgnr = "5500000012", "5500000020"
    original_name, destination_name = "Syntetiska Alfa AB", "Syntetiska Beta AB"
    original_address, destination_address = "alfa@example.test", "beta@example.test"
    original_password, destination_password = token_urlsafe(24), token_urlsafe(24)
    original_company = _active_company(
        original_orgnr, original_name, original_address, original_password,
    )
    destination_company = _active_company(
        destination_orgnr, destination_name, destination_address, destination_password,
    )
    original, destination = app.app.test_client(), app.app.test_client()
    _supervisor_login(original, original_orgnr, original_password)
    _supervisor_login(destination, destination_orgnr, destination_password)
    private, identity, document = _private_account_with_certificate(empty_db)

    assert "Kopplingsförfrågan har skickats." in _company_request(original)
    requests = functions.supervisor_link_requests_table
    pending = select(requests).where(requests.c.user_personnummer == identity)
    connections = functions.supervisor_connections_table.c
    linked = select(connections.supervisor_email).where(connections.user_personnummer == identity)
    with empty_db.connect() as conn:
        request = conn.execute(pending).one()
    assert request.supervisor_email == original_address
    approve_path = f"/dashboard/kopplingsforfragan/id/{request.id}/godkann"
    old_form = _dashboard_form(private, approve_path, owner=original_name)

    legacy = private.post(
        f"/dashboard/kopplingsforfragan/{original_address}/godkann",
        data={"csrf_token": old_form["csrf_token"]},
        follow_redirects=True,
    )
    assert "Ladda om sidan och försök igen." in legacy.get_data(as_text=True)
    with empty_db.connect() as conn:
        assert conn.execute(pending).one() == request
        assert conn.execute(linked).first() is None
    _assert_company_certificate(original, document, visible=False)
    _assert_company_certificate(destination, document, visible=False)

    memberships = functions.company_users_table
    with empty_db.begin() as conn:
        original_login = conn.execute(
            select(memberships).where(memberships.c.company_id == original_company)
        ).one()
        if replace_login:
            # Samma organisation och aktiva konto får en ny vald medlemsrad.
            conn.execute(memberships.delete().where(memberships.c.id == original_login.id))
            replacement_id = conn.execute(
                memberships.insert().values(
                    company_id=original_company,
                    role=original_login.role,
                    name=original_login.name,
                    email=original_login.email,
                )
            ).inserted_primary_key[0]
            assert replacement_id != original_login.id
        else:
            # Samma aktiva medlemsrader byter organisation.
            conn.execute(
                memberships.update()
                .where(memberships.c.id == original_login.id)
                .values(company_id=destination_company)
            )
            conn.execute(
                memberships.update()
                .where(
                    memberships.c.company_id == destination_company,
                    memberships.c.email == destination_address,
                )
                .values(company_id=original_company)
            )
        assert conn.execute(pending).one() == request

    if replace_login:
        _supervisor_login(original, original_orgnr, original_password)
        selected_owner, selected_company, other_company = original_name, original, destination
    else:
        _supervisor_login(original, original_orgnr, destination_password)
        _supervisor_login(destination, destination_orgnr, original_password)
        selected_owner, selected_company, other_company = destination_name, destination, original
    _assert_company_certificate(original, document, visible=False)
    _assert_company_certificate(destination, document, visible=False)

    old_form["csrf_token"] = _csrf_token(private)
    stale = private.post(approve_path, data=old_form, follow_redirects=True)
    assert "Kopplingsförfrågan kunde inte godkännas." in stale.get_data(as_text=True)
    with empty_db.connect() as conn:
        assert conn.execute(pending).one() == request
        assert conn.execute(linked).first() is None
    _assert_company_certificate(original, document, visible=False)
    _assert_company_certificate(destination, document, visible=False)

    current_form = _dashboard_form(private, approve_path, owner=selected_owner)
    assert current_form["request_proof"] != old_form["request_proof"]
    approved = private.post(approve_path, data=current_form, follow_redirects=True)
    assert "Kopplingen är nu aktiv." in approved.get_data(as_text=True)
    with empty_db.connect() as conn:
        assert conn.execute(pending).first() is None
        assert conn.execute(linked).one() == (original_address,)
    _assert_company_certificate(other_company, document, visible=False)
    _assert_company_certificate(selected_company, document, visible=True)


@pytest.mark.parametrize("legacy_hash", (False, True), ids=("exact", "legacy-hash"))
def test_private_portal_can_reject_requests_without_verified_company(empty_db, legacy_hash):
    address = "fristaende@example.test"
    assert functions.admin_create_supervisor(address, "Äldre fristående företagskonto")
    assert functions.supervisor_activate_account(address, token_urlsafe(24))
    private, identity, _ = _private_account_with_certificate(empty_db)
    reference = functions.hash_value(address) if legacy_hash else address
    requests = functions.supervisor_link_requests_table
    connections = functions.supervisor_connections_table.c
    with empty_db.begin() as conn:
        request_id = conn.execute(
            requests.insert().values(supervisor_email=reference, user_personnummer=identity)
        ).inserted_primary_key[0]
        pending = select(requests).where(requests.c.id == request_id)
        original_request = conn.execute(pending).one()

    approve_path = f"/dashboard/kopplingsforfragan/id/{request_id}/godkann"
    reject_path = f"/dashboard/kopplingsforfragan/id/{request_id}/avsla"
    dashboard = private.get("/dashboard")
    assert dashboard.status_code == 200
    body = dashboard.get_data(as_text=True)
    assert "Företaget för förfrågan kunde inte verifieras." in body
    assert f'action="{approve_path}"' not in body
    reject_form = _dashboard_form(private, reject_path)
    assert reject_form["request_proof"]

    refused = private.post(approve_path, data=reject_form, follow_redirects=True)
    assert "Kopplingsförfrågan kunde inte godkännas." in refused.get_data(as_text=True)
    linked = select(connections.id).where(connections.user_personnummer == identity)
    with empty_db.connect() as conn:
        assert conn.execute(pending).one() == original_request
        assert conn.execute(linked).first() is None

    rejected = private.post(reject_path, data=reject_form, follow_redirects=True)
    assert "Kopplingsförfrågan har avböjts." in rejected.get_data(as_text=True)
    with empty_db.connect() as conn:
        assert conn.execute(pending).first() is None
        assert conn.execute(linked).first() is None

    # En ny förfrågan från samma avsändare får inte avböjas av ett gammalt formulär.
    with empty_db.begin() as conn:
        replacement_id = conn.execute(
            requests.insert().values(supervisor_email=reference, user_personnummer=identity)
        ).inserted_primary_key[0]
        replacement = select(requests).where(requests.c.id == replacement_id)
        new_row = conn.execute(replacement).one()
    legacy_path = f"/dashboard/kopplingsforfragan/{reference}/avsla"
    private.post(legacy_path, data={"csrf_token": _csrf_token(private)})
    with empty_db.connect() as conn:
        assert conn.execute(replacement).one() == new_row
    current_path = f"/dashboard/kopplingsforfragan/id/{replacement_id}/avsla"
    private.post(current_path, data=_dashboard_form(private, current_path))
    with empty_db.connect() as conn:
        assert conn.execute(replacement).first() is None
        assert conn.execute(linked).first() is None


@pytest.mark.parametrize("change_orgnr", (False, True), ids=("new-credential", "new-orgnr"))
def test_private_portal_requires_fresh_approval_after_company_ids_are_reused(empty_db, change_orgnr):
    other_orgnr, original_orgnr = "5500000012", "5500000020"
    replacement_orgnr = "5500000038" if change_orgnr else original_orgnr
    company_name, address = "Syntetiska Beta AB", "beta@example.test"
    other_password, company_password = token_urlsafe(24), token_urlsafe(24)
    _active_company(other_orgnr, "Syntetiska Alfa AB", "alfa@example.test", other_password)
    company_id = _active_company(original_orgnr, company_name, address, company_password)
    other, original = app.app.test_client(), app.app.test_client()
    _supervisor_login(other, other_orgnr, other_password)
    _supervisor_login(original, original_orgnr, company_password)
    private, identity, document = _private_account_with_certificate(empty_db)

    assert "Kopplingsförfrågan har skickats." in _company_request(original)
    requests = functions.supervisor_link_requests_table
    pending = select(requests).where(requests.c.user_personnummer == identity)
    connections = functions.supervisor_connections_table.c
    linked = select(connections.supervisor_email).where(connections.user_personnummer == identity)
    with empty_db.connect() as conn:
        request = conn.execute(pending).one()
    assert request.supervisor_email == address
    approve_path = f"/dashboard/kopplingsforfragan/id/{request.id}/godkann"
    old_form = _dashboard_form(private, approve_path, owner=company_name)

    companies = functions.companies_table
    memberships = functions.company_users_table
    credentials = functions.supervisors_table
    credential_hash = select(credentials.c.password).where(credentials.c.email == address)
    with empty_db.begin() as conn:
        company = dict(conn.execute(
            select(companies).where(companies.c.id == company_id)
        ).mappings().one())
        member = dict(conn.execute(
            select(memberships).where(memberships.c.company_id == company_id)
        ).mappings().one())
        original_hash = conn.execute(credential_hash).scalar_one()
        del company["id"]
        member_id = member.pop("id")
        conn.execute(memberships.delete().where(memberships.c.id == member_id))
        conn.execute(companies.delete().where(companies.c.id == company_id))

        # SQLite tilldelar samma nummer till båda ersättningsraderna.
        company["orgnr"] = replacement_orgnr
        recreated_id = conn.execute(companies.insert().values(company)).inserted_primary_key[0]
        assert recreated_id == company_id
        recreated_member_id = conn.execute(
            memberships.insert().values(member)
        ).inserted_primary_key[0]
        assert recreated_member_id == member_id
        if not change_orgnr:
            conn.execute(
                credentials.update()
                .where(credentials.c.email == address)
                .values(password=functions.hash_password(company_password))
            )
        current_hash = conn.execute(credential_hash).scalar_one()
        same_password_hash = current_hash == original_hash
        assert same_password_hash is change_orgnr
        assert conn.execute(pending).one() == request

    replacement = app.app.test_client()
    _supervisor_login(replacement, replacement_orgnr, company_password)
    _assert_company_certificate(other, document, visible=False)
    _assert_company_certificate(replacement, document, visible=False)

    old_form["csrf_token"] = _csrf_token(private)
    stale = private.post(approve_path, data=old_form, follow_redirects=True)
    dashboard = stale.get_data(as_text=True)
    credential_leaked = current_hash in dashboard or original_hash in dashboard
    assert not credential_leaked
    assert "Kopplingsförfrågan kunde inte godkännas." in dashboard
    with empty_db.connect() as conn:
        assert conn.execute(pending).one() == request
        assert conn.execute(linked).first() is None
    _assert_company_certificate(other, document, visible=False)
    _assert_company_certificate(replacement, document, visible=False)

    current_form = _dashboard_form(private, approve_path, owner=company_name)
    proof_changed = current_form["request_proof"] != old_form["request_proof"]
    assert proof_changed
    approved = private.post(approve_path, data=current_form, follow_redirects=True)
    assert "Kopplingen är nu aktiv." in approved.get_data(as_text=True)
    with empty_db.connect() as conn:
        assert conn.execute(pending).first() is None
        assert conn.execute(linked).one() == (address,)
    _assert_company_certificate(other, document, visible=False)
    _assert_company_certificate(replacement, document, visible=True)
    assert original.get(document).status_code == 403


# Copyright (c) Liam Suorsa and Mika Suorsa
