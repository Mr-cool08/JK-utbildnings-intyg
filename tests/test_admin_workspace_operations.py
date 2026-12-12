import re
from urllib.parse import unquote
from uuid import uuid4

import pytest
from sqlalchemy import select
from sqlalchemy.exc import OperationalError

import app
from admin_test_helpers import activate_private_test_account, sign_in_admin
from functions import admin_create_user, create_application_request, outbound_mail
from functions.admin_workspace import operations
from functions.database import (
    admin_audit_log_table,
    admin_saved_views_table,
    application_requests_table,
    certificate_imports_table,
    companies_table,
    user_pdfs_table,
)
from functions.hashing import hash_value, normalize_personnummer
from services.admin_work_companies import add_login


@pytest.fixture
def operator(empty_db):
    client = app.app.test_client()
    return client, sign_in_admin(client, "övningshandläggare")


def test_saved_views_are_personal_idempotent_and_removable(empty_db, operator):
    client, account = operator
    response = client.post("/admin/sparade-vyer", data={
        "action": "save", "preset": "ansokningar",
    })
    assert response.status_code == 400
    action = {"action": "save", "preset": "ansokningar", "csrf_token": "test-token"}
    assert client.post("/admin/sparade-vyer", data={**action, "preset": "okänd"}).status_code == 400
    for _ in range(2):
        assert client.post("/admin/sparade-vyer", data=action).status_code == 303
    result = client.get("/admin/sparade-vyer").get_data(as_text=True)
    assert 'aria-label="Ta bort vyn Obehandlade företagsansökningar"' in result
    another = app.app.test_client()
    sign_in_admin(another, "annan-handläggare")
    other_result = another.get("/admin/sparade-vyer").get_data(as_text=True)
    assert 'aria-label="Spara vyn Obehandlade företagsansökningar"' in other_result
    with empty_db.connect() as conn:
        assert conn.scalars(select(admin_saved_views_table.c.account_id)).all() == [account]
    assert client.post("/admin/sparade-vyer", data={**action, "action": "remove"}).status_code == 303
    with empty_db.connect() as conn:
        assert conn.scalars(select(admin_saved_views_table.c.account_id)).all() == []


def test_workspace_search_protects_identifiers_and_scopes_return_link(empty_db, operator):
    client, _ = operator
    personnummer = "19900101-1234"
    identity = hash_value(normalize_personnummer(personnummer))
    assert admin_create_user("rima@example.test", "Rima Sökbar", personnummer)
    assert activate_private_test_account(uuid4().hex, identity)
    assert admin_create_user("jamie@example.test", "Jamie Sökbar", "19910101-1234")
    assert create_application_request(
        "foretagskonto", "Anna Sökbar", "ansokan@example.test", "556966-8337", "Sökbar AB",
        "", "Testgatan 1", "Testkontakt", "Testreferens",
    )
    with empty_db.begin() as conn:
        conn.execute(companies_table.insert().values(name="Sökbar AB", orgnr="5561234567"))
        conn.execute(user_pdfs_table.insert().values(
            personnummer=identity, filename="Sökbar.pdf", content=b"%PDF-1.4 test",
        ))

    assert client.post("/admin/sok", data={"csrf_token": "test-token", "q": "x"}).status_code == 400
    response = client.post("/admin/sok", data={"csrf_token": "test-token", "q": personnummer})
    assert response.status_code == 400
    exact = response.get_data(as_text=True)
    assert "Rima Sökbar" not in exact
    assert "Jamie Sökbar" not in exact
    assert personnummer not in exact
    assert identity not in exact
    assert "Location" not in response.headers
    account_search = client.post(
        "/admin/konton/sok", data={"csrf_token": "test-token", "q": personnummer},
    )
    assert account_search.status_code == 400 and personnummer not in account_search.text
    old_lookup = client.post(
        "/admin/konton/personnummer",
        data={"csrf_token": "test-token", "personnummer": personnummer},
    )
    assert old_lookup.status_code == 410 and personnummer not in old_lookup.text

    response = client.post("/admin/sok", data={"csrf_token": "test-token", "q": "Sökbar"})
    assert response.status_code == 303
    link = response.headers["Location"]
    assert "lista=" in link
    assert "sökbar" not in unquote(link).casefold()
    results = client.get(link).get_data(as_text=True)
    for label in ("Rima Sökbar", "Jamie Sökbar", "Anna Sökbar", "Sökbar AB"):
        assert label in results
    assert "Sökbar.pdf" not in results
    for path in (
        "/admin/konton/active", "/admin/konton/pending", "/admin/foretag",
        "/admin/ansokningar",
    ):
        assert re.search(rf'href="{path}/[0-9]+\?sokretur=', results)
    another = app.app.test_client()
    sign_in_admin(another, "annan-handläggare")
    inaccessible = another.get(link).get_data(as_text=True)
    assert "Sökningen har gått ut" in inaccessible
    assert "Rima Sökbar" not in inaccessible


def test_billing_work_queue_matches_the_filtered_billing_list(empty_db, operator):
    client, account = operator
    with empty_db.begin() as conn:
        company_ids = [
            conn.execute(companies_table.insert().values(
                name=name, orgnr=orgnr, invoice_address="Testgatan 1",
                invoice_contact="Testkontakt", invoice_reference=reference,
            )).inserted_primary_key[0]
            for name, orgnr, reference in (
                ("Utan referens", "5569668337", None),
                ("Med blank referens", "5590008831", "   "),
                ("Med kompletta uppgifter", "5560160680", "Testreferens"),
            )
        ]
        conn.execute(companies_table.insert().values(
            name="Utan inloggning", orgnr="5561234567",
        ))
    for index, company_id in enumerate(company_ids):
        add_login(company_id, {
            "name": "Testkontakt", "email": f"faktura{index}@example.test",
        }, actor=account)

    overview = client.get("/admin").get_data(as_text=True)
    assert (
        'href="/admin/fakturering?missing=yes">'
        '<span>Saknade fakturauppgifter</span><strong>2</strong>'
    ) in overview
    billing = client.get("/admin/fakturering?missing=yes").get_data(as_text=True)
    assert "Utan referens" in billing
    assert "Med blank referens" in billing
    assert "Med kompletta uppgifter" not in billing
    assert "Utan inloggning" not in billing


def test_workspace_audit_applies_filters_before_pagination(empty_db, operator):
    client, account = operator
    rows = [
        {
            "admin": "Övningshandläggare", "admin_id": account, "object_type": "person",
            "object_id": 42, "result": "sparad", "action": f"Testhändelse {index:02}.",
            "details": f"Underlag för post {index:02}.",
        }
        for index in range(35)
    ]
    with empty_db.begin() as conn:
        conn.execute(admin_audit_log_table.insert(), rows)
        conn.execute(admin_audit_log_table.insert(), [
            {**rows[0], "admin_id": account + 1, "action": "Annan administratör"},
            {**rows[0], "object_id": 43, "action": "Annan post"},
            {**rows[0], "object_type": "utskick", "action": "Annan typ"},
            {**rows[0], "object_type": "intyg", "action": "Äldre intygshändelse"},
        ])
    url = f"/admin/historik?aktor={account}&post=42&typ=person"
    first = client.get(url).get_data(as_text=True)
    second = client.get(url + "&sida=2").get_data(as_text=True)
    assert "Testhändelse 34." in first
    assert "Testhändelse 05." in first
    assert "Testhändelse 04." not in first
    assert "Testhändelse 04." in second
    assert "Testhändelse 00." in second
    assert "Testhändelse 05." not in second
    assert "Underlag för post" not in first + second
    assert "Äldre intygshändelse" not in client.get("/admin/historik?typ=intyg").text
    for label in ("Annan administratör", "Annan post", "Annan typ"):
        assert label not in first and label not in second


def test_workspace_status_and_linked_import(empty_db, operator, monkeypatch):
    client, _ = operator
    import_id = uuid4().hex
    with empty_db.begin() as conn:
        identity = hash_value("testidentitet")
        pdf_id = conn.execute(user_pdfs_table.insert().values(
            personnummer=identity, filename="Importerat intyg.pdf",
            content=b"%PDF-1.4 test", internal_import_id=import_id,
        )).inserted_primary_key[0]
        conn.execute(certificate_imports_table.insert().values(
            id=import_id, pdf_id=pdf_id, version=1,
        ))
    imports = client.get("/admin/integrationer").text
    assert "Registrerade importer</dt><dd>1" in imports
    assert "Importerat intyg.pdf" not in imports
    assert f"/admin/intyg/{pdf_id}" not in imports
    assert import_id not in imports
    assert client.get(f"/admin/integrationer?intyg={pdf_id}").status_code == 410
    assert client.get(f"/admin/integrationer?intyg={pdf_id + 1}").status_code == 410
    normal = client.get("/admin/avancerat").get_data(as_text=True)
    assert "Svarade på kontrollfrågan" in normal
    assert "Senaste resultat är inte tillgängligt för webbappen" in normal

    def failed_connection():
        raise OperationalError("testfråga", {}, RuntimeError("internt testfel"))

    monkeypatch.setattr(operations, "get_engine", failed_connection)
    response = client.get("/admin/avancerat")
    assert response.status_code == 200
    assert "Kontrollen misslyckades" in response.get_data(as_text=True)
    assert "internt testfel" not in response.get_data(as_text=True)


@pytest.mark.parametrize("fail_queue_first", [False, True])
def test_public_application_keeps_confirmation_and_tracks_support_delivery(
    empty_db, operator, monkeypatch, fail_queue_first,
):
    admin, _ = operator
    monkeypatch.setattr(outbound_mail.email_service, "should_disable_email_sending", lambda: False)

    def failed_notification(*, account_type):
        assert account_type == "foretagskonto"
        raise outbound_mail.email_service.EmailDeliveryError(
            "smtp_anslutningsfel", "Lokal testtransport",
        )

    monkeypatch.setattr(
        outbound_mail.email_service, "new_application_email_to_support", failed_notification,
    )
    public = app.app.test_client()
    url = "/ansok/foretagskonto"
    assert public.get(url).status_code == 200
    with public.session_transaction() as state:
        token = state["csrf_token"]
    form = {
        "csrf_token": token, "name": "Testkontakt", "email": "ansokan@example.test",
        "orgnr": "556966-8337", "company_name": "Testföretag",
        "invoice_address": "Testgatan 1", "invoice_contact": "Testkontakt",
        "invoice_reference": "Prov", "terms_confirmed": "1",
    }
    if fail_queue_first:
        enqueue = outbound_mail.queue_application_received_mail

        def unavailable_queue(conn, application_id):
            enqueue(conn, application_id)
            raise RuntimeError("Lokalt köfel")

        with monkeypatch.context() as failed_queue:
            failed_queue.setattr(outbound_mail, "queue_application_received_mail", unavailable_queue)
            failure = public.post(url, data=form, follow_redirects=True)
            assert "Det gick inte att skicka ansökan just nu" in failure.get_data(as_text=True)
        with empty_db.connect() as conn:
            assert conn.scalar(select(application_requests_table.c.id)) is None
            assert conn.scalar(select(outbound_mail.mail_deliveries_table.c.id)) is None

    response = public.post(url, data=form, follow_redirects=True)
    assert response.status_code == 200
    assert "Tack! Vi hör av oss så snart vi granskat ansökan." in response.get_data(as_text=True)
    with empty_db.connect() as conn:
        application = conn.execute(select(application_requests_table)).one()
        job = conn.execute(select(outbound_mail.mail_deliveries_table)).one()
    assert application.status == "pending"
    assert job.object_id == application.id
    assert job.kind == "application_received"
    assert job.state == "failed"
    assert job.attempts == 1
    history = admin.get("/admin/utskick").get_data(as_text=True)
    assert "Avisering till support om ny ansökan" in history
    assert "Lokal testtransport" not in history


# Copyright (c) Liam Suorsa and Mika Suorsa
