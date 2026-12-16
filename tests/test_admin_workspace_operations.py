import re
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime, timedelta, timezone
from uuid import uuid4

import pytest
from sqlalchemy import select
from sqlalchemy.exc import OperationalError

import app
from admin_test_helpers import activate_private_test_account, sign_in_admin, sign_in_private_session
from functions import admin_create_user, outbound_mail, supervisors, visitor_stats
from functions.admin_workspace import operations
from functions.database import (
    active_accounts_table,
    admin_audit_log_table,
    application_requests_table,
    certificate_imports_table,
    companies_table,
    daily_visitors_table,
    user_pdfs_table,
)
from functions.hashing import hash_value, normalize_personnummer
from services.admin_work_companies import add_login, create_company


@pytest.fixture
def operator(empty_db):
    client = app.app.test_client()
    return client, sign_in_admin(client, "övningshandläggare")


def _statistics(html):
    pairs = re.findall(r"<dt>([^<]+?)(?: <small>.*?</small>)?</dt>\s*<dd>([^<]+)</dd>", html)
    return {label: int(value.replace("\xa0", "")) for label, value in pairs}


def test_overview_keeps_work_queue_and_upload_without_saved_views(operator):
    client, _ = operator
    response = client.get("/admin")
    assert response.status_code == 200
    overview = response.text
    assert "sparade vyer" not in overview.casefold()
    assert "/admin/sparade-vyer" not in overview
    assert "Att följa upp" in overview
    assert list(_statistics(overview).values()) == [0] * 5
    for label in (
        "Obehandlade företagsansökningar",
        "Konton som väntar på aktivering",
        "Misslyckade utskick",
        "Saknade fakturauppgifter",
    ):
        assert overview.count(label) == 1
    assert 'href="/admin/intyg/ladda-upp"' in overview.partition("<main")[2]


def test_overview_shows_only_totals_without_identities_or_amounts(empty_db, operator):
    client, account = operator
    personnummer = "19900101-1234"
    identity = hash_value(normalize_personnummer(personnummer))
    assert admin_create_user("lina@example.test", "Lina Exempel", personnummer)
    assert activate_private_test_account(uuid4().hex, identity)
    assert admin_create_user("kim@example.test", "Kim Väntande", "19910101-1234")
    with empty_db.begin() as conn:
        conn.execute(companies_table.insert().values(
            name="Exempelföretaget", orgnr="5561234567",
        ))
        conn.execute(user_pdfs_table.insert(), [
            {"personnummer": identity, "filename": name, "content": b"%PDF-1.4 test"}
            for name in ("Kursnamn.pdf", "Annat.pdf")
        ])
        conn.execute(admin_audit_log_table.insert().values(
            admin="Tidigare handläggare", admin_id=account,
            action="Ändrade Lina Exempel, 450 kr", details="Intern anteckning",
        ))

    with client.session_transaction() as state:
        state["_flashes"] = [("status", "Lina Exempel")]
    overview = client.get("/admin", query_string={"sokretur": identity}).text
    assert _statistics(overview) == {
        "Aktiva användare": 0, "Besökare i dag": 0, "Aktiverade privatkonton": 1,
        "Företag": 1, "Sparade intyg": 2,
    }
    for private_value in (
        "Lina Exempel", "Kim Väntande", "@example.test", personnummer, identity,
        "Exempelföretaget", "5561234567", "Kursnamn.pdf", "Intern anteckning",
        "Tidigare handläggare", "övningshandläggare", "Senaste administrativa åtgärder",
    ):
        assert private_value not in overview
    assert not re.search(r"\b(kr|kronor|sek|pris\w*|intäkt\w*|omsättning)\b", overview, re.I)
    assert "Tidigare handläggare" in client.get("/admin/historik").text


def test_active_users_count_verified_accounts_once_and_expire(user_db, monkeypatch):
    admin = app.app.test_client()
    actor = sign_in_admin(admin)
    clock = datetime(2026, 12, 15, 11, 0, tzinfo=timezone.utc)
    monkeypatch.setattr(visitor_stats, "now", lambda: clock)

    def active_count():
        return _statistics(admin.get("/admin").text)["Aktiva användare"]

    private = app.app.test_client()
    assert private.get("/dashboard").status_code == 302
    assert active_count() == 0
    with private.session_transaction() as state:
        state["csrf_token"] = "test-token"
    assert private.post("/login", data={
        "personnummer": "9001011234", "password": "secret", "csrf_token": "test-token",
    }).status_code == 302
    assert active_count() == 1
    other_browser = app.app.test_client()
    identity = hash_value("9001011234")
    sign_in_private_session(other_browser, identity)
    assert other_browser.get("/dashboard").status_code == 200
    assert active_count() == 1

    address = "kontakt@example.test"
    create_company({
        "orgnr": "556966-8337", "name": "Exempelbolag", "email": address,
        "login_name": "Testkontakt", "invoice_address": "Exempelgatan 1",
        "invoice_contact": "Testkontakt", "invoice_reference": "Prov",
    }, actor=actor)
    password = uuid4().hex
    assert supervisors.supervisor_activate_account(address, password)
    company = app.app.test_client()
    with company.session_transaction() as state:
        state["csrf_token"] = "test-token"
    assert company.post("/foretagskonto/login", data={
        "orgnr": "556966-8337", "password": password, "csrf_token": "test-token",
    }).status_code == 302
    assert active_count() == 2
    with user_db.connect() as conn:
        keys = conn.scalars(select(active_accounts_table.c.account_key)).all()
    assert len(keys) == 2
    assert identity not in keys
    overview = admin.get("/admin").text
    assert all(value not in overview for value in [*keys, address, identity, "Exempelbolag"])

    clock += timedelta(minutes=10)
    assert company.get("/foretagskonto").status_code == 200
    clock += timedelta(minutes=5)
    assert active_count() == 1
    clock += timedelta(minutes=10)
    assert active_count() == 0
    assert private.get("/dashboard").status_code == 200
    with user_db.connect() as conn:
        assert len(conn.execute(select(active_accounts_table)).all()) == 1


def test_daily_visitors_count_public_sessions_once_per_day(empty_db, operator, monkeypatch):
    admin, _ = operator
    visitor = app.app.test_client()
    clock = datetime(2026, 12, 15, 22, 59, tzinfo=timezone.utc)
    monkeypatch.setattr(visitor_stats, "now", lambda: clock)
    monkeypatch.setitem(app.app.config, "APP_TIMEZONE", "Europe/Stockholm")
    assert visitor.head("/").status_code == 200
    for path in ("/health", "/ready", "/robots.txt", "/login_admin", "/admin", "/saknas"):
        visitor.get(path).close()
    assert admin.get("/").status_code == 200
    assert _statistics(admin.get("/admin").text)["Besökare i dag"] == 0

    for path in ("/", "/", "/ansok", "/login"):
        assert visitor.get(path).status_code == 200
    assert app.app.test_client().get("/kompetensregister").status_code == 200
    assert _statistics(admin.get("/admin").text)["Besökare i dag"] == 2

    clock += timedelta(minutes=1)
    assert _statistics(admin.get("/admin").text)["Besökare i dag"] == 0
    assert visitor.get("/").status_code == 200
    table = daily_visitors_table
    with empty_db.connect() as conn:
        assert conn.execute(select(table).order_by(table.c.day)).all() == [
            (date(2026, 12, 15), 2), (date(2026, 12, 16), 1),
        ]


def test_organization_search_counts_direct_visits_after_admin_expiry(empty_db, operator):
    admin, _ = operator
    with admin.session_transaction() as state:
        state["admin_expires_at"] = 1
    visitor = app.app.test_client()
    for client in (visitor, admin):
        assert client.get("/organisationer").status_code == 200
        assert client.get("/organisationer?orgnr=556966-8337").status_code == 200
    with empty_db.connect() as conn:
        assert conn.scalar(select(daily_visitors_table.c.visitors)) == 2


def test_concurrent_visits_count_each_session_once(empty_db, monkeypatch):
    day = date(2026, 12, 15)
    monkeypatch.setattr(visitor_stats, "today", lambda: day)

    def visit(_):
        client = app.app.test_client()
        assert client.get("/").status_code == 200
        assert client.get("/ansok").status_code == 200

    with ThreadPoolExecutor(max_workers=12) as pool:
        list(pool.map(visit, range(36)))
    with empty_db.connect() as conn:
        assert conn.execute(select(daily_visitors_table)).all() == [(day, 36)]


def test_visitor_counter_failure_does_not_block_page_or_prevent_retry(empty_db, monkeypatch):
    def unavailable():
        raise OperationalError("test", {}, Exception())

    client = app.app.test_client()
    with monkeypatch.context() as patch:
        patch.setattr(visitor_stats, "get_engine", unavailable)
        assert client.get("/").status_code == 200
    assert client.get("/").status_code == 200
    with empty_db.connect() as conn:
        assert conn.scalar(select(daily_visitors_table.c.visitors)) == 1


def test_saved_views_route_is_removed(operator):
    client, _ = operator
    path = "/admin/sparade-vyer"
    assert client.get(path).status_code == 404
    assert client.post(path, data={"csrf_token": "test-token"}).status_code == 404


def test_workspace_search_is_removed_but_account_search_remains(operator):
    client, _ = operator
    overview = client.get("/admin")
    accounts = client.get("/admin/konton", query_string={"sokretur": "gammal-referens"})
    for page in (overview, accounts):
        assert page.status_code == 200
        assert "Sök i adminpanelen" not in page.text
        assert "/admin/sok" not in page.text
        assert "Till sökresultatet" not in page.text

    assert 'action="/admin/konton/sok"' in accounts.text
    assert client.get("/admin/sok").status_code == 404
    data = {"csrf_token": "test-token", "q": "Exempel"}
    assert client.post("/admin/sok", data=data).status_code == 404


def test_account_search_rejects_personnummer(operator):
    client, _ = operator
    personnummer = "19900101-1234"
    account_search = client.post(
        "/admin/konton/sok", data={"csrf_token": "test-token", "q": personnummer},
    )
    assert account_search.status_code == 400 and personnummer not in account_search.text
    old_lookup = client.post(
        "/admin/konton/personnummer",
        data={"csrf_token": "test-token", "personnummer": personnummer},
    )
    assert old_lookup.status_code == 410 and personnummer not in old_lookup.text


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
