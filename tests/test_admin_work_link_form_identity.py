from datetime import datetime, timezone
from html.parser import HTMLParser
from urllib.parse import parse_qs, urlsplit

import pytest
from sqlalchemy import select

from admin_test_helpers import decide_admin_link_for_test, sign_in_admin, sign_in_private_session
from app import app
from functions import outbound_mail
from functions.database import (
    admin_audit_log_table,
    admin_company_link_proposals_table,
    companies_table,
    company_users_table,
    organization_link_requests_table,
    supervisor_connections_table,
    supervisor_link_requests_table,
    supervisors_table,
    users_table,
)
from functions.outbound_mail import mail_deliveries_table
from functions.supervisors import supervisor_has_access
from services import admin_work_people
from services.admin_work_companies import link_history


_ORGNR = "5569668337"
_ADDRESS = "kontakt@example.test"
_ANCHOR = "1" * 64
_ORIGINAL = "2" * 64
_REPLACEMENT = "3" * 64
_PERSON_NAME = "Vald testperson"
_PERSON_EMAIL = "testperson@example.test"
_CREATED = datetime(2026, 11, 25, 10, tzinfo=timezone.utc)
_REQUEST_TABLE = {
    "company": supervisor_link_requests_table,
    "person": organization_link_requests_table,
}
_CONFIRMED = {"confirm": "yes", "reason": "Verifierad administrativ rättning."}


class _FormInputs(HTMLParser):
    def __init__(self):
        super().__init__()
        self.forms = []
        self._active = None

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if tag == "form":
            self._active = (attributes.get("method", "get").lower(), {})
        if tag == "input" and self._active is not None and "name" in attributes:
            method, fields = self._active
            if method == "get" or attributes.get("type") == "hidden":
                fields[attributes["name"]] = attributes.get("value", "")

    def handle_endtag(self, tag):
        if tag == "form" and self._active is not None:
            self.forms.append(self._active)
            self._active = None


def _forms(response):
    assert response.status_code == 200
    parser = _FormInputs()
    parser.feed(response.get_data(as_text=True))
    return parser.forms


def _post_fields(response, **match):
    selected = [
        fields
        for method, fields in _forms(response)
        if method == "post" and all(fields.get(key) == value for key, value in match.items())
    ]
    assert len(selected) == 1
    return selected[0]


def _create_company_page(engine):
    with engine.begin() as conn:
        company_id = conn.execute(
            companies_table.insert().values(name="Exempelföretaget", orgnr=_ORGNR)
        ).inserted_primary_key[0]
        conn.execute(
            company_users_table.insert().values(
                company_id=company_id,
                role="foretagskonto",
                name="Portalkontakt",
                email=_ADDRESS,
            )
        )
        conn.execute(
            supervisors_table.insert().values(
                name="Portalkontakt",
                email=_ADDRESS,
                password="syntetiskt testlösenord",
            )
        )
    client = app.test_client()
    sign_in_admin(client)
    return client, f"/admin/foretag/{company_id}"


@pytest.fixture
def company_page(empty_db):
    return _create_company_page(empty_db)


@pytest.fixture
def dispatched_mail(monkeypatch):
    job_ids = []

    def record_dispatch(job_id, _url_builder):
        job_ids.append(job_id)
        return "disabled"

    monkeypatch.setattr(outbound_mail, "dispatch_mail", record_dispatch)
    return job_ids


def _person(conn, identity, email=_PERSON_EMAIL):
    return conn.execute(
        users_table.insert().values(
            personnummer=identity,
            username=_PERSON_NAME,
            email=email,
            password="syntetiskt",
        )
    ).inserted_primary_key[0]


def _seed_proposal_pages(engine):
    # Det äldsta förslaget tillhör både den valda personen och det valda företaget.
    # De övriga förslagen hör bara till en av dem och ska filtreras före sidindelning.
    proposals = admin_company_link_proposals_table
    with engine.begin() as conn:
        person_id = _person(conn, _ORIGINAL)
        company_id, login_id = conn.execute(
            select(company_users_table.c.company_id, company_users_table.c.id)
            .where(company_users_table.c.email == _ADDRESS)
        ).one()
        common = {"actor_id": 1, "person_version": _ANCHOR, "target_version": _REPLACEMENT}
        oldest_id = conn.execute(
            proposals.insert().values(
                **common, person_id=person_id, company_id=company_id, login_id=login_id,
            )
        ).inserted_primary_key[0]
        people = conn.scalars(
            users_table.insert().returning(users_table.c.id),
            [
                {
                    "username": f"Annan testperson {i}",
                    "email": f"person{i}@example.test",
                    "personnummer": f"{i:064x}",
                    "password": "syntetiskt",
                }
                for i in range(1, 51)
            ],
        ).all()
        companies = conn.scalars(
            companies_table.insert().returning(companies_table.c.id),
            [{"name": f"Testföretag {i}", "orgnr": f"556700{i:04d}"} for i in range(1, 51)],
        ).all()
        logins = conn.execute(
            company_users_table.insert().returning(
                company_users_table.c.company_id, company_users_table.c.id,
            ),
            [
                {
                    "company_id": key,
                    "role": "foretagskonto",
                    "name": f"Testkontakt {key}",
                    "email": f"kontakt{key}@example.test",
                }
                for key in companies
            ],
        ).all()
        conn.execute(
            proposals.insert(),
            [
                {**common, "person_id": key, "company_id": company_id, "login_id": login_id}
                for key in people
            ] + [
                {**common, "person_id": person_id, "company_id": target, "login_id": login}
                for target, login in logins
            ],
        )
    return person_id, oldest_id


def _request(conn, source, identity):
    data = {"user_personnummer": identity, "created_at": _CREATED}
    if source == "person":
        data.update(
            orgnr_normalized=_ORGNR,
            user_name=_PERSON_NAME,
            user_email=_PERSON_EMAIL,
            updated_at=_CREATED,
        )
    else:
        data["supervisor_email"] = _ADDRESS
    return conn.execute(_REQUEST_TABLE[source].insert().values(**data)).inserted_primary_key[0]


def _snapshot(engine):
    tables = (
        admin_audit_log_table,
        admin_company_link_proposals_table,
        companies_table,
        link_history,
        mail_deliveries_table,
        organization_link_requests_table,
        supervisor_connections_table,
        supervisor_link_requests_table,
        users_table,
    )
    with engine.connect() as conn:
        return {
            table.name: conn.execute(select(table).order_by(table.c.id)).all() for table in tables
        }


def _assert_unchanged(engine, before):
    after = _snapshot(engine)
    assert [name for name in before if before[name] != after[name]] == []


class _PageLinks(HTMLParser):
    def __init__(self, html):
        super().__init__()
        self.links = {}
        self.href = None
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self.href = dict(attrs).get("href")

    def handle_data(self, data):
        if self.href and data.strip():
            self.links[data.strip()] = self.href

    def handle_endtag(self, tag):
        if tag == "a":
            self.href = None


def _check_proposal_pages(client, url, filters, newer, oldest):
    first = client.get(url, query_string=filters)
    assert first.status_code == 200
    html = first.get_data(as_text=True)
    assert html.count(newer) == 50
    assert oldest not in html
    links = _PageLinks(html).links
    assert "Nyare kopplingsförslag" not in links
    older = links["Äldre kopplingsförslag"]
    query = parse_qs(urlsplit(older).query)
    assert query["proposals_page"] == ["2"]
    assert all(query[key] == [value] for key, value in filters.items())

    second = client.get(older)
    assert second.status_code == 200
    html = second.get_data(as_text=True)
    assert newer not in html
    assert html.count(oldest) == 1
    links = _PageLinks(html).links
    assert "Äldre kopplingsförslag" not in links
    back = links["Nyare kopplingsförslag"]
    query = parse_qs(urlsplit(back).query)
    assert all(query[key] == [value] for key, value in filters.items())
    assert client.get(back).get_data(as_text=True).count(newer) == 50
    empty = client.get(url, query_string={**filters, "proposals_page": 3})
    restart = _PageLinks(empty.get_data(as_text=True)).links["Visa kopplingsförslag från början"]
    assert client.get(restart).get_data(as_text=True).count(newer) == 50
    return second


@pytest.mark.parametrize("db_fixture", ["empty_db", "admin_postgres"], ids=["sqlite", "postgresql"])
def test_proposal_paging_keeps_private_and_admin_views_scoped(request, db_fixture):
    engine = request.getfixturevalue(db_fixture)
    admin, company_url = _create_company_page(engine)
    person_id, oldest_id = _seed_proposal_pages(engine)
    private = app.test_client()
    sign_in_private_session(private, _ORIGINAL)
    dashboard = _check_proposal_pages(
        private, "/dashboard", {}, "Testföretag ", "Exempelföretaget",
    )
    assert f'/dashboard/kopplingsforslag/{oldest_id}"' in dashboard.get_data(as_text=True)
    _check_proposal_pages(
        admin, f"/admin/konton/active/{person_id}", {"q": "Vald", "page": "3"},
        "Testföretag ", "Exempelföretaget",
    )
    company = _check_proposal_pages(
        admin, company_url, {"q": "Exempel", "people_page": "2", "requests_page": "3"},
        "Annan testperson ", _PERSON_NAME,
    )
    _post_fields(company, action="withdraw_proposal", proposal_id=str(oldest_id))
    filtered = admin.get(company_url, query_string={"person": person_id})
    _post_fields(filtered, action="withdraw_proposal", proposal_id=str(oldest_id))
    assert "Annan testperson " not in filtered.get_data(as_text=True)
    assert "Äldre kopplingsförslag" not in filtered.get_data(as_text=True)


@pytest.mark.parametrize("db_fixture", ["empty_db", "admin_postgres"], ids=["sqlite", "postgresql"])
def test_deletion_counts_all_and_only_the_selected_persons_proposals(request, db_fixture):
    engine = request.getfixturevalue(db_fixture)
    _create_company_page(engine)
    person_id, _ = _seed_proposal_pages(engine)
    preview = admin_work_people.person_detail("active", person_id)
    summary = admin_work_people.delete_person(
        "active", person_id, version=preview["deletion_version"], admin=1,
    )
    assert summary["company_link_proposals"] == 51
    with engine.connect() as conn:
        remaining = conn.scalars(select(admin_company_link_proposals_table.c.person_id)).all()
    assert len(remaining) == 50
    assert person_id not in remaining


def test_stale_grant_does_not_follow_reused_highest_private_account_id(
    empty_db,
    company_page,
    dispatched_mail,
):
    client, company_url = company_page
    with empty_db.begin() as conn:
        lower_id = _person(conn, _ANCHOR, "annat-konto@example.test")
        old_id = _person(conn, _ORIGINAL)
    assert old_id > lower_id
    preview = client.get(company_url, query_string={"person": old_id})
    stale_form = _post_fields(preview, action="add", person_id=str(old_id))
    with empty_db.begin() as conn:
        conn.execute(users_table.delete().where(users_table.c.id == old_id))
        new_id = _person(conn, _REPLACEMENT)
    assert new_id == old_id
    before = _snapshot(empty_db)

    response = client.post(
        company_url,
        query_string={"person": old_id},
        data={**stale_form, **_CONFIRMED},
    )

    assert response.status_code == 409
    assert "Privatkontot har ändrats" in response.get_data(as_text=True)
    _assert_unchanged(empty_db, before)
    assert not supervisor_has_access(_ADDRESS, _REPLACEMENT, _ORGNR)
    assert dispatched_mail == []


@pytest.mark.parametrize("source", ("person", "company"))
@pytest.mark.parametrize("action", ("approve", "reject"))
def test_stale_decision_does_not_follow_reused_request_id(
    empty_db,
    company_page,
    dispatched_mail,
    source,
    action,
):
    client, company_url = company_page
    table = _REQUEST_TABLE[source]
    with empty_db.begin() as conn:
        _person(conn, _ANCHOR, "annat-konto@example.test")
        _person(conn, _ORIGINAL)
        _person(conn, _REPLACEMENT, "nytt-konto@example.test")
        lower_id = _request(conn, source, _ANCHOR)
        old_id = _request(conn, source, _ORIGINAL)
    assert old_id > lower_id
    company = client.get(company_url)
    stale_form = _post_fields(company, source=source, request_id=str(old_id))
    with empty_db.begin() as conn:
        conn.execute(table.delete().where(table.c.id == old_id))
        new_id = _request(conn, source, _REPLACEMENT)
    assert new_id == old_id
    before = _snapshot(empty_db)

    response = client.post(company_url, data={**stale_form, **_CONFIRMED, "action": action})

    assert response.status_code == 409
    assert "Förfrågan har ändrats" in response.get_data(as_text=True)
    _assert_unchanged(empty_db, before)
    assert not supervisor_has_access(_ADDRESS, _REPLACEMENT, _ORGNR)
    assert dispatched_mail == []


@pytest.mark.parametrize("entry", ("prefilled", "manual"))
def test_current_private_account_preview_proposes_access(empty_db, company_page, entry):
    client, company_url = company_page
    with empty_db.begin() as conn:
        person_id = _person(conn, _ORIGINAL)
    if entry == "prefilled":
        person = client.get(f"/admin/konton/active/{person_id}")
        assert person.status_code == 200
        listing = f"/admin/foretag?person={person_id}"
        assert f'href="{listing}"' in person.get_data(as_text=True)
        filtered = client.get(f"{listing}&q=EjTraff&sort=newest")
        regular = client.get("/admin/foretag?q=EjTraff")
        for label in ("Återställ filter", "Visa listan från början"):
            assert f'href="{listing}">{label}</a>' in filtered.get_data(as_text=True)
            assert f'href="/admin/foretag">{label}</a>' in regular.get_data(as_text=True)
        assert f'href="{company_url}?person={person_id}' in client.get(listing).get_data(
            as_text=True
        )
    else:
        assert any(
            method == "get" and "person" in fields
            for method, fields in _forms(
                client.get(company_url),
            )
        )
    preview = client.get(company_url, query_string={"person": person_id})
    fields = _post_fields(preview, action="add", person_id=str(person_id))
    assert fields.get("person_version")
    preview_html = preview.get_data(as_text=True)
    assert _PERSON_NAME in preview_html
    assert f"Internt konto-ID {person_id}" in preview_html

    saved = client.post(
        company_url,
        query_string={"person": person_id},
        data={**fields, **_CONFIRMED},
    )
    assert saved.status_code == 303
    assert not supervisor_has_access(_ADDRESS, _ORIGINAL, _ORGNR)
    with empty_db.connect() as conn:
        proposal_id = conn.scalar(select(admin_company_link_proposals_table.c.id))
        assert proposal_id is not None
    url = f"/dashboard/kopplingsforslag/{proposal_id}"

    def private_client(identity):
        private = app.test_client()
        sign_in_private_session(private, identity)
        with private.session_transaction() as private_session:
            private_session["csrf_token"] = "beslut-test"
        return private

    decision = {"decision": "approve", "csrf_token": "beslut-test"}
    assert client.post(url, data=decision).location == "/login"
    with empty_db.begin() as conn:
        _person(conn, _REPLACEMENT, "annat-privatkonto@example.test")
    other = private_client(_REPLACEMENT)
    assert other.post(url, data=decision).status_code == 303
    assert not supervisor_has_access(_ADDRESS, _ORIGINAL, _ORGNR)

    owner = private_client(_ORIGINAL)
    assert url in owner.get("/dashboard").get_data(as_text=True)
    owner.post(url, data={"decision": "approve"})
    assert not supervisor_has_access(_ADDRESS, _ORIGINAL, _ORGNR)
    assert owner.post(url, data=decision).status_code == 303
    assert supervisor_has_access(_ADDRESS, _ORIGINAL, _ORGNR)
    assert owner.post(url, data=decision).status_code == 303
    with empty_db.connect() as conn:
        assert conn.scalars(select(supervisor_connections_table.c.user_personnummer)).all() == [
            _ORIGINAL
        ]
        assert conn.scalar(select(mail_deliveries_table.c.id)) is None


def _exercise_current_request_decision(engine, company_page, dispatched_mail, source, action):
    client, company_url = company_page
    with engine.begin() as conn:
        person_id = _person(conn, _ORIGINAL)
        request_id = _request(conn, source, _ORIGINAL)
    fields = _post_fields(client.get(company_url), source=source, request_id=str(request_id))
    assert fields.get("request_version")

    response = client.post(company_url, data={**fields, **_CONFIRMED, "action": action})

    assert response.status_code == 303
    assert supervisor_has_access(_ADDRESS, _ORIGINAL, _ORGNR) is (
        source == "person" and action == "approve"
    )
    status = "approved" if action == "approve" else "rejected"
    with engine.connect() as conn:
        event = conn.execute(select(link_history)).one()
        assert (event.source, event.request_id) == (source, request_id)
        if source == "person":
            assert conn.scalar(select(organization_link_requests_table.c.status)) == status
            notice = conn.execute(select(mail_deliveries_table)).one()
            assert (notice.kind, notice.object_id) == (f"organization_link_{status}", request_id)
            assert dispatched_mail == [notice.id]
        else:
            assert conn.scalar(select(supervisor_link_requests_table.c.id)) is None
            assert conn.scalar(select(mail_deliveries_table.c.id)) is None
            assert dispatched_mail == []
    if source == "company" and action == "approve":
        decide_admin_link_for_test(person_id, int(company_url.rsplit("/", 1)[-1]))
        assert supervisor_has_access(_ADDRESS, _ORIGINAL, _ORGNR)


@pytest.mark.parametrize("source", ("person", "company"))
@pytest.mark.parametrize("action", ("approve", "reject"))
def test_current_request_form_records_normal_admin_decision(
    empty_db,
    company_page,
    dispatched_mail,
    source,
    action,
):
    _exercise_current_request_decision(empty_db, company_page, dispatched_mail, source, action)


@pytest.mark.parametrize("source", ("person", "company"))
def test_postgres_request_version_matches_the_locked_decision(
    admin_postgres, dispatched_mail, source
):
    company_page = _create_company_page(admin_postgres)
    _exercise_current_request_decision(
        admin_postgres, company_page, dispatched_mail, source, "approve"
    )


# Copyright (c) Liam Suorsa and Mika Suorsa
