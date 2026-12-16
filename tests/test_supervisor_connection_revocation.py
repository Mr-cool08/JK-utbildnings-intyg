from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from secrets import token_urlsafe
from threading import Event
from unittest.mock import Mock

import pytest
from sqlalchemy import select, update

from app import app
from functions.database import (
    companies_table,
    company_users_table,
    organization_link_requests_table,
    pending_users_table,
    user_pdfs_table,
    users_table,
)
from functions.database import supervisor_connections_table as connections
from functions.database import supervisors_table
from functions.emails import service as email_service
from functions.hashing import email_lookup_values, hash_password
from functions.pdf_storage import store_pdf_blob
from functions.private_account_lock import lock_private_account_writes
from functions.supervisors import (
    get_supervisor_credential,
    supervisor_remove_connection,
    user_remove_supervisor_connection_by_id,
)
from test_e2e_flows import _dashboard_form
from test_organization_link_decision_locking import (
    ORGNR,
    _POSTGRES_LOCK_HOLD_SECONDS,
    _POSTGRES_WAIT_SECONDS,
    _company_with_active_login,
    _decision_during_deletion,
)
from test_supervisor_features import _supervisor_client, _user_client

PERSON = "1" * 64
OTHER_PERSON = "2" * 64
ADDRESS = "kontakt@example.test"
UNRELATED_ADDRESS = "annat-foretag@example.test"
SECOND_ORGNR = "5566778899"
CERTIFICATE = "provintyg-portal.pdf"
CSRF_TOKEN = "test-token"


def _insert_link(conn, personnummer, reference):
    result = conn.execute(
        connections.insert().values(user_personnummer=personnummer, supervisor_email=reference)
    )
    return result.inserted_primary_key[0]


def _legacy_supervisor_client(engine):
    _company_with_active_login()
    plain, hashed = email_lookup_values(ADDRESS)
    with engine.begin() as conn:
        conn.execute(
            update(supervisors_table).where(supervisors_table.c.email == plain).values(email=hashed)
        )
    return _supervisor_client(hashed, "Testkontakt", ORGNR), plain, hashed


def _insert_membership(conn, orgnr, name, reference):
    company = conn.execute(companies_table.insert().values(orgnr=orgnr, name=name))
    conn.execute(
        company_users_table.insert().values(
            company_id=company.inserted_primary_key[0],
            role="foretagskonto",
            name=name,
            email=reference,
        )
    )


def _certificate_visibility(client, pdf_id, expected):
    dashboard = client.get("/foretagskonto")
    assert dashboard.status_code == 200
    assert (CERTIFICATE in dashboard.get_data(as_text=True)) is expected
    download = client.get(f"/foretagskonto/standardkonto/{PERSON}/pdf/{pdf_id}")
    assert download.status_code == (200 if expected else 404)


def _insert_private_identity(conn, state):
    person = {"personnummer": PERSON, "username": "Testperson", "email": "person@example.test"}
    if state in {"active", "conflict"}:
        conn.execute(
            users_table.insert().values(**person, password=hash_password("Testlösenord 1"))
        )
    if state in {"pending", "conflict"}:
        conn.execute(pending_users_table.insert().values(**person))


@pytest.mark.parametrize("legacy_id", (False, True), ids=("plaintext", "legacy-hash"))
def test_private_portal_revokes_all_aliases_for_its_owned_relation(empty_db, legacy_id):
    _company_with_active_login()
    plain, hashed = email_lookup_values(ADDRESS)
    with empty_db.begin() as conn:
        _insert_private_identity(conn, "active")
        plain_id = _insert_link(conn, PERSON, plain)
        hashed_id = _insert_link(conn, PERSON, hashed)
        _insert_link(conn, PERSON, ADDRESS.upper())
        unrelated_id = _insert_link(conn, PERSON, UNRELATED_ADDRESS)
        other_person_id = _insert_link(conn, OTHER_PERSON, hashed)

    client = _user_client(PERSON, "Testperson")
    selected_id = hashed_id if legacy_id else plain_id
    path = f"/dashboard/kopplingar/id/{selected_id}/ta-bort"
    response = client.post(path, data=_dashboard_form(client, path))

    assert response.status_code == 302
    assert response.headers["Location"].endswith("/dashboard")
    with empty_db.connect() as conn:
        assert set(conn.scalars(select(connections.c.id))) == {unrelated_id, other_person_id}


def test_private_portal_revoke_keeps_all_links_for_unowned_or_unknown_id(empty_db):
    plain, hashed = email_lookup_values(ADDRESS)
    with empty_db.begin() as conn:
        plain_id = _insert_link(conn, PERSON, plain)
        hashed_id = _insert_link(conn, PERSON, hashed)
        other_person_id = _insert_link(conn, OTHER_PERSON, plain)

    assert not user_remove_supervisor_connection_by_id(PERSON, other_person_id)
    assert not user_remove_supervisor_connection_by_id(PERSON, other_person_id + 100)
    with empty_db.connect() as conn:
        assert set(conn.scalars(select(connections.c.id))) == {plain_id, hashed_id, other_person_id}


def test_legacy_private_route_revokes_all_aliases_for_its_owned_relation(empty_db):
    _company_with_active_login()
    plain, hashed = email_lookup_values(ADDRESS)
    with empty_db.begin() as conn:
        _insert_private_identity(conn, "active")
        _insert_link(conn, PERSON, plain)
        _insert_link(conn, PERSON, hashed)
        other_person_id = _insert_link(conn, OTHER_PERSON, hashed)

    client = _user_client(PERSON, "Testperson")
    response = client.post(f"/dashboard/kopplingar/{hashed}/ta-bort")

    assert response.status_code == 302
    assert response.headers["Location"].endswith("/dashboard")
    with empty_db.connect() as conn:
        assert set(conn.scalars(select(connections.c.id))) == {other_person_id}


def test_supervisor_route_revokes_all_aliases_of_existing_portal_access(empty_db):
    client, plain, hashed = _legacy_supervisor_client(empty_db)
    with empty_db.begin() as conn:
        _insert_link(conn, PERSON, plain)
        _insert_link(conn, PERSON, hashed)
        other_person_id = _insert_link(conn, OTHER_PERSON, hashed)
        unrelated_id = _insert_link(conn, PERSON, UNRELATED_ADDRESS)

    response = client.post(f"/foretagskonto/kopplingar/{PERSON}/ta-bort")

    assert response.status_code == 302
    with empty_db.connect() as conn:
        assert set(conn.scalars(select(connections.c.id))) == {other_person_id, unrelated_id}


def test_supervisor_route_does_not_remove_an_alias_outside_its_portal_access(empty_db):
    client, plain, _ = _legacy_supervisor_client(empty_db)
    with empty_db.begin() as conn:
        plain_id = _insert_link(conn, PERSON, plain)

    response = client.post(f"/foretagskonto/kopplingar/{PERSON}/ta-bort")

    assert response.status_code == 302
    with client.session_transaction() as session:
        assert ("error", "Kopplingen kunde inte tas bort.") in session["_flashes"]
    with empty_db.connect() as conn:
        assert set(conn.scalars(select(connections.c.id))) == {plain_id}


@pytest.mark.parametrize("revoke_plain", (True, False), ids=("plaintext", "legacy-hash"))
def test_company_portals_with_separate_credentials_revoke_only_their_own_access(
    empty_db,
    revoke_plain,
):
    plain, hashed = email_lookup_values(ADDRESS)
    with empty_db.begin() as conn:
        _insert_membership(conn, ORGNR.replace("-", ""), "Klartext AB", plain)
        _insert_membership(conn, SECOND_ORGNR, "Hashbolaget AB", hashed)
        conn.execute(
            supervisors_table.insert(),
            [
                {
                    "email": plain,
                    "name": "Klartext AB",
                    "password": hash_password("Test lösenord 1"),
                },
                {
                    "email": hashed,
                    "name": "Hashbolaget AB",
                    "password": hash_password("Test lösenord 2"),
                },
            ],
        )
        _insert_private_identity(conn, "active")
        _insert_link(conn, PERSON, plain)
        _insert_link(conn, PERSON, hashed)
    pdf_id = store_pdf_blob(PERSON, CERTIFICATE, b"%PDF-1.4 test")
    plain_client = _supervisor_client(plain, "Klartext AB", ORGNR, csrf_token=CSRF_TOKEN)
    hash_client = _supervisor_client(hashed, "Hashbolaget AB", SECOND_ORGNR, csrf_token=CSRF_TOKEN)
    _certificate_visibility(plain_client, pdf_id, True)
    _certificate_visibility(hash_client, pdf_id, True)

    actor, other = (plain_client, hash_client) if revoke_plain else (hash_client, plain_client)
    response = actor.post(
        f"/foretagskonto/kopplingar/{PERSON}/ta-bort",
        data={"csrf_token": CSRF_TOKEN},
    )

    assert response.status_code == 302
    with empty_db.connect() as conn:
        assert conn.scalars(select(connections.c.supervisor_email)).all() == [
            hashed if revoke_plain else plain
        ]
    _certificate_visibility(actor, pdf_id, False)
    _certificate_visibility(other, pdf_id, True)
    share = actor.post(
        f"/foretagskonto/dela/{PERSON}",
        json={
            "pdf_ids": [pdf_id],
            "recipient_email": "person@example.test",
            "csrf_token": CSRF_TOKEN,
        },
    )
    assert share.status_code == 404


def test_company_portal_denies_shared_credential_across_two_memberships(empty_db):
    plain, hashed = email_lookup_values(ADDRESS)
    with empty_db.begin() as conn:
        _insert_membership(conn, ORGNR.replace("-", ""), "Klartext AB", plain)
        conn.execute(
            supervisors_table.insert().values(
                email=hashed,
                name="Testkontakt",
                password=hash_password("Testlösenord 1"),
            )
        )
        _insert_private_identity(conn, "active")
        link_id = _insert_link(conn, PERSON, hashed)
    current_session = _supervisor_client(hashed, "Testkontakt", ORGNR)
    assert current_session.get("/foretagskonto").status_code == 200

    with empty_db.begin() as conn:
        _insert_membership(conn, SECOND_ORGNR, "Hashbolaget AB", hashed)
        conn.execute(organization_link_requests_table.insert().values(
            orgnr_normalized=SECOND_ORGNR,
            user_personnummer=PERSON,
            user_name="Skyddat testärende",
            user_email="arendets.kontakt@example.test",
        ))

    for orgnr in (ORGNR, SECOND_ORGNR):
        client = app.test_client()
        assert client.get("/foretagskonto/login").status_code == 200
        with client.session_transaction() as state:
            csrf = state["csrf_token"]
        response = client.post("/foretagskonto/login", data={
            "orgnr": orgnr, "password": "Testlösenord 1", "csrf_token": csrf,
        })
        assert response.status_code == 200
        assert "Ogiltiga inloggningsuppgifter" in response.get_data(as_text=True)
        assert client.get("/foretagskonto").location == "/foretagskonto/login"

    dashboard = current_session.get("/foretagskonto")
    assert dashboard.location == "/foretagskonto/login"
    assert "Skyddat testärende" not in dashboard.get_data(as_text=True)
    response = current_session.post(f"/foretagskonto/kopplingar/{PERSON}/ta-bort")
    assert response.status_code == 403
    with empty_db.connect() as conn:
        assert conn.scalars(select(connections.c.id)).all() == [link_id]


@pytest.mark.parametrize("state", ("missing", "pending", "conflict"))
def test_portal_certificate_reads_require_a_single_active_private_identity(empty_db, state):
    _, _, hashed = _legacy_supervisor_client(empty_db)
    with empty_db.begin() as conn:
        _insert_private_identity(conn, state)
        _insert_link(conn, PERSON, hashed)
    pdf_id = store_pdf_blob(PERSON, CERTIFICATE, b"%PDF-1.4 test")
    client = _supervisor_client(hashed, "Testkontakt", ORGNR, csrf_token=CSRF_TOKEN)

    _certificate_visibility(client, pdf_id, False)
    share = client.post(
        f"/foretagskonto/dela/{PERSON}",
        json={
            "pdf_ids": [pdf_id],
            "recipient_email": "person@example.test",
            "csrf_token": CSRF_TOKEN,
        },
    )
    assert share.status_code == 404


def test_portal_dashboard_omits_a_registered_invalid_private_identity(empty_db):
    _, _, hashed = _legacy_supervisor_client(empty_db)
    identity = "ogiltig-aldre-privatreferens"
    name = "Privatperson med ogiltig referens"
    with empty_db.begin() as conn:
        conn.execute(users_table.insert().values(
            username=name, email="ovrig@example.test", personnummer=identity,
            password=token_urlsafe(24),
        ))
        _insert_link(conn, identity, hashed)

    client = _supervisor_client(hashed, "Testkontakt", ORGNR, csrf_token=CSRF_TOKEN)
    dashboard = client.get("/foretagskonto")
    assert dashboard.status_code == 200
    assert name not in dashboard.get_data(as_text=True)
    with empty_db.connect() as conn:
        assert conn.scalar(select(connections.c.user_personnummer)) == identity


def test_supervisor_revocation_refuses_changed_credentials(empty_db):
    _, plain, hashed = _legacy_supervisor_client(empty_db)
    credential = get_supervisor_credential(hashed)
    assert credential is not None
    with empty_db.begin() as conn:
        plain_id = _insert_link(conn, PERSON, plain)
        hashed_id = _insert_link(conn, PERSON, hashed)
        conn.execute(
            update(supervisors_table)
            .where(supervisors_table.c.id == credential.id)
            .values(password=hash_password("Ändrat tillfälligt testlösenord 2"))
        )

    assert not supervisor_remove_connection(
        hashed,
        PERSON,
        supervisor_id=credential.id,
        supervisor_password_hash=credential.password_hash,
    )
    with empty_db.connect() as conn:
        assert set(conn.scalars(select(connections.c.id))) == {plain_id, hashed_id}


@pytest.fixture
def share_smtp(monkeypatch):
    smtp = Mock(spec=email_service.SMTP)
    smtp.send_message.return_value = {}
    monkeypatch.setattr(email_service, "open_smtp_connection", lambda *_args: nullcontext(smtp))
    monkeypatch.setenv("smtp_server", "smtp.example.test")
    monkeypatch.setenv("smtp_user", "avsandare@example.test")
    monkeypatch.setenv("smtp_password", token_urlsafe(24))
    monkeypatch.setenv("DISABLE_EMAILS", "false")
    return smtp


def _company_share(engine):
    _company_with_active_login()
    with engine.begin() as conn:
        _insert_private_identity(conn, "active")
        _insert_link(conn, PERSON, ADDRESS)
        conn.execute(users_table.insert().values(
            personnummer=OTHER_PERSON, username="Andra testpersonen",
            email="andra@example.test", password=hash_password(token_urlsafe(24)),
        ))
        other_link = _insert_link(conn, OTHER_PERSON, ADDRESS)
    client = _supervisor_client(ADDRESS, "Testkontakt", ORGNR, csrf_token=CSRF_TOKEN)
    items = [
        {"person_hash": person, "pdf_id": store_pdf_blob(person, CERTIFICATE, b"%PDF-1.4 test")}
        for person in (PERSON, OTHER_PERSON)
    ]

    def share():
        return client.post("/foretagskonto/dela", json={
            "items": items, "recipient_email": "mottagare@example.test", "csrf_token": CSRF_TOKEN,
        })

    return share, other_link


@pytest.mark.parametrize("change", ["revoked", "password", "certificate"])
def test_postgres_share_rechecks_all_owners_after_smtp_login(admin_postgres, share_smtp, change):
    share, other_link = _company_share(admin_postgres)

    def change_access():
        if change == "revoked":
            assert user_remove_supervisor_connection_by_id(OTHER_PERSON, other_link)
            return
        if change == "password":
            statement = (
                update(supervisors_table)
                .where(supervisors_table.c.email == ADDRESS)
                .values(password=hash_password(token_urlsafe(24)))
            )
        else:
            statement = user_pdfs_table.delete().where(
                user_pdfs_table.c.personnummer == OTHER_PERSON,
            )
        with admin_postgres.begin() as conn:
            assert conn.execute(statement).rowcount == 1

    with ThreadPoolExecutor(max_workers=1) as pool:
        def change_during_login(*_args):
            pool.submit(change_access).result(timeout=_POSTGRES_WAIT_SECONDS)

        share_smtp.login.side_effect = change_during_login
        response = share()

    share_smtp.login.assert_called_once()
    share_smtp.send_message.assert_not_called()
    assert response.status_code == 404
    if change == "revoked":
        with admin_postgres.connect() as conn:
            assert conn.scalars(select(connections.c.user_personnummer)).all() == [PERSON]


def test_postgres_share_serializes_private_revocation_with_smtp_handoff(admin_postgres, share_smtp):
    share, other_link = _company_share(admin_postgres)
    sending = Event()
    finish = Event()

    def handoff(message, **_kwargs):
        assert len(list(message.iter_attachments())) == 2
        sending.set()
        assert finish.wait(timeout=_POSTGRES_LOCK_HOLD_SECONDS)
        return {}

    def send():
        assert share().status_code == 200

    share_smtp.send_message.side_effect = handoff
    # Kontrollera i PostgreSQL att återkallelsen väntar tills SMTP har svarat.
    assert _decision_during_deletion(
        admin_postgres, send,
        lambda: user_remove_supervisor_connection_by_id(OTHER_PERSON, other_link),
        sending, finish,
    )
    assert share().status_code == 404
    share_smtp.send_message.assert_called_once()


def test_postgres_private_revocation_uses_same_lock_as_other_writes_for_person(admin_postgres):
    _company_with_active_login()
    plain, hashed = email_lookup_values(ADDRESS)
    with admin_postgres.begin() as conn:
        plain_id = _insert_link(conn, PERSON, plain)

    writer_locked = Event()
    finish_writer = Event()

    def write_matching_alias():
        with admin_postgres.begin() as conn:
            lock_private_account_writes(conn, PERSON)
            writer_locked.set()
            assert finish_writer.wait(timeout=10)
            _insert_link(conn, PERSON, hashed)

    assert _decision_during_deletion(
        admin_postgres,
        write_matching_alias,
        lambda: user_remove_supervisor_connection_by_id(PERSON, plain_id),
        writer_locked,
        finish_writer,
        lock_type="advisory",
    )
    with admin_postgres.connect() as conn:
        assert conn.scalar(select(connections.c.id)) is None


# Copyright (c) Liam Suorsa and Mika Suorsa
