from datetime import timedelta
from secrets import token_urlsafe
from threading import Event, local

import pytest
from sqlalchemy import event, select
from test_organization_link_decision_locking import (
    _company_with_active_login,
    _decision_during_deletion,
)

from admin_test_helpers import (
    activate_private_test_account,
    decide_admin_link_for_test,
    sign_in_private_session,
)
from app import app
from functions import supervisors
from functions.database import (
    admin_audit_log_table,
    application_requests_table,
    companies_table,
    company_users_table,
    organization_link_requests_table,
    pending_supervisors_table,
    pending_users_table,
    supervisor_connections_table,
    supervisor_link_requests_table,
    supervisor_password_resets_table,
    supervisors_table,
    user_pdfs_table,
    users_table,
)
from functions.hashing import hash_password, hash_value, normalize_email
from functions.pdf_storage import store_pdf_blob
from functions.supervisors import get_supervisor_login_details_for_orgnr, supervisor_has_access
from functions.users import complete_legacy_email_reference
from services import admin_work_companies as companies


_ADDRESS = "kontakt@example.test"
_ORGNR = "5569668337"
_PASSWORD = token_urlsafe(24)
_PERSON = "1" * 64
_OTHER_PERSON = "2" * 64


def _seed_company(engine, *, pending=False, address=_ADDRESS):
    reference = hash_value(address)
    with engine.begin() as conn:
        company_id = conn.execute(
            companies_table.insert().values(name="Exempelföretaget", orgnr=_ORGNR)
        ).inserted_primary_key[0]
        conn.execute(
            company_users_table.insert().values(
                company_id=company_id,
                role="foretagskonto",
                name="Testkontakt",
                email=reference,
            )
        )
        if pending:
            conn.execute(
                pending_supervisors_table.insert().values(
                    name="Testkontakt",
                    email=reference,
                    activation_token=token_urlsafe(24),
                )
            )
        else:
            conn.execute(
                supervisors_table.insert().values(
                    name="Testkontakt",
                    email=reference,
                    password=hash_password(_PASSWORD),
                )
            )
        conn.execute(
            application_requests_table.insert().values(
                account_type="foretagskonto",
                name="Testkontakt",
                email=reference,
                orgnr_normalized=_ORGNR,
                company_name="Exempelföretaget",
                invoice_address="Exempelgatan 1",
                invoice_contact="Testkontakt",
                invoice_reference="Prov",
                status="approved",
            )
        )
        for person, email in (
            (_PERSON, "forsta@example.test"),
            (_OTHER_PERSON, "andra@example.test"),
        ):
            conn.execute(
                users_table.insert().values(
                    personnummer=person,
                    email=email,
                    username="Privat testperson",
                    password=token_urlsafe(24),
                )
            )
    return reference


def _complete(reference, address=_ADDRESS):
    return complete_legacy_email_reference("foretagskonto", reference, address)



def _snapshot(engine):
    tables = (
        admin_audit_log_table,
        application_requests_table,
        companies_table,
        company_users_table,
        organization_link_requests_table,
        pending_supervisors_table,
        pending_users_table,
        supervisor_connections_table,
        supervisor_link_requests_table,
        supervisor_password_resets_table,
        supervisors_table,
        user_pdfs_table,
        users_table,
    )
    with engine.connect() as conn:
        return {
            table.name: conn.execute(select(table).order_by(table.c.id)).all() for table in tables
        }


def _assert_unchanged(engine, before):
    after = _snapshot(engine)
    changed = [table for table, rows in before.items() if after[table] != rows]
    assert changed == []


def _company_portal(reference, *, password=_PASSWORD):
    client = app.test_client()
    assert client.get("/foretagskonto/login").status_code == 200
    with client.session_transaction() as session:
        csrf = session["csrf_token"]
    response = client.post(
        "/foretagskonto/login",
        data={
            "orgnr": _ORGNR,
            "password": password,
            "csrf_token": csrf,
        },
    )
    assert response.status_code == 302
    with client.session_transaction() as session:
        assert session["supervisor_email_hash"] == reference
    return client


def _download(client, person, pdf_id):
    return client.get(f"/foretagskonto/standardkonto/{person}/pdf/{pdf_id}")


def _activate_company(token, password):
    client = app.test_client()
    path = f"/foretagskonto/skapa/{token}"
    assert b'name="password"' in client.get(path).data
    activated = client.post(path, data={"password": password, "confirm": password})
    assert activated.location == "/foretagskonto/login"
    assert b'name="password"' not in client.get(path).data


def _skip_unusable_uppercase_hash(monkeypatch, raw_reference):
    lookup = supervisors._email_reference_values

    def lookup_without_unusable_hash(value):
        # Isolera tolkningen av versal hash. Portalens kandidaturval är oförändrat.
        if value == raw_reference:
            raise ValueError("Den äldre medlemsreferensen saknar stöd i portalen.")
        return lookup(value)

    monkeypatch.setattr(supervisors, "_email_reference_values", lookup_without_unusable_hash)


def _private_dashboard(person):
    client = app.test_client()
    sign_in_private_session(client, person)
    response = client.get("/dashboard")
    assert response.status_code == 200
    return response.get_data(as_text=True)


@pytest.mark.parametrize("pending", (False, True), ids=("active", "pending"))
def test_company_completion_keeps_plaintext_only_certificate_access_dormant(empty_db, pending):
    reference = _seed_company(empty_db, pending=pending)
    with empty_db.begin() as conn:
        conn.execute(
            supervisor_connections_table.insert(),
            [
                {"user_personnummer": _PERSON, "supervisor_email": _ADDRESS},
                {"user_personnummer": _OTHER_PERSON, "supervisor_email": reference},
            ],
        )
    dormant_pdf = store_pdf_blob(_PERSON, "Vilande intyg.pdf", b"%PDF-1.4 test")
    visible_pdf = store_pdf_blob(_OTHER_PERSON, "Befintligt intyg.pdf", b"%PDF-1.4 test")
    if pending:
        assert get_supervisor_login_details_for_orgnr(_ORGNR) is None
    else:
        portal = _company_portal(reference)
        assert _download(portal, _PERSON, dormant_pdf).status_code == 404
        assert _download(portal, _OTHER_PERSON, visible_pdf).status_code == 200
    before = _snapshot(empty_db)

    response = _complete(reference)

    assert response == (False, None, "legacy_access_conflict")
    _assert_unchanged(empty_db, before)
    if pending:
        assert get_supervisor_login_details_for_orgnr(_ORGNR) is None
    else:
        portal = _company_portal(reference)
        assert _download(portal, _PERSON, dormant_pdf).status_code == 404
        assert _download(portal, _OTHER_PERSON, visible_pdf).status_code == 200


def test_company_completion_keeps_request_for_pending_company_unapprovable(empty_db):
    reference = _seed_company(empty_db, pending=True)
    with empty_db.begin() as conn:
        request_id = conn.execute(
            supervisor_link_requests_table.insert().values(
                user_personnummer=_PERSON,
                supervisor_email=_ADDRESS,
            )
        ).inserted_primary_key[0]
        conn.execute(
            supervisor_link_requests_table.insert().values(
                user_personnummer=_OTHER_PERSON,
                supervisor_email=reference,
            )
        )
        conn.execute(
            supervisor_connections_table.insert().values(
                user_personnummer=_PERSON,
                supervisor_email=reference,
            )
        )
    approve_url = f'/dashboard/kopplingsforfragan/id/{request_id}/godkann"'
    reject_url = f'/dashboard/kopplingsforfragan/id/{request_id}/avsla"'
    before_dashboard = _private_dashboard(_PERSON)
    assert reject_url in before_dashboard
    assert approve_url not in before_dashboard
    before = _snapshot(empty_db)

    response = _complete(reference)

    assert response == (False, None, "legacy_access_conflict")
    _assert_unchanged(empty_db, before)
    dashboard = _private_dashboard(_PERSON)
    assert reject_url in dashboard
    assert approve_url not in dashboard


def test_company_completion_keeps_request_with_unicode_alias_conflict_unapprovable(empty_db):
    address = "äldrekontakt@example.test"
    raw_alias = "Äldrekontakt@example.test"
    assert normalize_email(raw_alias) == address
    reference = _seed_company(empty_db, address=address)
    with empty_db.begin() as conn:
        conn.execute(
            supervisors_table.insert().values(
                name="Äldre kontakt",
                email=raw_alias,
                password=hash_password("Äldre testlösenord"),
            )
        )
        conn.execute(
            supervisor_link_requests_table.insert().values(
                user_personnummer=_PERSON,
                supervisor_email=raw_alias,
            )
        )
        request_id = conn.execute(
            supervisor_link_requests_table.insert().values(
                user_personnummer=_PERSON,
                supervisor_email=address,
            )
        ).inserted_primary_key[0]
    approve_url = f'/dashboard/kopplingsforfragan/id/{request_id}/godkann"'
    reject_url = f'/dashboard/kopplingsforfragan/id/{request_id}/avsla"'
    dashboard = _private_dashboard(_PERSON)
    rejection_visible = reject_url in dashboard
    approval_visible = approve_url in dashboard
    assert rejection_visible and not approval_visible
    before = _snapshot(empty_db)

    response = _complete(reference, address=address)

    assert response == (False, None, "legacy_access_conflict")
    _assert_unchanged(empty_db, before)
    dashboard = _private_dashboard(_PERSON)
    rejection_visible = reject_url in dashboard
    approval_visible = approve_url in dashboard
    assert rejection_visible and not approval_visible


@pytest.mark.parametrize(
    "has_hash_request", (False, True), ids=("clear-request", "request-aliases")
)
def test_company_completion_preserves_existing_acl_and_approvable_request(
    empty_db, has_hash_request
):
    reference = _seed_company(empty_db)
    with empty_db.begin() as conn:
        conn.execute(
            supervisor_connections_table.insert(),
            [
                {"user_personnummer": _PERSON, "supervisor_email": reference},
                {"user_personnummer": _PERSON, "supervisor_email": _ADDRESS},
            ],
        )
        request_id = conn.execute(
            supervisor_link_requests_table.insert().values(
                user_personnummer=_OTHER_PERSON,
                supervisor_email=_ADDRESS,
            )
        ).inserted_primary_key[0]
        if has_hash_request:
            conn.execute(
                supervisor_link_requests_table.insert().values(
                    user_personnummer=_OTHER_PERSON,
                    supervisor_email=reference,
                )
            )
    pdf_id = store_pdf_blob(_PERSON, "Befintligt intyg.pdf", b"%PDF-1.4 test")
    assert _download(_company_portal(reference), _PERSON, pdf_id).status_code == 200
    approve_url = f'/dashboard/kopplingsforfragan/id/{request_id}/godkann"'
    assert approve_url in _private_dashboard(_OTHER_PERSON)

    response = _complete(reference)

    success, _, reason = response
    assert success and reason is None
    with empty_db.connect() as conn:
        assert conn.scalars(select(supervisor_connections_table.c.supervisor_email)).all() == [
            _ADDRESS
        ]
        requests = supervisor_link_requests_table.c
        assert conn.execute(select(requests.id, requests.supervisor_email)).all() == [
            (request_id, _ADDRESS)
        ]
    assert approve_url in _private_dashboard(_OTHER_PERSON)
    assert _download(_company_portal(_ADDRESS), _PERSON, pdf_id).status_code == 200


@pytest.mark.parametrize("person_pending", (False, True), ids=("active", "pending"))
def test_company_completion_preserves_dormant_hash_link_for_tabbed_membership(
    empty_db, person_pending,
):
    reference = _seed_company(empty_db)
    with empty_db.begin() as conn:
        conn.execute(company_users_table.update().values(email=f"\t{reference}\t"))
        conn.execute(
            supervisor_connections_table.insert().values(
                user_personnummer=_PERSON, supervisor_email=reference,
            )
        )
        if person_pending:
            conn.execute(users_table.delete().where(users_table.c.personnummer == _PERSON))
            conn.execute(
                pending_users_table.insert().values(
                    personnummer=_PERSON, username="Privat testperson", email="forsta@example.test"
                )
            )
    if not person_pending:
        store_pdf_blob(_PERSON, "Vilande intyg.pdf", b"%PDF-1.4 test")
    assert not supervisor_has_access(reference, _PERSON, _ORGNR)
    before = _snapshot(empty_db)

    response = _complete(reference)

    assert response == (False, None, "legacy_access_conflict")
    _assert_unchanged(empty_db, before)
    if person_pending:
        assert activate_private_test_account("Privat testlösenord", _PERSON)
    assert not supervisor_has_access(reference, _PERSON, _ORGNR)
    assert not supervisor_has_access(_ADDRESS, _PERSON, _ORGNR)


def test_company_completion_updates_tabbed_hash_membership_without_links(empty_db):
    reference = _seed_company(empty_db)
    with empty_db.begin() as conn:
        conn.execute(company_users_table.update().values(email=f"\t{reference}\t"))

    response = _complete(reference)

    success, _, reason = response
    assert success and reason is None
    with empty_db.connect() as conn:
        assert conn.scalar(select(company_users_table.c.email)) == _ADDRESS
        assert conn.scalar(select(supervisors_table.c.email)) == _ADDRESS
    portal = get_supervisor_login_details_for_orgnr(_ORGNR)
    assert portal is not None and portal["email_hash"] == _ADDRESS
    assert not supervisor_has_access(_ADDRESS, _PERSON, _ORGNR)


@pytest.mark.parametrize(
    ("tabbed", "uppercase"),
    (
        pytest.param(False, False, id="canonical"),
        pytest.param(True, False, id="tabbed"),
        pytest.param(False, True, id="uppercase"),
        pytest.param(True, True, id="tabbed-uppercase"),
    ),
)
def test_pending_company_completion_preserves_post_activation_access(empty_db, tabbed, uppercase):
    reference = _seed_company(empty_db, pending=True)
    raw_membership = reference.upper() if uppercase else reference
    if tabbed:
        raw_membership = f"\t{raw_membership}\t"
    denied = raw_membership != reference
    links = supervisor_connections_table.c
    with empty_db.begin() as conn:
        if denied:
            conn.execute(company_users_table.update().values(email=raw_membership))
        member = conn.execute(select(company_users_table)).one()
        pending = conn.execute(select(pending_supervisors_table)).one()
        connection_id = conn.execute(
            supervisor_connections_table.insert().values(
                user_personnummer=_PERSON, supervisor_email=reference,
            )
        ).inserted_primary_key[0]
    pdf_id = store_pdf_blob(_PERSON, "Intyg med äldre koppling.pdf", b"%PDF-1.4 test")
    before = _snapshot(empty_db)
    if not uppercase:
        assert not supervisor_has_access(reference, _PERSON, _ORGNR)

    response = _complete(reference)

    expected_email = reference if denied else _ADDRESS
    if denied:
        assert response == (False, None, "legacy_access_conflict")
        _assert_unchanged(empty_db, before)
    else:
        success, _, reason = response
        assert success and reason is None
        with empty_db.connect() as conn:
            current_member = conn.execute(select(company_users_table)).one()
            assert (current_member.id, current_member.created_at, current_member.updated_at) == (
                member.id, member.created_at, member.updated_at,
            )
            assert current_member.email == expected_email
            current_pending = conn.execute(select(pending_supervisors_table)).one()
            assert (current_pending.id, current_pending.activation_token, current_pending.email) == (
                pending.id, pending.activation_token, expected_email,
            )
            assert conn.execute(select(links.id, links.supervisor_email)).one() == (
                connection_id, expected_email,
            )

    _activate_company(pending.activation_token, _PASSWORD)
    with empty_db.connect() as conn:
        assert conn.scalar(select(pending_supervisors_table.c.id)) is None
        assert conn.scalar(select(supervisors_table.c.email)) == expected_email
        assert conn.scalar(select(company_users_table.c.email)) == (
            raw_membership if denied else _ADDRESS
        )
        assert conn.execute(select(links.id, links.supervisor_email)).one() == (
            connection_id, expected_email,
        )

    if not denied:
        assert _download(_company_portal(_ADDRESS), _PERSON, pdf_id).status_code == 200
    elif not uppercase:
        assert not supervisor_has_access(reference, _PERSON, _ORGNR)
        assert not supervisor_has_access(_ADDRESS, _PERSON, _ORGNR)


def test_company_completion_keeps_selected_portal_login(empty_db, monkeypatch):
    selected_reference = _seed_company(empty_db)
    candidate_address = "senarekontakt@example.test"
    candidate_reference = hash_value(candidate_address)
    raw_candidate = candidate_reference.upper()
    with empty_db.begin() as conn:
        selected_member = conn.execute(select(company_users_table)).one()
        conn.execute(
            company_users_table.insert().values(
                company_id=selected_member.company_id, role="foretagskonto",
                name="Senare kontakt", email=raw_candidate,
                updated_at=selected_member.updated_at,
            )
        )
        conn.execute(
            supervisors_table.insert().values(
                name="Senare kontakt", email=candidate_reference,
                password=hash_password("Annat testlösenord"),
            )
        )
        conn.execute(
            supervisor_connections_table.insert().values(
                user_personnummer=_PERSON, supervisor_email=selected_reference,
            )
        )
    pdf_id = store_pdf_blob(_PERSON, "Befintligt intyg.pdf", b"%PDF-1.4 test")
    _skip_unusable_uppercase_hash(monkeypatch, raw_candidate)
    with empty_db.connect() as conn:
        ordered_members = list(
            supervisors.company_portal_memberships(conn, (selected_member.company_id,))
        )
        assert ordered_members[0].email == raw_candidate
        portal_before = supervisors.get_company_portal_logins(
            conn, (selected_member.company_id,)
        )[selected_member.company_id]
    assert portal_before.login_id == selected_member.id
    assert _download(_company_portal(selected_reference), _PERSON, pdf_id).status_code == 200
    before = _snapshot(empty_db)

    response = _complete(candidate_reference, address=candidate_address)

    assert response == (False, None, "legacy_access_conflict")
    _assert_unchanged(empty_db, before)
    with empty_db.connect() as conn:
        portal_after = supervisors.get_company_portal_logins(
            conn, (selected_member.company_id,)
        )[selected_member.company_id]
    assert portal_after == portal_before
    assert _download(_company_portal(selected_reference), _PERSON, pdf_id).status_code == 200


@pytest.mark.parametrize(
    ("higher_priority", "unusable"),
    (
        pytest.param(True, True, id="higher-unusable"),
        pytest.param(False, True, id="lower-unusable"),
        pytest.param(True, False, id="higher-eligible"),
    ),
)
def test_pending_company_completion_preserves_portal_priority(
    empty_db, monkeypatch, higher_priority, unusable,
):
    selected_reference = _seed_company(empty_db)
    candidate_address = "senarekontakt@example.test"
    candidate_reference = hash_value(candidate_address)
    raw_candidate = candidate_reference.upper() if unusable else candidate_reference
    activation_token = token_urlsafe(24)
    candidate_password = "Senare testlösenord"
    denied = higher_priority and unusable
    memberships = company_users_table.c
    pending = pending_supervisors_table.c
    accounts = supervisors_table.c
    links = supervisor_connections_table.c
    with empty_db.begin() as conn:
        selected_member = conn.execute(select(company_users_table)).one()
        company_id = selected_member.company_id
        updated_at = selected_member.updated_at
        if not higher_priority:
            updated_at -= timedelta(days=1)
        candidate_member_id = conn.execute(
            company_users_table.insert().values(
                company_id=company_id, role="foretagskonto", name="Senare kontakt",
                email=raw_candidate, updated_at=updated_at,
            )
        ).inserted_primary_key[0]
        pending_id = conn.execute(
            pending_supervisors_table.insert().values(
                name="Senare kontakt", email=candidate_reference, activation_token=activation_token,
            )
        ).inserted_primary_key[0]
        conn.execute(
            supervisor_connections_table.insert().values(
                user_personnummer=_PERSON, supervisor_email=selected_reference,
            )
        )
    pdf_id = store_pdf_blob(_PERSON, "Befintligt intyg.pdf", b"%PDF-1.4 test")
    if unusable:
        _skip_unusable_uppercase_hash(monkeypatch, raw_candidate)
    with empty_db.connect() as conn:
        ordered_members = list(supervisors.company_portal_memberships(conn, (company_id,)))
        expected_first = candidate_member_id if higher_priority else selected_member.id
        assert ordered_members[0].id == expected_first
        assert conn.scalars(select(links.supervisor_email)).all() == [selected_reference]
        portal_before = supervisors.get_company_portal_logins(conn, (company_id,))[company_id]
    assert portal_before.login_id == selected_member.id
    assert _download(_company_portal(selected_reference), _PERSON, pdf_id).status_code == 200
    before = _snapshot(empty_db)

    response = _complete(candidate_reference, address=candidate_address)

    if denied:
        assert response == (False, None, "legacy_access_conflict")
        _assert_unchanged(empty_db, before)
    else:
        success, _, reason = response
        assert success and reason is None
        with empty_db.connect() as conn:
            assert conn.execute(select(pending.email, pending.activation_token)).one() == (
                candidate_address, activation_token,
            )

    _activate_company(activation_token, candidate_password)

    expected_membership = raw_candidate if denied else candidate_address
    expected_credential = candidate_reference if denied else candidate_address
    with empty_db.connect() as conn:
        assert conn.scalar(select(pending.id).where(pending.id == pending_id)) is None
        assert conn.scalar(select(memberships.email).where(memberships.id == candidate_member_id)) == (
            expected_membership
        )
        assert conn.scalar(select(accounts.email).where(accounts.name == "Senare kontakt")) == (
            expected_credential
        )
        assert conn.scalars(select(links.supervisor_email)).all() == [selected_reference]
        portal_after = supervisors.get_company_portal_logins(conn, (company_id,))[company_id]
    if higher_priority and not unusable:
        assert portal_after.login_id == candidate_member_id
        assert portal_after.email_reference == candidate_address
        portal = _company_portal(candidate_address, password=candidate_password)
        assert _download(portal, _PERSON, pdf_id).status_code == 404
    else:
        assert portal_after == portal_before
        assert _download(_company_portal(selected_reference), _PERSON, pdf_id).status_code == 200


def test_postgres_completion_rechecks_access_after_concurrent_revocation(admin_postgres):
    reference = _seed_company(admin_postgres)
    links = supervisor_connections_table.c
    with admin_postgres.begin() as conn:
        conn.execute(
            supervisor_connections_table.insert(),
            [
                {"user_personnummer": _PERSON, "supervisor_email": reference},
                {"user_personnummer": _PERSON, "supervisor_email": _ADDRESS},
            ],
        )
    assert supervisor_has_access(reference, _PERSON, _ORGNR)

    deletion_in_progress = Event()
    finish_deletion = Event()

    def revoke_readable_reference():
        with admin_postgres.begin() as conn:
            conn.execute(
                supervisor_connections_table.delete().where(
                    links.user_personnummer == _PERSON,
                    links.supervisor_email == reference,
                )
            )
            deletion_in_progress.set()
            assert finish_deletion.wait(timeout=10)

    outcome = _decision_during_deletion(
        admin_postgres,
        revoke_readable_reference,
        lambda: complete_legacy_email_reference("foretagskonto", reference, _ADDRESS),
        deletion_in_progress,
        finish_deletion,
    )

    assert outcome == (False, None, "legacy_access_conflict")
    with admin_postgres.connect() as conn:
        assert conn.scalars(select(links.supervisor_email)).all() == [_ADDRESS]
        assert conn.scalar(select(supervisors_table.c.email)) == reference
        assert conn.scalar(select(company_users_table.c.email)) == reference
    assert not supervisor_has_access(reference, _PERSON, _ORGNR)


@pytest.mark.parametrize("operation", ("move", "remove"))
@pytest.mark.parametrize(
    "completion_first", (True, False), ids=("completion-first", "relation-first")
)
@pytest.mark.parametrize("tabbed_membership", (False, True), ids=("normal-hash", "tabbed-hash"))
def test_postgres_completion_serializes_with_admin_relation_change(
    admin_postgres, operation, completion_first, tabbed_membership,
):
    reference = _seed_company(admin_postgres)
    memberships = company_users_table.c
    links = supervisor_connections_table.c
    with admin_postgres.begin() as conn:
        company_id = conn.scalar(select(memberships.company_id))
        person_id = conn.scalar(select(users_table.c.id).where(users_table.c.personnummer == _PERSON))
        if tabbed_membership:
            conn.execute(
                company_users_table.update()
                .where(memberships.company_id == company_id)
                .values(email=f"\t{reference}\t")
            )
        conn.execute(
            supervisor_connections_table.insert(),
            [
                {"user_personnummer": _PERSON, "supervisor_email": reference},
                {"user_personnummer": _OTHER_PERSON, "supervisor_email": reference},
            ],
        )
        connection_id = conn.scalar(select(links.id).where(links.user_personnummer == _PERSON))

    company = companies.get_company(company_id)
    selected = next(row for row in company["connections"] if row["id"] == connection_id)
    target_address = "mottagare@example.test"
    target_orgnr = "5566778899"
    target = (
        _company_with_active_login(orgnr=target_orgnr, email=target_address)
        if operation == "move" else None
    )
    action = {
        "company_id": company_id,
        "actor": 1,
        "reason": "Prov",
        "operation": operation,
        "connection_id": connection_id,
        "connection_version": selected["version"],
        "target_company_id": target["id"] if target is not None else None,
    }

    first_lock = Event()
    release_first = Event()
    worker = local()
    tables = (companies_table.name, supervisors_table.name, supervisor_connections_table.name)
    observed = {"completion": [], "relation": []}
    first = "completion" if completion_first else "relation"
    pause_at = companies_table.name if completion_first else supervisors_table.name

    def track_account_and_relation_locks(_conn, _cursor, statement, _params, _ctx, _many):
        phase = getattr(worker, "phase", None)
        sql = " ".join(statement.split())
        if phase is None or not sql.startswith("SELECT ") or " FOR UPDATE" not in sql:
            return
        for table in tables:
            if f"FROM {table} " in sql:
                observed[phase].append(table)
                if phase == first and table == pause_at and not first_lock.is_set():
                    first_lock.set()
                    assert release_first.wait(timeout=10)
                return

    def complete_address():
        worker.phase = "completion"
        success, changes, error = complete_legacy_email_reference(
            "foretagskonto", reference, _ADDRESS,
        )
        if tabbed_membership:
            assert (success, changes, error) == (False, None, "legacy_access_conflict")
        else:
            assert success and error is None
            assert changes["company_users"] == changes["supervisors"] == 1

    stale_after_completion = completion_first and not tabbed_membership

    def change_relation():
        worker.phase = "relation"
        if stale_after_completion:
            with pytest.raises(companies.CompanyError, match="Uppgiften har ändrats") as error:
                companies.change_connection(**action)
            assert error.value.status == 409
        else:
            companies.change_connection(**action)

    event.listen(admin_postgres, "after_cursor_execute", track_account_and_relation_locks)
    try:
        ordered = (
            (complete_address, change_relation)
            if completion_first else (change_relation, complete_address)
        )
        _decision_during_deletion(admin_postgres, *ordered, first_lock, release_first)
    finally:
        event.remove(admin_postgres, "after_cursor_execute", track_account_and_relation_locks)

    company_table, account_table, relation_table = tables
    for order in observed.values():
        assert order.index(company_table) < order.index(account_table) < order.index(relation_table)

    source_email = reference if tabbed_membership else _ADDRESS
    stored_membership = f"\t{reference}\t" if tabbed_membership else source_email
    expected_address = source_email if operation == "move" else None
    if stale_after_completion:
        expected_address = source_email
    with admin_postgres.connect() as conn:
        assert conn.scalar(
            select(memberships.email).where(memberships.company_id == company_id)
        ) == stored_membership
        source_accounts = conn.scalars(
            select(supervisors_table.c.email).where(supervisors_table.c.email.in_((reference, _ADDRESS)))
        ).all()
        assert source_accounts == [source_email]
        assert conn.scalar(
            select(application_requests_table.c.email)
            .where(application_requests_table.c.orgnr_normalized == _ORGNR)
        ) == source_email
        assert conn.scalar(
            select(links.supervisor_email).where(links.user_personnummer == _OTHER_PERSON)
        ) == source_email
        assert conn.scalars(
            select(links.supervisor_email).where(links.user_personnummer == _PERSON)
        ).all() == ([expected_address] if expected_address else [])

    if stale_after_completion:
        assert supervisor_has_access(source_email, _PERSON, _ORGNR)
        current = companies.get_company(company_id)
        fresh = next(row for row in current["connections"] if row["id"] == connection_id)
        assert fresh["version"] != selected["version"]
        companies.change_connection(**dict(action, connection_version=fresh["version"]))
    elif operation == "remove":
        with pytest.raises(companies.CompanyError, match="Kopplingen har ändrats") as error:
            companies.change_connection(**action)
        assert error.value.status == 409
    elif not tabbed_membership:
        # E-postkompletteringen ändrade källan medan personen hade ett väntande förslag.
        with pytest.raises(companies.CompanyError, match="inaktuellt"):
            decide_admin_link_for_test(person_id, target["id"])
        proposal, = companies.get_company(target["id"])["link_proposals"]
        companies.withdraw_link_proposal(target["id"], proposal["id"], actor=1)
        current = companies.get_company(company_id)
        fresh = next(row for row in current["connections"] if row["id"] == connection_id)
        companies.change_connection(**dict(action, connection_version=fresh["version"]))

    if target is not None:
        assert not supervisor_has_access(target_address, _PERSON, target_orgnr)
        decide_admin_link_for_test(person_id, target["id"])

    assert not supervisor_has_access(source_email, _PERSON, _ORGNR)
    assert supervisor_has_access(source_email, _OTHER_PERSON, _ORGNR) == (not tabbed_membership)
    if target is not None:
        assert supervisor_has_access(target_address, _PERSON, target_orgnr)


# Copyright (c) Liam Suorsa and Mika Suorsa
