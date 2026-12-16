from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from secrets import token_urlsafe
from threading import Barrier

import pytest
from sqlalchemy import Column, Integer, MetaData, String, Table, func, insert, select, update

from functions.applications import ApplicationAlreadyDecided, create_application_request
from functions.database import (
    application_requests_table,
    companies_table,
    company_users_table,
    pending_supervisors_table,
    supervisor_connections_table,
    supervisor_link_requests_table,
    supervisor_password_resets_table,
    supervisors_table,
    users_table,
)
from functions.hashing import hash_value
from functions.outbound_mail import mail_deliveries_table, queue_application_mail
from services import admin_work_applications as applications


_REVIEWER = {"actor_id": 41, "actor_name": "Testhandläggare"}


def _create_application(email="foretag@example.com", orgnr="556677-8899"):
    return create_application_request(
        account_type="foretagskonto",
        name="Kontaktperson",
        email=email,
        orgnr=orgnr,
        company_name="Testbolag %",
        comment=None,
        invoice_address="Testgatan 1",
        invoice_contact="Ekonomiansvarig",
        invoice_reference="Referens",
    )


@pytest.fixture
def audit_calls(monkeypatch):
    calls = []

    def _record(admin, action, details, **context):
        assert context["conn"].in_transaction()
        calls.append((admin, action, details, context))

    monkeypatch.setattr(applications, "log_admin_action", _record)
    return calls


def test_approval_is_separate_from_delivery_and_has_current_contact(empty_db, audit_calls):
    application_id = _create_application()
    queued = []

    def _queue(conn, kind, object_id):
        assert conn.in_transaction()
        queued.append((kind, object_id))
        return "mail-job-id"

    result = applications.decide_application(
        application_id, "approved", "Granskad", queue_mail=_queue, **_REVIEWER
    )
    assert result == {"status": "approved", "mail_id": "mail-job-id"}
    assert queued == [("company_activation", application_id)]

    with pytest.raises(ApplicationAlreadyDecided):
        applications.decide_application(
            application_id, "rejected", "Ett annat beslut", queue_mail=_queue, **_REVIEWER
        )
    assert len(queued) == len(audit_calls) == 1
    assert audit_calls[0][0] == _REVIEWER["actor_name"]
    assert audit_calls[0][3]["actor_account_id"] == _REVIEWER["actor_id"]
    assert audit_calls[0][3]["object_id"] == application_id
    assert "Granskad" not in audit_calls[0][2]

    record = applications.get_application(application_id)
    assert record["status"] == "approved"
    assert record["activation_status"] == "pending"
    assert record["decision_reason"] == "Granskad"
    assert record["reviewed_by"] == _REVIEWER["actor_name"]
    assert record["reviewed_at"] is not None
    assert record["company_id"] is not None
    assert "personnummer_hash" not in record

    with empty_db.begin() as conn:
        conn.execute(
            update(company_users_table)
            .where(company_users_table.c.id == record["company_user_id"])
            .values(email="ny@example.com")
        )
        conn.execute(
            update(pending_supervisors_table)
            .where(pending_supervisors_table.c.email == "foretag@example.com")
            .values(email="ny@example.com")
        )
    updated = applications.get_application(application_id)
    assert updated["account_email"] == "ny@example.com"
    assert updated["email"] == "foretag@example.com"
    assert updated["company_user_id"] == record["company_user_id"]


def test_failure_to_queue_rolls_back_approval_and_company(empty_db, audit_calls):
    application_id = _create_application()

    def _queue(conn, kind, object_id):
        assert conn.scalar(select(application_requests_table.c.status)) == "approved"
        raise RuntimeError("Testkö otillgänglig")

    with pytest.raises(RuntimeError, match="Testkö otillgänglig"):
        applications.decide_application(
            application_id, "approved", "", queue_mail=_queue, **_REVIEWER
        )

    assert not audit_calls
    assert applications.get_application(application_id)["status"] == "pending"
    with empty_db.connect() as conn:
        for table in (companies_table, company_users_table, pending_supervisors_table):
            assert conn.scalar(select(func.count()).select_from(table)) == 0


@pytest.mark.parametrize("conflict", ["owned", "ambiguous", "unicode-owner", "unicode-credential"])
def test_approval_requires_an_unassigned_unambiguous_login(empty_db, audit_calls, conflict):
    address = "mål@example.test" if conflict.startswith("unicode") else "kontakt@example.test"
    legacy_email = f"\t {address.upper()} \u00a0"
    application_id = _create_application(email=address)
    with empty_db.begin() as conn:
        conn.execute(insert(pending_supervisors_table).values(
            email=legacy_email if conflict == "unicode-credential" else address,
            name="Kontaktperson",
        ))
        if conflict in {"owned", "unicode-owner"}:
            other_company = conn.execute(
                insert(companies_table).values(orgnr="5560160680", name="Annat företag")
            ).inserted_primary_key[0]
            conn.execute(insert(company_users_table).values(
                company_id=other_company, role="foretagskonto",
                name="Kontaktperson",
                email=legacy_email if conflict == "unicode-owner" else f" {address.upper()} ",
            ))
        elif conflict == "ambiguous":
            conn.execute(insert(supervisors_table).values(
                email=address, name="Kontaktperson", password=token_urlsafe(24),
            ))

    message = "redan registrerad" if conflict in {"owned", "unicode-owner"} else "behöver utredas"
    with pytest.raises(ValueError, match=message):
        applications.decide_application(application_id, "approved", "", **_REVIEWER)

    assert not audit_calls
    with empty_db.connect() as conn:
        assert conn.scalar(select(application_requests_table.c.status)) == "pending"
        assert conn.scalar(select(company_users_table.c.id).where(
            company_users_table.c.created_via_application_id == application_id,
        )) is None
        assert conn.scalar(select(companies_table.c.id).where(
            companies_table.c.orgnr == "5566778899",
        )) is None


@pytest.fixture(params=["empty_db", "admin_postgres"], ids=["sqlite", "postgres"])
def approval_dependency_db(request):
    return request.getfixturevalue(request.param)


def _queue_company_decision(conn, kind, application_id):
    return queue_application_mail(
        conn, application_id, activated_account_needed=kind == "company_activation",
    )


@pytest.mark.parametrize(
    ("dependency_table", "credential_format", "hashed_reference"),
    [
        pytest.param(supervisor_connections_table, "plaintext", False, id="plaintext-connection"),
        pytest.param(supervisor_connections_table, "plaintext", True, id="hash-connection"),
        pytest.param(supervisor_link_requests_table, "hash", False, id="pending-link-request"),
        pytest.param(supervisor_password_resets_table, "plaintext", False, id="current-reset"),
        pytest.param(supervisor_connections_table, "missing", False, id="orphaned-plaintext"),
        pytest.param(supervisor_connections_table, "missing", True, id="orphaned-hash"),
        pytest.param(supervisor_link_requests_table, "missing", False, id="orphaned-request"),
    ],
)
def test_approval_preserves_existing_login_dependencies(
    approval_dependency_db, audit_calls, dependency_table, credential_format, hashed_reference,
):
    address = "fristaende@example.test"
    alias = hash_value(address)
    stored_reference = alias if hashed_reference else address
    now = datetime.now(timezone.utc)
    application_id = _create_application(email=address)
    with approval_dependency_db.begin() as conn:
        if credential_format != "missing":
            credential_email = alias if credential_format == "hash" else address
            conn.execute(insert(supervisors_table).values(
                email=credential_email, name="Fristående inloggning",
                password=token_urlsafe(24), created_at=now - timedelta(minutes=10),
            ))
        if dependency_table is supervisor_password_resets_table:
            dependency = {
                "email": stored_reference,
                "token_hash": hash_value(token_urlsafe(24)),
                "created_at": now - timedelta(minutes=1),
            }
        else:
            personnummer = hash_value("9001011234")
            conn.execute(insert(users_table).values(
                email="person@example.test", username="Testperson",
                personnummer=personnummer, password=token_urlsafe(24),
            ))
            dependency = {
                "supervisor_email": stored_reference,
                "user_personnummer": personnummer,
            }
        conn.execute(insert(dependency_table).values(**dependency))
        credential_before = conn.execute(select(supervisors_table)).one_or_none()
        dependency_before = conn.execute(select(dependency_table)).one()
        application_before = conn.execute(select(application_requests_table)).one()

    with pytest.raises(ValueError, match="äldre kopplingar"):
        applications.decide_application(
            application_id, "approved", "", queue_mail=_queue_company_decision, **_REVIEWER
        )

    assert not audit_calls
    with approval_dependency_db.connect() as conn:
        assert conn.execute(select(application_requests_table)).one() == application_before
        assert conn.execute(select(supervisors_table)).one_or_none() == credential_before
        assert conn.execute(select(dependency_table)).one() == dependency_before
        for table in (
            companies_table, company_users_table, mail_deliveries_table, pending_supervisors_table,
        ):
            assert conn.execute(select(table)).first() is None


def test_approval_preserves_orphaned_unicode_reference(empty_db, audit_calls):
    address = "mål@example.test"
    application_id = _create_application(email=address)
    links = supervisor_connections_table
    stored_reference = "\t MÅL@EXAMPLE.TEST \u00a0"
    with empty_db.begin() as conn:
        conn.execute(insert(links).values(
            supervisor_email=stored_reference, user_personnummer=hash_value("9001011234"),
        ))

    with pytest.raises(ValueError, match="äldre kopplingar"):
        applications.decide_application(
            application_id, "approved", "", queue_mail=_queue_company_decision, **_REVIEWER
        )

    assert not audit_calls
    with empty_db.connect() as conn:
        assert conn.scalar(select(application_requests_table.c.status)) == "pending"
        assert conn.scalar(select(links.c.supervisor_email)) == stored_reference
        for table in (
            companies_table, company_users_table, pending_supervisors_table, mail_deliveries_table,
        ):
            assert conn.execute(select(table)).first() is None


@pytest.mark.parametrize(
    ("reuse_login", "reset_state"),
    [
        pytest.param(True, None, id="reuse-clean"),
        pytest.param(True, "used", id="reuse-used-reset"),
        pytest.param(False, None, id="provision-fresh"),
        pytest.param(False, "historical", id="provision-historical-reset"),
    ],
)
def test_approval_provisions_or_reuses_login_without_blocking_dependencies(
    approval_dependency_db, audit_calls, reuse_login, reset_state,
):
    address = "fristaende@example.test"
    now = datetime.now(timezone.utc)
    application_id = _create_application(email=address)
    with approval_dependency_db.begin() as conn:
        if reuse_login:
            conn.execute(insert(supervisors_table).values(
                email=address, name="Fristående inloggning", password=token_urlsafe(24),
                created_at=now - timedelta(minutes=10),
            ))
        if reset_state is not None:
            conn.execute(insert(supervisor_password_resets_table).values(
                email=address, token_hash=hash_value(token_urlsafe(24)),
                created_at=now - timedelta(minutes=2),
                used_at=now - timedelta(minutes=1) if reset_state == "used" else None,
            ))
        credential_before = conn.execute(select(supervisors_table)).one_or_none()
        reset_before = conn.execute(select(supervisor_password_resets_table)).one_or_none()

    result = applications.decide_application(
        application_id, "approved", "", queue_mail=_queue_company_decision, **_REVIEWER
    )

    assert result["status"] == "approved"
    assert len(audit_calls) == 1
    with approval_dependency_db.connect() as conn:
        assert conn.execute(select(supervisors_table)).one_or_none() == credential_before
        pending = conn.execute(select(pending_supervisors_table)).one_or_none()
        assert conn.execute(select(supervisor_password_resets_table)).one_or_none() == reset_before
        if reuse_login:
            assert pending is None
            expected_account_id = credential_before.id
            expected_mail_kind = "application_company_reset"
        else:
            assert pending is not None
            assert pending.email == address
            if reset_state == "historical":
                assert reset_before.created_at < pending.created_at
            expected_account_id = pending.id
            expected_mail_kind = "application_company_activation"
        membership = conn.execute(select(company_users_table)).one()
        assert membership.email == address
        assert membership.created_via_application_id == application_id
        message = conn.execute(select(mail_deliveries_table)).one()
        assert message.account_id == expected_account_id
        assert (message.id, message.kind, message.state) == (
            result["mail_id"], expected_mail_kind, "queued",
        )


def test_ambiguous_company_activation_link_does_not_identify_an_account(empty_db):
    from functions.supervisors import get_pending_supervisor_by_activation_token

    activation_proof = "gemensamt-bevis-i-isolerat-test"
    with empty_db.begin() as conn:
        conn.execute(insert(pending_supervisors_table), [
            {"email": "forsta@example.test", "name": "Första", "activation_token": activation_proof},
            {"email": "andra@example.test", "name": "Andra", "activation_token": activation_proof},
        ])
    assert get_pending_supervisor_by_activation_token(activation_proof) is None


def test_approval_preserves_existing_organization_details(empty_db, audit_calls):
    with empty_db.begin() as conn:
        company_id = conn.execute(
            insert(companies_table).values(
                orgnr="5566778899",
                name="Registrerat företagsnamn",
                invoice_reference="Befintlig referens",
            )
        ).inserted_primary_key[0]
    application_id = _create_application()
    assert applications.get_application(application_id)["warnings"] == [
        "Organisationen finns i registret. Granska de sparade organisationsuppgifterna före beslut."
    ]

    applications.decide_application(application_id, "approved", "", **_REVIEWER)

    record = applications.get_application(application_id)
    assert record["company_id"] == company_id
    with empty_db.connect() as conn:
        company = conn.execute(
            select(companies_table).where(companies_table.c.id == company_id)
        ).one()
    assert company.name == "Registrerat företagsnamn"
    assert company.invoice_reference == "Befintlig referens"


def test_simultaneous_decisions_are_serialized(empty_db, audit_calls):
    application_id = _create_application()
    ready = Barrier(2, timeout=5)

    def _decide(decision):
        ready.wait()
        try:
            return applications.decide_application(
                application_id, decision, "Kontrollerad", **_REVIEWER
            )["status"]
        except ApplicationAlreadyDecided:
            return "already_decided"

    with ThreadPoolExecutor(max_workers=2) as executor:
        approved = executor.submit(_decide, "approved")
        rejected = executor.submit(_decide, "rejected")
    outcomes = {approved.result(), rejected.result()}
    status = applications.get_application(application_id)["status"]
    assert outcomes == {status, "already_decided"}
    assert status in {"approved", "rejected"}
    assert len(audit_calls) == 1
    with empty_db.connect() as conn:
        company_count = conn.scalar(select(func.count()).select_from(companies_table))
        user_count = conn.scalar(select(func.count()).select_from(company_users_table))
    assert company_count == user_count == int(status == "approved")


def test_incomplete_legacy_application_can_only_be_rejected(empty_db, audit_calls):
    with empty_db.begin() as conn:
        application_id = conn.execute(
            insert(application_requests_table).values(
                account_type="standard",
                name="Äldre sökande",
                email="aldre@example.com",
                company_name="",
                orgnr_normalized="",
            )
        ).inserted_primary_key[0]

    record = applications.get_application(application_id)
    assert record["blockers"] == ["Personnummer saknas i den äldre ansökan."]
    with pytest.raises(ValueError, match="saknar personnummer"):
        applications.decide_application(application_id, "approved", "", **_REVIEWER)
    with pytest.raises(ValueError, match="motivering"):
        applications.decide_application(application_id, "rejected", " ", **_REVIEWER)

    result = applications.decide_application(
        application_id, "rejected", "Underlag saknas", **_REVIEWER
    )
    assert result["status"] == "rejected"
    saved = applications.get_application(application_id)
    assert saved["decision_reason"] == "Underlag saknas"
    assert saved["activation_status"] is None


@pytest.mark.parametrize("query", ["Åsa Öberg", "åsa öberg", "Älvstrand", "älvstrand"])
def test_search_matches_swedish_names_in_applications(empty_db, query):
    application_id = _create_application()
    with empty_db.begin() as conn:
        conn.execute(
            update(application_requests_table)
            .where(application_requests_table.c.id == application_id)
            .values(name="Åsa Öberg", company_name="Älvstrand Bygg AB")
        )
    rows, total = applications.list_applications(query=query)
    assert total == 1
    assert [row["id"] for row in rows] == [application_id]


def test_search_escapes_wildcards_and_paginates(empty_db):
    application_id = _create_application()
    with empty_db.begin() as conn:
        conn.execute(
            insert(application_requests_table).values(
                account_type="standard",
                name="Äldre sökande",
                email="aldre@example.com",
                company_name="",
                orgnr_normalized="",
            )
        )

    matches, count = applications.list_applications(query="%")
    assert count == 1
    assert [item["id"] for item in matches] == [application_id]
    matches, count = applications.list_applications(per_page=1, page=2)
    assert count == 2
    assert [item["id"] for item in matches] == [application_id]


def test_application_search_matches_swedish_case_in_names_and_email(empty_db):
    application_id = _create_application()
    with empty_db.begin() as conn:
        conn.execute(application_requests_table.update().where(
            application_requests_table.c.id == application_id
        ).values(name="ÅSA ÖSTÄNG", company_name="ÖRNSKÖLD AB", email="MÅL@EXAMPLE.TEST"))
    for query in ("åsa östäng", "ÅSA ÖSTÄNG", "örnsköld", "mål@"):
        matches, count = applications.list_applications(query=query)
        assert count == 1 and matches[0]["id"] == application_id


@pytest.mark.parametrize("orgnr", ["5566778899", "556677-8899", "556677 8899", " 556677 - 8899 "])
def test_search_accepts_common_organization_number_formats(_empty_db, orgnr):
    application_id = _create_application()
    matches, count = applications.list_applications(
        query=orgnr, status="pending", account_type="foretagskonto",
    )
    assert count == 1
    assert [item["id"] for item in matches] == [application_id]


def test_list_and_detail_show_decision_mail_state(empty_db, audit_calls):
    application_id = _create_application()
    applications.decide_application(application_id, "approved", "", **_REVIEWER)
    deliveries = Table(
        "mail_deliveries",
        MetaData(),
        Column("id", Integer, primary_key=True),
        Column("kind", String, nullable=False),
        Column("object_id", Integer, nullable=False, index=True),
        Column("state", String, nullable=False),
    )
    with empty_db.begin() as conn:
        deliveries.create(conn)
        conn.execute(
            insert(deliveries),
            [
                {
                    "id": 1,
                    "kind": "application_company_activation",
                    "object_id": application_id,
                    "state": "failed",
                },
                {
                    "id": 2,
                    "kind": "application_company_activation",
                    "object_id": application_id,
                    "state": "accepted",
                },
                {
                    "id": 3,
                    "kind": "application_received",
                    "object_id": application_id,
                    "state": "failed",
                },
                {
                    "id": 4,
                    "kind": "application_rejected",
                    "object_id": application_id,
                    "state": "failed",
                },
            ],
        )

    record = applications.get_application(application_id, mail_deliveries=deliveries)
    assert record["mail_status"] == "accepted"
    assert record["mail_id"] == 2
    records, count = applications.list_applications(mail_deliveries=deliveries)
    assert count == len(records) == 1
    assert records[0]["mail_status"] == "accepted"
    assert records[0]["mail_id"] == 2


# Copyright (c) Liam Suorsa and Mika Suorsa
