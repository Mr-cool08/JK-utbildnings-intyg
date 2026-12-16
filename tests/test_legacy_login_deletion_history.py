from datetime import datetime, timezone

import pytest
from sqlalchemy import select

from functions.database import (
    companies_table,
    organization_link_requests_table,
    pending_supervisors_table,
    supervisor_connections_table,
    supervisor_link_requests_table,
    supervisor_password_resets_table,
    supervisors_table,
    users_table,
)
from functions.hashing import hash_value
from services import admin_work_legacy_company_logins as legacy


@pytest.mark.parametrize("account_status", ["active", "pending"])
def test_standalone_login_deletion_preserves_decision_attribution(
    empty_db, monkeypatch, account_status
):
    address = "historisk-inloggning@example.test"
    hashed_address = hash_value(address)
    unrelated = "annan-inloggning@example.test"
    person = hash_value("9001011234")
    orgnrs = ("5591111111", "5592222222")
    handled = datetime(2024, 1, 12, 12, tzinfo=timezone.utc)
    references = (address, hashed_address, unrelated)
    history = organization_link_requests_table
    own_links = (supervisor_connections_table, supervisor_link_requests_table)
    audits = []
    monkeypatch.setattr(legacy, "log_admin_action", lambda *args, **kwargs: audits.append(args))

    with empty_db.begin() as conn:
        conn.execute(
            companies_table.insert(),
            [{"name": "Testorganisation", "orgnr": orgnr} for orgnr in orgnrs],
        )
        conn.execute(
            users_table.insert().values(
                username="Testperson",
                email="testperson@example.test",
                personnummer=person,
                password=hash_value("syntetisk testpost"),
            )
        )
        if account_status == "active":
            account = supervisors_table.insert().values(
                name="Äldre testkontakt", email=hashed_address, password=hash_value("testpost")
            )
        else:
            account = pending_supervisors_table.insert().values(
                name="Äldre testkontakt", email=address
            )
        login_id = conn.execute(account).inserted_primary_key[0]
        for table in own_links:
            conn.execute(
                table.insert(),
                [
                    {"supervisor_email": reference, "user_personnummer": person}
                    for reference in references
                ],
            )
        conn.execute(
            supervisor_password_resets_table.insert(),
            [
                {"email": reference, "token_hash": hash_value(f"syntetisk post {index}")}
                for index, reference in enumerate(references)
            ],
        )
        conn.execute(
            history.insert(),
            [
                {
                    "orgnr_normalized": orgnr,
                    "user_personnummer": person,
                    "user_name": "Testperson",
                    "user_email": "testperson@example.test",
                    "status": decision,
                    "handled_by_supervisor_email": handler,
                    "handled_at": handled,
                }
                for orgnr, decision, handler in zip(
                    orgnrs, ("approved", "rejected"), (f" {address.upper()} ", hashed_address)
                )
            ],
        )

    decisions = select(history).order_by(history.c.id)
    with empty_db.connect() as conn:
        before = conn.execute(decisions).all()
    detail = legacy.get_login(account_status, login_id)
    assert not detail["needs_review"]
    assert detail["connection_count"] == detail["request_count"] == detail["reset_count"] == 2
    legacy.delete_login(account_status, login_id, actor=15, version=detail["version"])

    assert legacy.get_login(account_status, login_id) is None
    with empty_db.connect() as conn:
        assert conn.execute(decisions).all() == before
        assert conn.scalar(select(users_table.c.personnummer)) == person
        for table in own_links:
            assert conn.scalars(select(table.c.supervisor_email)).all() == [unrelated]
        assert conn.scalars(select(supervisor_password_resets_table.c.email)).all() == [unrelated]
    assert len(audits) == 1
    assert address not in repr(audits) and hashed_address not in repr(audits)


# Copyright (c) Liam Suorsa and Mika Suorsa
