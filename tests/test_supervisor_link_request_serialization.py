from threading import Event

import pytest
from sqlalchemy import select, update

from admin_test_helpers import activate_private_test_account
from functions.database import (
    pending_users_table,
    supervisor_link_requests_table,
    supervisors_table,
    users_table,
)
from functions.hashing import hash_password
from functions.organization_links import register_standard_account
from functions.supervisors import (
    create_supervisor_link_request,
    get_supervisor_credential,
)
from services import admin_work_companies as companies
from test_organization_link_decision_locking import (
    ADDRESS,
    ORGNR,
    PERSONNUMMER,
    _company_with_active_login,
    _decision_during_deletion,
    _delete_private_account,
    _pause_private_deletion,
)


def _request_accounts():
    company = _company_with_active_login()
    registered = register_standard_account("Testperson", "person@example.test", PERSONNUMMER)
    personnummer_hash = registered["personnummer_hash"]
    assert activate_private_test_account("Tillfälligt privatlösenord 1", personnummer_hash)
    credential = get_supervisor_credential(ADDRESS)
    assert credential is not None
    return company, personnummer_hash, credential


def _submit_request(credential):
    return create_supervisor_link_request(
        ADDRESS,
        PERSONNUMMER,
        supervisor_id=credential.id,
        supervisor_password_hash=credential.password_hash,
        supervisor_orgnr=ORGNR,
    )


def test_current_credential_can_create_a_single_pending_request(empty_db):
    _, personnummer_hash, credential = _request_accounts()

    assert _submit_request(credential) == (True, "created")
    assert _submit_request(credential) == (False, "already_requested")
    with empty_db.connect() as conn:
        row = conn.execute(select(supervisor_link_requests_table)).one()
        assert row.user_personnummer == personnummer_hash
        assert row.supervisor_email == ADDRESS


def test_link_request_refuses_session_after_credential_change(empty_db):
    _, _, credential = _request_accounts()
    with empty_db.begin() as conn:
        conn.execute(
            update(supervisors_table)
            .where(supervisors_table.c.id == credential.id)
            .values(password=hash_password("Ändrat tillfälligt testlösenord 2"))
        )

    assert _submit_request(credential) == (False, "missing_supervisor")
    with empty_db.connect() as conn:
        assert conn.scalar(select(supervisor_link_requests_table.c.id)) is None


def test_link_request_refuses_conflicting_private_identity(empty_db):
    _, personnummer_hash, credential = _request_accounts()
    with empty_db.begin() as conn:
        conn.execute(
            pending_users_table.insert().values(
                username="Avvikande äldre konto",
                email="annan@example.test",
                personnummer=personnummer_hash,
            )
        )

    assert _submit_request(credential) == (False, "identity_conflict")
    with empty_db.connect() as conn:
        assert conn.scalar(select(supervisor_link_requests_table.c.id)) is None


@pytest.mark.parametrize(
    "remove_company", [False, True], ids=("private-account", "company-account")
)
def test_postgres_link_request_waits_for_account_deletion(
    admin_postgres, monkeypatch, remove_company
):
    company, _, credential = _request_accounts()
    deletion_in_progress = Event()
    finish_deletion = Event()
    if remove_company:
        lookup_accounts = companies._accounts

        def pause_after_account_lock(conn, references, *, lock=False):
            accounts = lookup_accounts(conn, references, lock=lock)
            if lock:
                deletion_in_progress.set()
                assert finish_deletion.wait(timeout=10)
            return accounts

        monkeypatch.setattr(companies, "_accounts", pause_after_account_lock)
    else:
        _pause_private_deletion(monkeypatch, deletion_in_progress, finish_deletion)

    def delete():
        if remove_company:
            companies.delete_company(company["id"], actor=1, version=company["version"])
        else:
            _delete_private_account(admin_postgres, "active", users_table)

    outcome = _decision_during_deletion(
        admin_postgres,
        delete,
        lambda: _submit_request(credential),
        deletion_in_progress,
        finish_deletion,
        lock_type=None if remove_company else "advisory",
    )
    expected_reason = "missing_supervisor" if remove_company else "missing_user"
    assert outcome == (False, expected_reason)
    with admin_postgres.connect() as conn:
        assert conn.scalar(select(supervisor_link_requests_table.c.id)) is None
        assert (conn.scalar(select(users_table.c.id)) is not None) is remove_company
        assert (conn.scalar(select(supervisors_table.c.id)) is None) is remove_company


# Copyright (c) Liam Suorsa and Mika Suorsa
