from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from functions.database import (
    admin_accounts_table,
    admin_company_link_proposals_table,
    get_engine,
    pending_users_table,
    users_table,
)
from functions.hashing import hash_password
from functions.users import user_create_user


def activate_private_test_account(password, identity):
    pending = pending_users_table.c
    with get_engine().connect() as conn:
        generation = conn.scalar(select(pending.activation_generation).where(
            pending.personnummer == identity,
        ))
    return user_create_user(password, identity, activation_generation=generation)


def register_test_admin(username="testadmin", password="endast för test"):
    table = admin_accounts_table
    with get_engine().begin() as conn:
        identity = conn.execute(select(table.c.id, table.c.version).where(
            table.c.username_key == username.casefold(),
        )).first()
        if identity:
            return identity.id, identity.version
        pk = conn.execute(table.insert().values(
            username=username, username_key=username.casefold(),
            display_name=username, password_hash=hash_password(password),
        ).returning(table.c.id)).scalar_one()
    return pk, 1


def sign_in_admin(client, username="testadmin", csrf_token="test-token"):
    account_id, version = register_test_admin(username)
    with client.session_transaction() as session:
        session.update(
            admin_id=account_id,
            admin_version=version,
            admin_expires_at=int((datetime.now(timezone.utc) + timedelta(hours=1)).timestamp()),
            admin_logged_in=True,
            admin_username=username,
        )
        if csrf_token is not None:
            session["csrf_token"] = csrf_token
    return account_id


def sign_in_private_session(client, identity, *, personnummer=None):
    from app import _private_session_proof
    from functions.users import get_private_session_credential

    credential = get_private_session_credential(identity)
    assert credential is not None
    with client.application.app_context():
        proof = _private_session_proof(credential)
    with client.session_transaction() as state:
        state.update(
            user_logged_in=True, personnummer=identity, username=credential.name,
            private_proof=proof,
        )
        if personnummer is not None:
            state["personnummer_raw"] = personnummer


def decide_admin_link_for_test(person_id, company_id, *, approve=True):
    from services.admin_work_companies import decide_link_proposal

    proposals = admin_company_link_proposals_table.c
    with get_engine().connect() as conn:
        person = conn.execute(select(users_table).where(users_table.c.id == person_id)).one()
        proposal_id = conn.execute(select(proposals.id).where(
            proposals.person_id == person_id, proposals.company_id == company_id,
        )).scalar_one()
    decide_link_proposal(
        person.personnummer, proposal_id, approve=approve,
        expected_account_id=person_id, expected_password_hash=person.password,
    )


# Copyright (c) Liam Suorsa and Mika Suorsa
