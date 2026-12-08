from secrets import token_urlsafe

import pytest
from sqlalchemy import select

from functions.database import (
    admin_audit_log_table,
    companies_table,
    company_users_table,
    pending_supervisors_table,
    supervisor_connections_table,
    supervisor_link_requests_table,
    supervisors_table,
    user_pdfs_table,
    users_table,
)
from functions.hashing import hash_value
from functions.supervisors import (
    get_company_portal_logins,
    list_user_link_requests,
    supervisor_activate_account,
    supervisor_has_access,
    user_accept_link_request,
)
from services import admin_work_companies as companies


_ORG = "5569668337"
_OTHER_ORG = "5560160680"
_OLD = "kontakt@räksmörgås.test"
_TAB_MEMBER = f"\t{_OLD}\t"
_NEW = "ny-kontakt@example.test"
_ACTOR = 5


@pytest.fixture(params=["empty_db", "admin_postgres"], ids=["sqlite", "postgresql"])
def company_db(request):
    return request.getfixturevalue(request.param)


@pytest.fixture
def person_reference():
    return hash_value("9001011234")


_ACTIVATION_TOKEN = token_urlsafe(24)


def _pending_login(engine, address, *, credential_address=None):
    with engine.begin() as conn:
        company_id = conn.execute(
            companies_table.insert().values(name="Testföretaget", orgnr=_ORG)
        ).inserted_primary_key[0]
        login_id = conn.execute(
            company_users_table.insert().values(
                company_id=company_id, role="foretagskonto", name="Testkontakt",
                email=address,
            )
        ).inserted_primary_key[0]
        conn.execute(
            pending_supervisors_table.insert().values(
                name="Testkontakt", email=credential_address or address,
                activation_token=_ACTIVATION_TOKEN,
            )
        )
    return company_id, login_id


def _read_rows(engine, *tables):
    with engine.connect() as conn:
        return tuple(conn.execute(select(table).order_by(table.c.id)).all() for table in tables)


def _change_address(company_id, login_id, address):
    login = next(
        login for login in companies.get_company(company_id)["logins"]
        if login["id"] == login_id
    )
    companies.update_login(
        company_id, login_id, {"name": "Ny kontakt", "email": address},
        actor=_ACTOR, version=login["version"],
    )


@pytest.mark.parametrize(
    ("stored_address", "new_address", "competing_member"),
    [
        pytest.param(_OLD, _NEW, "\tKontakt@RÄKSMÖRGÅS.test\u00a0", id="old-unicode"),
        pytest.param(_OLD, _NEW, "\r\n" + _OLD + "\n", id="old-surrounding-newlines"),
        pytest.param(
            None, _OLD, "\tKontakt@RÄKSMÖRGÅS.test\u00a0",
            id="legacy-completion",
        ),
        pytest.param(_OLD, _NEW, "\tNy-Kontakt@Example.Test\u2003", id="new-whitespace"),
    ],
)
def test_address_update_refuses_competing_legacy_membership(
    company_db, person_reference, stored_address, new_address, competing_member,
):
    stored_address = stored_address or hash_value(_OLD)
    company_id, login_id = _pending_login(company_db, stored_address)
    with company_db.begin() as conn:
        other_id = conn.execute(
            companies_table.insert().values(name="Andra företaget", orgnr=_OTHER_ORG)
        ).inserted_primary_key[0]
        conn.execute(
            company_users_table.insert().values(
                company_id=other_id, role="foretagskonto", name="Annan kontakt",
                email=competing_member,
            )
        )
        for table in (supervisor_connections_table, supervisor_link_requests_table):
            conn.execute(
                table.insert().values(supervisor_email=stored_address, user_personnummer=person_reference)
            )
    tables = (
        companies_table, company_users_table, pending_supervisors_table,
        supervisor_connections_table, supervisor_link_requests_table, admin_audit_log_table,
    )
    original = _read_rows(company_db, *tables)

    with pytest.raises(companies.CompanyError, match="annan företagsinloggning") as error:
        _change_address(company_id, login_id, new_address)

    assert error.value.status == 409
    assert error.value.field == "email"
    assert _read_rows(company_db, *tables) == original


@pytest.mark.parametrize(
    "relations",
    [
        "without-relations", "tab-member-without-relations",
        "credential-relations", "resolvable-request",
    ],
)
def test_address_update_can_change_unambiguous_pending_login(company_db, person_reference, relations):
    old_credential = _OLD if relations.endswith("without-relations") else hash_value(_OLD)
    membership = _TAB_MEMBER if relations == "tab-member-without-relations" else _OLD
    company_id, login_id = _pending_login(
        company_db, membership, credential_address=old_credential,
    )
    relation_tables = (supervisor_connections_table, supervisor_link_requests_table)
    existing = {}
    if relations == "credential-relations":
        existing = dict.fromkeys(relation_tables, old_credential)
    elif relations == "resolvable-request":
        # Godkännandeflödet kan redan hitta ägaren med hjälp av klartextreferensen.
        existing[supervisor_link_requests_table] = _OLD
    with company_db.begin() as conn:
        for table, reference in existing.items():
            conn.execute(table.insert().values(
                supervisor_email=reference, user_personnummer=person_reference,
            ))

    _change_address(company_id, login_id, _NEW)

    with company_db.connect() as conn:
        membership = conn.execute(
            select(company_users_table.c.name, company_users_table.c.email)
        ).one()
        account = conn.execute(
            select(
                pending_supervisors_table.c.name, pending_supervisors_table.c.email,
                pending_supervisors_table.c.activation_token,
            )
        ).one()
    assert membership == ("Ny kontakt", _NEW)
    assert (account.name, account.email) == membership
    assert account.activation_token and account.activation_token != _ACTIVATION_TOKEN
    with company_db.connect() as conn:
        for table in relation_tables:
            assert conn.scalars(select(table.c.supervisor_email)).all() == (
                [_NEW] if table in existing else []
            )


@pytest.mark.parametrize(
    ("relation_table", "stored_membership", "old_credential", "relation_address"),
    [
        pytest.param(
            supervisor_connections_table, _OLD, None, _OLD, id="alias-connection",
        ),
        pytest.param(
            supervisor_link_requests_table, _TAB_MEMBER, None, _OLD, id="alias-request",
        ),
        pytest.param(
            supervisor_connections_table, _TAB_MEMBER, None, None,
            id="hash-connection-unowned-portal",
        ),
        pytest.param(
            supervisor_link_requests_table, _TAB_MEMBER, None, None,
            id="hash-request-unowned-portal",
        ),
        pytest.param(
            supervisor_link_requests_table, _TAB_MEMBER, _OLD, _OLD,
            id="plaintext-request-unowned-portal",
        ),
        pytest.param(
            supervisor_connections_table, None, _OLD, _OLD,
            id="hashed-member-cannot-select-plaintext-credential",
        ),
    ],
)
def test_address_update_does_not_make_dormant_pending_relation_reachable(
    company_db, person_reference, relation_table, stored_membership, old_credential, relation_address,
):
    old_hash = hash_value(_OLD)
    relation_address = relation_address or old_hash
    updated_address = _OLD if stored_membership is None else _NEW
    company_id, login_id = _pending_login(
        company_db, stored_membership or old_hash, credential_address=old_credential or old_hash,
    )
    with company_db.begin() as conn:
        conn.execute(users_table.insert().values(
            username="Syntetisk privatkund", email="privat@example.test",
            password=token_urlsafe(24), personnummer=person_reference,
        ))
        conn.execute(user_pdfs_table.insert().values(
            personnummer=person_reference, filename="Syntetiskt intyg.pdf", content=b"test",
        ))
        conn.execute(relation_table.insert().values(
            supervisor_email=relation_address, user_personnummer=person_reference,
        ))
    tables = (
        companies_table, company_users_table, pending_supervisors_table,
        relation_table, user_pdfs_table, admin_audit_log_table,
    )
    original = _read_rows(company_db, *tables)

    with pytest.raises(companies.CompanyError, match="återaktivera") as error:
        _change_address(company_id, login_id, updated_address)

    assert error.value.status == 409
    assert error.value.field == "email"
    assert _read_rows(company_db, *tables) == original


def test_address_update_preserves_approval_of_legacy_request(company_db, person_reference):
    company_id, login_id = _pending_login(
        company_db, _OLD, credential_address=hash_value(_OLD),
    )
    requests = supervisor_link_requests_table
    unrelated_address = "annan-inloggning@example.test"
    with company_db.begin() as conn:
        conn.execute(users_table.insert().values(
            username="Syntetisk privatkund", email="privat@example.test",
            password=token_urlsafe(24), personnummer=person_reference,
        ))
        request_id = conn.execute(requests.insert().values(
            supervisor_email=_TAB_MEMBER, user_personnummer=person_reference,
        )).inserted_primary_key[0]
        unrelated_id = conn.execute(requests.insert().values(
            supervisor_email=unrelated_address, user_personnummer=person_reference,
        )).inserted_primary_key[0]

    _change_address(company_id, login_id, _NEW)

    with company_db.connect() as conn:
        assert dict(conn.execute(select(
            requests.c.id, requests.c.supervisor_email,
        )).tuples().all()) == {request_id: _NEW, unrelated_id: unrelated_address}
        pending = pending_supervisors_table.c
        account = conn.execute(
            select(pending.id, pending.activation_token).where(pending.email == _NEW)
        ).one()
    assert supervisor_activate_account(
        _NEW, "syntetiskt-lösenord", account_id=account.id, activation_token=account.activation_token,
    )
    signed = []

    def sign(approval_id, email, created_at, identity):
        assert approval_id == request_id
        signed.append((email, created_at, identity))
        return "godkännandetest"

    request = next(
        item for item in list_user_link_requests(person_reference, sign_approval=sign)
        if item["request_id"] == request_id
    )
    assert (request["approval_company_id"], request["approval_login_id"]) == (company_id, login_id)
    assert request["approval_proof"] == "godkännandetest"
    assert not supervisor_has_access(_NEW, person_reference, _ORG)
    assert user_accept_link_request(
        person_reference, request_id,
        verify_approval=lambda email, created_at, identity: (email, created_at, identity) in signed,
    )
    assert supervisor_has_access(_NEW, person_reference, _ORG)
    with company_db.connect() as conn:
        assert conn.scalars(select(requests.c.id)).all() == [unrelated_id]


def test_address_update_refuses_alias_owned_by_exact_legacy_credential(
    company_db, person_reference,
):
    old_hash = hash_value(_OLD)
    company_id, login_id = _pending_login(company_db, _OLD, credential_address=old_hash)
    activation_token = token_urlsafe(24)
    requests = supervisor_link_requests_table
    with company_db.begin() as conn:
        pending = pending_supervisors_table.c
        pending_id = conn.scalar(
            pending_supervisors_table.update()
            .where(pending.email == old_hash)
            .values(activation_token=activation_token)
            .returning(pending.id)
        )
        conn.execute(supervisors_table.insert().values(
            email=_TAB_MEMBER, name="Äldre inloggning", password=token_urlsafe(24),
        ))
        conn.execute(users_table.insert().values(
            username="Syntetisk privatkund", email="privat@example.test",
            password=token_urlsafe(24), personnummer=person_reference,
        ))
        request_id = conn.execute(requests.insert().values(
            supervisor_email=_TAB_MEMBER, user_personnummer=person_reference,
        )).inserted_primary_key[0]
    tables = (
        company_users_table, pending_supervisors_table, supervisors_table,
        requests, supervisor_connections_table, admin_audit_log_table,
    )
    before = _read_rows(company_db, *tables)

    with pytest.raises(companies.CompanyError, match="återaktivera en äldre förfrågan") as error:
        _change_address(company_id, login_id, _NEW)

    assert error.value.status == 409
    assert error.value.field == "email"
    assert _read_rows(company_db, *tables) == before

    assert supervisor_activate_account(
        old_hash, token_urlsafe(24), account_id=pending_id, activation_token=activation_token,
    )
    with company_db.connect() as conn:
        portal = get_company_portal_logins(conn, (company_id,))[company_id]
        assert (portal.login_id, portal.email_reference) == (login_id, old_hash)
    request = next(
        item for item in list_user_link_requests(
            person_reference, sign_approval=lambda *_: pytest.fail("Förfrågan fick en godkännandeväg."),
        )
        if item["request_id"] == request_id
    )
    assert request["approval_company_id"] is None
    assert not supervisor_has_access(old_hash, person_reference, _ORG)


# Copyright (c) Liam Suorsa and Mika Suorsa
