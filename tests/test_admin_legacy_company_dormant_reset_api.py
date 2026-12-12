from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select

from functions.database import (
    companies_table,
    company_users_table,
    supervisor_password_resets_table,
    supervisors_table,
)
from functions.hashing import hash_value
from functions.users import complete_legacy_email_reference
from functions.password_resets import supervisor_reset_is_current


_ADDRESS = "historisk-foretagskontakt@example.test"


def _seed_legacy_login(engine, *, created_at, reset_issued_at, reset_used_at, now):
    reference = hash_value(_ADDRESS)
    with engine.begin() as conn:
        company = conn.execute(
            companies_table.insert().values(name="Testföretag", orgnr="5591111111")
        ).inserted_primary_key[0]
        conn.execute(
            company_users_table.insert().values(
                company_id=company, role="foretagskonto", name="Testkontakt", email=reference
            )
        )
        conn.execute(
            supervisors_table.insert().values(
                name="Testkontakt",
                email=reference,
                password=hash_value("syntetisk kontopost"),
                created_at=created_at,
            )
        )
        conn.execute(
            supervisor_password_resets_table.insert(),
            [
                {
                    "email": _ADDRESS,
                    "token_hash": hash_value("syntetisk klartextreferens"),
                    "created_at": reset_issued_at,
                    "used_at": reset_used_at,
                },
                {
                    "email": reference,
                    "token_hash": hash_value("syntetisk hashreferens"),
                    "created_at": now - timedelta(minutes=10),
                    "used_at": None,
                },
            ],
        )
    return reference


def _account_state(engine):
    with engine.connect() as conn:
        return tuple(
            conn.execute(select(table).order_by(table.c.id)).all()
            for table in (supervisors_table, company_users_table, supervisor_password_resets_table)
        )


def _complete(reference):
    return complete_legacy_email_reference("foretagskonto", reference, _ADDRESS)



def test_legacy_completion_blocks_dormant_exact_cleartext_reset(empty_db):
    now = datetime.now(timezone.utc)
    created_at = now - timedelta(hours=1)
    reference = _seed_legacy_login(
        empty_db,
        created_at=created_at,
        reset_issued_at=created_at,
        reset_used_at=None,
        now=now,
    )
    before = _account_state(empty_db)
    (account,), _, (clear_reset, hashed_reset) = before
    assert account.email == hashed_reset.email == reference
    assert clear_reset.email == _ADDRESS and clear_reset.used_at is None
    assert supervisor_reset_is_current(clear_reset.created_at, account.created_at, now=now)

    response = _complete(reference)

    assert response == (False, None, "legacy_access_conflict")
    assert _account_state(empty_db) == before


@pytest.mark.parametrize(
    ("account_age", "reset_age", "used"),
    [
        pytest.param(timedelta(days=3), timedelta(hours=1), True, id="used"),
        pytest.param(timedelta(days=3), timedelta(days=2, hours=2), False, id="expired"),
        pytest.param(timedelta(hours=1), timedelta(hours=2), False, id="older-than-account"),
    ],
)
def test_legacy_completion_preserves_historical_cleartext_reset_and_migrates_hash_reset(
    empty_db, account_age, reset_age, used
):
    now = datetime.now(timezone.utc)
    reference = _seed_legacy_login(
        empty_db,
        created_at=now - account_age,
        reset_issued_at=now - reset_age,
        reset_used_at=now - timedelta(minutes=5) if used else None,
        now=now,
    )
    (account,), (membership,), (clear_reset, hashed_reset) = _account_state(empty_db)
    assert supervisor_reset_is_current(clear_reset.created_at, account.created_at, now=now) is used
    assert supervisor_reset_is_current(hashed_reset.created_at, account.created_at, now=now)

    response = _complete(reference)

    success, result, reason = response
    assert success and reason is None
    assert result["supervisor_password_resets"] == 1
    (new_account,), (new_membership,), (preserved_reset, migrated_reset) = _account_state(empty_db)
    assert dict(new_account._mapping) == dict(account._mapping, email=_ADDRESS)
    assert dict(new_membership._mapping) == dict(membership._mapping, email=_ADDRESS)
    assert preserved_reset == clear_reset
    assert dict(migrated_reset._mapping) == dict(hashed_reset._mapping, email=_ADDRESS)


# Copyright (c) Liam Suorsa and Mika Suorsa
