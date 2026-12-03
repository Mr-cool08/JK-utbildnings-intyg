from __future__ import annotations

from dataclasses import dataclass
from email.errors import HeaderParseError
from email.headerregistry import Address
import re
from typing import Literal

from sqlalchemy import Connection, and_, insert, literal, or_, select, union_all

from functions.database import pending_users_table, users_table
from functions.emails.service import normalize_valid_email
from functions.hashing import email_lookup_values, normalize_personnummer
from functions.private_account_lock import lock_private_account_writes


class PrivateAccountConflict(ValueError):
    pass


def normalize_private_personnummer(value: str) -> str:
    if not re.fullmatch(r"(?:[0-9]{2})?[0-9]{6}[-+]?[0-9]{4}", value):
        raise ValueError("Ange ett svenskt personnummer.")
    return normalize_personnummer(value)


def normalize_private_email(value: str) -> str:
    email = normalize_valid_email(value)
    try:
        Address(addr_spec=email)
    except HeaderParseError as exc:
        raise ValueError("Ange en giltig e-postadress.") from exc
    return email


@dataclass(frozen=True)
class PrivateAccount:
    id: int
    status: Literal["active", "pending", "created"]


def find_or_register_private_account(
    conn: Connection, identity: str, email: str, name: str
) -> PrivateAccount:
    # Serialize both account keys before checking active and pending accounts.
    lock_private_account_writes(conn, identity, emails=(email,))
    account = find_private_account(conn, identity, email)
    if account is not None:
        return account
    result = conn.execute(
        insert(pending_users_table).values(
            personnummer=identity, email=email, username=name, orgnr_normalized=""
        )
    )
    return PrivateAccount(int(result.inserted_primary_key[0]), "created")


def find_private_account(conn: Connection, identity: str, email: str) -> PrivateAccount | None:
    email_values = email_lookup_values(email)
    queries = []
    for table in (users_table, pending_users_table):
        same_identity = table.c.personnummer == identity
        same_email = table.c.email.in_(email_values)
        queries.append(
            select(table.c.id, literal(table is users_table), and_(same_identity, same_email))
            .where(or_(same_identity, same_email))
        )
    matches = conn.execute(union_all(*queries).limit(2)).all()
    if matches:
        if len(matches) == 1:
            account_id, is_active, is_exact = matches[0]
            if is_exact:
                return PrivateAccount(account_id, "active" if is_active else "pending")
        raise PrivateAccountConflict("Personnummer och e-post matchar inte samma privatkonto.")

    return None


# Copyright (c) Liam Suorsa and Mika Suorsa
