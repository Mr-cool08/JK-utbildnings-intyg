# Copyright (c) Liam Suorsa and Mika Suorsa
from __future__ import annotations

import logging
import os
import secrets
from contextlib import nullcontext
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional

from sqlalchemy import Table, insert, select, update
from sqlalchemy.engine import Connection

from functions.database import (
    pending_users_table,
    password_resets_table,
    supervisor_password_resets_table,
    supervisors_table,
    users_table,
    get_engine,
)
from functions.hashing import (
    _hash_personnummer,
    _is_valid_hash,
    email_lookup_values,
    hash_password,
    hash_value,
    normalize_email,
)
from functions.logging import configure_module_logger, mask_hash
from functions.private_account_lock import lock_private_account_writes
from functions.requests import as_bool
from functions.users import verify_certificate


logger = configure_module_logger(__name__)
DEV_MODE = as_bool(os.getenv("DEV_MODE"))
if DEV_MODE:
    logger.setLevel(logging.DEBUG)


def _hash_token(token: str) -> str:
    return hash_value(token)


def _insert_reset_token(conn: Connection, table: Table, **values: str) -> str:
    token = secrets.token_urlsafe(32)
    conn.execute(insert(table).values(token_hash=_hash_token(token), **values))
    return token


def create_account_reset_token(
    conn: Connection, account_id: int, email: str, *, company: bool = False
) -> str:
    """Issue a reset for the current address of a known internal account ID."""
    normalized_email, email_hash = email_lookup_values(email)
    accounts = supervisors_table if company else users_table
    columns = (accounts.c.email,) if company else (accounts.c.email, accounts.c.personnummer)
    row = conn.execute(select(*columns).where(accounts.c.id == account_id)).one_or_none()
    if row is None or row.email not in (normalized_email, email_hash):
        raise ValueError("Uppgifterna matchar inget aktivt konto.")
    if company:
        return _insert_reset_token(conn, supervisor_password_resets_table, email=row.email)
    return _insert_reset_token(
        conn, password_resets_table, personnummer=row.personnummer, email=normalized_email
    )


def create_password_reset_token(personnummer: str, email: str) -> str:
    # Skapa ett återställningstoken för en användare.
    return create_password_reset_token_by_hash(_hash_personnummer(personnummer), email)


def create_password_reset_token_by_hash(
    personnummer_hash: str, email: str, *, conn: Connection | None = None
) -> str:
    if not _is_valid_hash(personnummer_hash):
        raise ValueError("Ogiltig personnummerreferens.")
    normalized_email = normalize_email(email)
    email_values = email_lookup_values(normalized_email)

    with (nullcontext(conn) if conn is not None else get_engine().begin()) as conn:
        lock_private_account_writes(conn, personnummer_hash, emails=(normalized_email,))
        row = conn.execute(
            select(users_table.c.email).where(users_table.c.personnummer == personnummer_hash)
        ).first()
        if not row:
            pending = conn.execute(
                select(pending_users_table.c.email).where(
                    pending_users_table.c.personnummer == personnummer_hash
                )
            ).first()
            if pending and pending.email in email_values:
                logger.warning(
                    "Kunde inte skapa återställningstoken för %s: kontot är inte aktiverat",
                    mask_hash(personnummer_hash),
                )
                raise ValueError("Kontot är inte aktiverat ännu.")
        if not row or row.email not in email_values:
            logger.warning(
                "Kunde inte skapa återställningstoken för %s: uppgifter matchar inte",
                mask_hash(personnummer_hash),
            )
            raise ValueError("Uppgifterna matchar inget aktivt standardkonto.")

        token = _insert_reset_token(
            conn, password_resets_table, personnummer=personnummer_hash, email=normalized_email
        )

    logger.info("Skapade återställningstoken för %s", mask_hash(personnummer_hash))
    return token


def create_supervisor_password_reset_token(email: str) -> str:
    # Skapa ett återställningstoken för ett företagskonto.
    normalized_email = normalize_email(email)
    email_values = email_lookup_values(normalized_email)

    with get_engine().begin() as conn:
        row = conn.execute(
            select(supervisors_table.c.email).where(supervisors_table.c.email.in_(email_values))
        ).first()
        if not row:
            logger.warning(
                "Kunde inte skapa återställningstoken för företagskonto %s: saknas",
                mask_hash(email_values[1]),
            )
            raise ValueError("Angiven e-post matchar inget aktivt företagskonto.")

        token = _insert_reset_token(conn, supervisor_password_resets_table, email=row.email)

    logger.info(
        "Skapade återställningstoken för företagskonto %s",
        mask_hash(email_values[1]),
    )
    return token


def get_password_reset(token: str) -> Optional[Dict[str, Any]]:
    # Hämta metadata för ett återställningstoken.
    token_hash = _hash_token(token)
    with get_engine().connect() as conn:
        row = conn.execute(
            select(
                password_resets_table.c.personnummer,
                password_resets_table.c.email,
                password_resets_table.c.created_at,
                password_resets_table.c.used_at,
            ).where(password_resets_table.c.token_hash == token_hash)
        ).first()
    if not row:
        return None
    return {
        "personnummer": row.personnummer,
        "email": row.email,
        "created_at": row.created_at,
        "used_at": row.used_at,
    }


def get_supervisor_password_reset(token: str) -> Optional[Dict[str, Any]]:
    # Hämta metadata för ett företagskonto-återställningstoken.
    token_hash = _hash_token(token)
    with get_engine().connect() as conn:
        row = conn.execute(
            select(
                supervisor_password_resets_table.c.email,
                supervisor_password_resets_table.c.created_at,
                supervisor_password_resets_table.c.used_at,
            ).where(supervisor_password_resets_table.c.token_hash == token_hash)
        ).first()
    if not row:
        return None
    return {
        "email": row.email,
        "created_at": row.created_at,
        "used_at": row.used_at,
    }


def reset_password_with_token(token: str, new_password: str) -> bool:
    # Återställ lösenordet för det angivna tokenet.
    token_hash = _hash_token(token)
    now = datetime.now(timezone.utc)
    with get_engine().begin() as conn:
        personnummer_hash = conn.scalar(
            select(password_resets_table.c.personnummer)
            .where(password_resets_table.c.token_hash == token_hash)
        )
        if not personnummer_hash:
            logger.warning("Okänt återställningstoken användes")
            return False
        lock_private_account_writes(conn, personnummer_hash)
        row = conn.execute(
            select(
                password_resets_table.c.used_at,
                password_resets_table.c.created_at,
                password_resets_table.c.email,
            ).where(password_resets_table.c.token_hash == token_hash)
        ).first()
        if not row:
            logger.warning("Okänt återställningstoken användes")
            return False
        if row.used_at is not None:
            logger.warning("Förbrukat återställningstoken användes igen")
            return False

        created_at = row.created_at
        if created_at and created_at.tzinfo is None:
            created_at = created_at.replace(tzinfo=timezone.utc)
        if created_at and now - created_at > timedelta(days=2):
            logger.warning("Utgånget återställningstoken användes")
            return False

        try:
            email_values = (
                (row.email,) if _is_valid_hash(row.email) else email_lookup_values(row.email)
            )
        except ValueError:
            return False
        user = conn.scalar(
            select(users_table.c.id).where(
                users_table.c.personnummer == personnummer_hash,
                users_table.c.email.in_(email_values),
            )
        )
        if user is None:
            return False
        claimed = conn.execute(
            update(password_resets_table)
            .where(
                password_resets_table.c.token_hash == token_hash,
                password_resets_table.c.used_at.is_(None),
            )
            .values(used_at=now)
        )
        if claimed.rowcount != 1:
            return False
        conn.execute(
            update(users_table)
            .where(users_table.c.id == user)
            .values(password=hash_password(new_password))
        )

    verify_certificate.cache_clear()
    logger.info("Lösenord återställt för privatkonto")
    return True


def reset_supervisor_password_with_token(token: str, new_password: str) -> bool:
    # Återställ lösenordet för ett företagskonto med angivet token.
    token_hash = _hash_token(token)
    now = datetime.now(timezone.utc)
    with get_engine().begin() as conn:
        row = conn.execute(
            select(
                supervisor_password_resets_table.c.email,
                supervisor_password_resets_table.c.used_at,
                supervisor_password_resets_table.c.created_at,
            ).where(supervisor_password_resets_table.c.token_hash == token_hash)
        ).first()
        if not row:
            logger.warning("Okänt företagskonto-återställningstoken användes")
            return False
        if row.used_at is not None:
            logger.warning("Förbrukat företagskonto-återställningstoken användes igen")
            return False

        created_at = row.created_at
        if created_at and created_at.tzinfo is None:
            created_at = created_at.replace(tzinfo=timezone.utc)
        if created_at and now - created_at > timedelta(days=2):
            logger.warning(
                "Utgånget företagskonto-återställningstoken för %s",
                row.email,
            )
            return False

        conn.execute(
            update(supervisors_table)
            .where(supervisors_table.c.email == row.email)
            .values(password=hash_password(new_password))
        )
        conn.execute(
            update(supervisor_password_resets_table)
            .where(supervisor_password_resets_table.c.token_hash == token_hash)
            .values(used_at=now)
        )

    logger.info("Lösenord återställt för företagskonto %s", row.email)
    return True
